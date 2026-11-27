# BigQuery 行级权限（RLS）工具集

为 BigQuery 表批量设置 / 回退行级权限（Row-Level Security）的 5 个 Python 脚本，对应方案文档
「[BigQuery 行级权限 (RLS) 方案](https://docs.google.com/document/d/1SYnwBy28UIU6abcUZskOT_Quccqx5oxYlAkIIIzJ53c/edit)」中由 GCP 提供的 5 个步骤（第 1、3、4、8、9 步）。
另有一个**上线前评估工具** `list_table_readers.py`（不占步骤编号）：列出指定表现在有哪些人能读数据。

| 文档 | 内容 |
|---|---|
| **README.md**（本文） | 每个脚本做什么、参数、输入输出、权限要求 |
| [RUNBOOK.md](RUNBOOK.md) | 按步骤的上线操作手册、日常运维、应急回退、常见问题 |
| [TESTING.md](TESTING.md) | 测试体系（单体 / 系统 / 功能 / 性能 / 稳定性）、运行方法与最新结果 |

## 目录

- [整体流程](#整体流程)
- [文件清单](#文件清单)
- [快速开始](#快速开始)
- [通用约定](#通用约定)
- [客户维护的三张表](#客户维护的三张表)
- [脚本详解](#脚本详解)
  - [1. list_principals.py](#1-list_principalspy列出全部-sa-和-user第-1-步)
  - [2. apply_bypass_rls.py](#2-apply_bypass_rlspy白名单-group-不受行级过滤第-4-步)
  - [3. apply_copilot_rls.py](#3-apply_copilot_rlspycopilot-group-按条件表过滤第-8-步)
  - [4. rollback_rls.py](#4-rollback_rlspy回退第-9-步)
  - [5. grant_table_viewer.py](#5-grant_table_viewerpy给-group-统一授予表级读权限第-3-步)
  - [6. list_table_readers.py](#6-list_table_readerspy查看指定表的读者上线前评估)
- [权限要求汇总](#权限要求汇总)
- [安全须知（信任边界）](#安全须知信任边界)
- [限制与注意事项](#限制与注意事项)
- [审计日志](#审计日志)
- [环境变量](#环境变量)

---

## 整体流程

```mermaid
flowchart TD
    subgraph S1["第一阶段：现存 SA / user 白名单（零中断）"]
        A["1. 列出现有 SA 和 user<br/>list_principals.py"] --> B["2. 把现有 SA 和 user 加入 ReadOnly / Writable Group<br/>（客户）"]
        B --> V["3. 为 Group 授予表的读权限（BigQuery Data Viewer）<br/>grant_table_viewer.py"]
        V --> C["4. 为现有 SA 和 user 所在的 ReadOnly / Writable Group 设置 FILTER TRUE 规则<br/>apply_bypass_rls.py"]
    end
    subgraph S2["第二阶段：新增 SA / user 细粒度行级权限"]
        D["5. 创建新增 SA（含 Copilot SA）<br/>（客户）"] --> E["6. 为 Copilot SA 赋予扮演权限<br/>（客户）"]
        E --> F["7. 把新增账号加入 Copilot Group，在条件表中登记可见范围<br/>（客户）"]
        F --> G["8. 为 Copilot Group 在每张表上设置一条按条件表过滤的规则<br/>apply_copilot_rls.py"]
    end
    subgraph S3["应急"]
        H["9. 回退<br/>rollback_rls.py"]
    end
    C --> D
    G -.-> H
```

**为什么分两个 Group**：BigQuery 的 RLS 一旦在表上建了第一条规则，**没有被任何规则授权的账号会查到 0 行**。
所以先用第 4 步给现有 SA 和 user 所在的 Group 建「全部可见」（`FILTER USING (TRUE)`）的规则，保证现有生产不受影响；
再用第 8 步给新增账号所在的 Copilot Group 建按条件表过滤的规则。

**为什么第 8 步是 Group 级别**：每张表最多 400 条规则（BigQuery 硬限制）。客户已有 457 个新增账号，按账号建规则会超限。
现在每张表只给 Copilot Group 建**一条**规则；过滤条件里按 `SESSION_USER()`（当前查询者）实时查条件表，
所以同一个 Group 里的 A 只看 region = US、B 只看 region = JP，互不影响。**新增账号只需加入 Group 并在条件表加一行，无需重跑脚本。**

## 文件清单

| 文件 | 说明 |
|---|---|
| `list_principals.py` | 第 1 步：列出指定组织 / 项目下的全部主体（SA、user、Group 等，不看角色；白名单候选），输出 CSV |
| `apply_bypass_rls.py` | 第 4 步：为一个白名单 Group 在目标表上设置 `FILTER USING (TRUE)` 规则 |
| `apply_copilot_rls.py` | 第 8 步：为 Copilot Group 在每张表上设置一条按条件表过滤的规则 |
| `rollback_rls.py` | 第 9 步：删除目标表上的 RLS 规则（按主体 / 规则名 / 全部） |
| `grant_table_viewer.py` | 第 3 步：给多个 Group 统一授予多张表的表级 BigQuery Data Viewer（读权限） |
| `list_table_readers.py` | 上线前评估（不占步骤编号）：列出指定表的读者（四层授权中角色含 `bigquery.tables.getData` 的主体，Group 展开一层），输出 CSV |
| `rls_core.py` | 纯逻辑：参数解析、规则命名、DDL 生成、计划（CREATE / NOOP / REPLACE）、CSV |
| `gcp_ops.py` | GCP 调用：BigQuery / IAM / Resource Manager / Cloud Identity / Admin SDK，含重试、限速、并行 |
| `gcp_auth.py` | 凭证：自动确定执行账号与 quota 项目，token 自动刷新 |
| `tests/` | 单体 / 系统 / 功能 / 性能 / 稳定性测试，见 [TESTING.md](TESTING.md) |

## 快速开始

```bash
# 1. Python 3.9 以上（3.9 与 3.13 均已实测）
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt          # google-auth, google-api-python-client, google-cloud-bigquery

# 2. 登录执行账号，并设置默认项目（作为 quota 项目）—— 各一次即可
gcloud auth login admin@your-domain.com
gcloud config set project your-quota-project

# 3. 先演练（默认不做任何变更），确认日志后加 --apply 执行
python apply_bypass_rls.py --group group_existingsa_read@trip.com \
    --registry-table trip-bq-admin.bq_auth.adm_user_mem_copilot_tb
python apply_bypass_rls.py --group group_existingsa_read@trip.com \
    --registry-table trip-bq-admin.bq_auth.adm_user_mem_copilot_tb --apply
```

### 执行账号与 quota 项目（全部脚本相同，均可不写）

| 项 | 确定顺序 | 都取不到时 |
|---|---|---|
| 执行账号 | `--gcloud-account` → gcloud 当前活动账号（`gcloud auth login` 后的那个）→ application-default 凭证 | 退出码 2，提示 `gcloud auth login <账号>` |
| quota 项目 | `--quota-project` → gcloud 默认项目（`gcloud config set project`）→ application-default 凭证里的 quota 项目 | 退出码 2，提示 `gcloud config set project <项目ID>` |

每次运行开头打印一行 `[AUTH] 执行账号: …（来源）；quota 项目: …（来源）`，便于确认。

## 通用约定

| 项 | 约定 |
|---|---|
| 默认演练 | 四个会做变更的脚本（grant_table_viewer、apply_bypass、apply_copilot、rollback）默认**只演练**（打印将执行的变更，不做变更）；加 `--apply` 才执行。list_principals、list_table_readers 只读 |
| 列表参数 | `--tables` / `--datasets` / `--projects` / `--principals` / `--policy-names` / `--organizations`：值可直接写（逗号或空格分隔），也可写 **`.csv` 文件**（单列、无表头、每行一个值；空行忽略；不支持注释），可混用；**同一参数写多次会累加** |
| `.csv` 判定 | 以 `.csv` 结尾（不区分大小写）且没有被反引号包住即当作文件；文件不存在 → 退出码 2 |
| 表名写法 | 参数和参数文件中一律 `project.dataset.table`（必须三段），**反引号可选**（可直接从 SQL / 控制台复制，如 `` `trip-prod.dw.orders` ``）；**不接受** `project:dataset.table`。数据集 `project.dataset`，同样反引号可选。（在 shell 里写反引号要加引号：`--tables '`p.d.t`'`） |
| 其它值 | 组织 = 数字 ID；项目 = Project ID；主体 = 邮箱 |
| 参数不可缩写 | 如 `--table` 不会被当作 `--tables`；已删除的旧参数传入即退出码 2 |
| `--parallel` | 同时处理的表数，默认 16；同一张表上的操作始终顺序执行。实测 32 以内吞吐线性增长、无后端错误，**建议不超过 32** |
| 逐表判断 | 无同名规则 → `[CREATE]`；同名且内容相同 → `[NOOP]`；同名但内容不同 → `[REPLACE]`（打印被覆盖的旧内容）。**重跑是安全的**：已正确的表全部 NOOP |
| 中断 | Ctrl-C：取消还没开始的表，等正在执行的几条 DDL 结束后退出（退出码 130）。每条 DDL 是原子的，不会留下半条规则；**重跑即可补齐** |
| 错误输出 | 不输出 Python 堆栈，打印 `[ERROR] <类型>: <信息>`（设 `RLS_DEBUG=1` 可看完整堆栈） |
| 暂时性错误 | 速率限制 / 后端错误 / 网络超时自动指数退避重试（总计 300 秒内） |
| 输出 CSV | UTF-8 BOM（Excel 可直接打开）；单元格做公式注入防护 |
| 运行日志 | 全部脚本每次运行都把屏幕输出**原样**另存到 **当前目录下的 `logs/<脚本名>_<YYYYMMDD_HHMMSS>.log`**（目录不存在自动创建；同一秒重名加 `_2`；永不覆盖、不自动清理）。`--log-dir <目录>` 可改保存位置。第一行 `[LOG] 日志文件: …` 提示文件位置；日志文件建不了时只打印 `[WARN]`，脚本照常运行。参数写错导致 argparse 报错、或 `--help` 时不生成。日志含账号邮箱 / 表名，`.gitignore` 已忽略 |

**退出码**（全部脚本相同）：

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 部分失败或数据有问题（其余照常处理）：DDL 失败、验证失败、登记表记录冲突 / 表名格式不对、登记的表不存在、条件表数据不规范、部分范围读取失败等 |
| 2 | 参数错误（含 apply_bypass 传入已删除的 `--tables` / `--datasets` / `--projects`）/ 登记表不可用 / 条件表缺 `status` 列或类型不对 / 无法确定执行账号或 quota 项目 / 执行时第一张表即报 Group 不存在 —— **未做任何变更** |
| 130 | 被用户中断（Ctrl-C） |

**日志前缀**：`[LOG]` 运行日志文件位置；`[AUTH]` 账号；`[SCAN]` 目标范围；`[CREATE]` / `[NOOP]` / `[REPLACE]` / `[DROP]` / `[REMOVE]` 逐表计划（`[REMOVE]`：rollback 只从规则里去掉主体）；`[PRINCIPALS]` 共享规则的授权对象；`[SKIP]` 跳过（附原因）；
`[NOTE]` 提示（不影响退出码）；`[WARN]` 数据问题（退出码 1）；`[ERROR]` 失败；`[VERIFY-OK]` / `[VERIFY-FAIL]` 挂载后验证；`[VISIBLE]` 回退后可见行数；`[retry]` 自动重试；结尾 `=====` 之间为汇总。

**规则命名**（脚本按名字识别自己建的规则）：

| 脚本 | 规则名 |
|---|---|
| apply_bypass_rls.py | `--group`：`rls_bypass_full_access_<Group 邮箱，小写，非字母数字换成 _>`，如 `rls_bypass_full_access_group_existingsa_read_trip_com`；`--principals`：`rls_bypass_full_access_<--policy-name>` |
| apply_copilot_rls.py | `rls_copilot_<Group 邮箱，同上>`，如 `rls_copilot_group_copilot_trip_com` |

## 客户维护的三张表

> 建议放在**独立的数据集**（如 `trip-bq-admin.bq_auth`），只允许客户的权限系统写入；并在登记表中把这三张表登记为 `rls_enabled = 0`（不设置 RLS），否则 Copilot 规则里的子查询会读不到条件表。

### 条件表 `adm_user_mem_copilot_condition`（apply_copilot 读取）

每个新增 SA / user 一行，规定它能看到的维度值。

| 列 | 类型 | 说明 |
|---|---|---|
| `id` | STRING | 主键（不参与过滤） |
| `sa` | STRING | 账号邮箱：**小写、裸邮箱**（不带 `user:` / `serviceAccount:` 前缀），与 `SESSION_USER()` 精确比较 |
| `status` | INT64（**必须有**） | **只有 `status = 1` 的行生效**；0 / NULL / 其它值的行等同不存在（该账号查到 0 行）。改 `status` 立即生效，无需重跑脚本。缺少该列或类型不是 INT64 → `[ERROR]`，退出码 2，未做任何变更 |
| `region`、`prdtype`、`refername` … | `ARRAY<STRING>`（REPEATED） | **维度**：除 `id`、`sa`、`status` 外的全部 `ARRAY<STRING>` 列都是维度（运行时读取表结构，以后加列不用改代码）；**NULL / 空数组 = 该维度全部可见** |
| 其它非数组列 | — | 不是维度，不参与过滤 |

### 映射表 `adm_user_mem_copilot_tb_col_mapping`（apply_copilot 读取）

| 列 | 说明 |
|---|---|
| `table_name` | 业务表 `project.dataset.table`（只写 `dataset.table` 时项目默认取映射表所在项目） |
| `col_name` | 该业务表里的真实列名（不同表可以不同，如 `region` / `market`；支持 `a.b` 嵌套字段） |
| `to_name` | 对应的维度名，必须等于条件表某个维度列名；一张表可有多行 = 多个维度（多维度之间 AND） |

### 登记表 `adm_user_mem_copilot_tb`（apply_bypass、apply_copilot 读取）

| 列 | 说明 |
|---|---|
| `table_name` | 表名，**按原始字符串精确比较**（不做大小写 / 空格 / 反引号规范化），应写 `project.dataset.table`（反引号可选） |
| `rls_enabled` | `1` = 设置 RLS；其它值（0 / NULL / …）= 不设置 |
| `status` 等 | 脚本不读（登记表的 `status` 与条件表的 `status` 无关） |

apply_bypass **只处理**登记表中 `rls_enabled = 1` 的表（不扫描项目 / 数据集）；apply_copilot 用它与映射表取交集。
同一 `table_name` 有多行且 `rls_enabled` 不一致 → `[WARN]` + `[SKIP]`，退出码 1；`table_name` 不是三段格式 → apply_bypass `[WARN]` + `[SKIP]`，退出码 1。rollback_rls.py **不看**登记表（登记表改为 0 之后，正需要用它删除规则）。

---

## 脚本详解

### 1. list_principals.py：列出全部 SA 和 user（第 1 步）

列出指定组织 / 项目下的**全部主体**（SA、user、Group 以及其它授权对象），**不看角色、不判断能否读 BigQuery 表数据**，作为白名单候选，供客户审核后加入 ReadOnly / Writable Group。只读，不做任何变更。
**全部使用权威 API（不使用 Cloud Asset Inventory**——实测其 SA 搜索索引会漏账号）。

**参数**

| 参数 | 说明 |
|---|---|
| `--organizations` | 组织数字 ID（值或 .csv） |
| `--projects` | Project ID（值或 .csv）；可与组织叠加，至少给一类 |
| `--exclude-members` | 从输出中去掉这些邮箱（或 `allUsers`、`trip.com` 等原始值） |
| `--exclude-patterns` | 从输出中去掉匹配通配符的邮箱，如 `'copilot-*@*'` |
| `-o` | 输出 CSV，默认 `principals.csv` |
| `--parallel` | 并发数，默认 16 |
| `--gcloud-account` / `--quota-project` | 可选，见[快速开始](#执行账号与-quota-项目全部脚本相同均可不写) |

**从哪里列出谁**

| # | 查哪里 | `--organizations` | `--projects` |
|---|---|---|---|
| 1 | 各项目的 SA 清单（IAM `serviceAccounts.list`） | 组织下全部 ACTIVE 项目的**全部 SA**（含已禁用、没有任何授权的）；**待删除项目**也尝试列出（实测：只有**直接**在该项目上有权限的账号能列出；只靠组织层继承权限的账号会得到 404，只打 `[NOTE]`，不算错误） | 指定项目的全部 SA |
| 2 | 账号目录（Workspace / Cloud Identity） | **全部 user**（含暂停 / 归档、所有域名）和**全部 Group**（只列组名，不展开） | 不读 |
| 3 | IAM 策略（Resource Manager `getIamPolicy`） | 组织、所有文件夹、所有 ACTIVE 项目 | 指定项目及其**全部上级文件夹 / 组织**（授在上级的角色继承到本项目） |
| 4 | 数据集 ACL | 每个数据集 | 指定项目的每个数据集 |
| 5 | 表 / 视图 IAM 策略 | 每张表 / 视图 | 指定项目的每张表 / 视图 |
| 6 | 第 3–5 处出现的 Group | **展开一层**：直接成员中的 user / SA 列出；成员中的 Group 只列组名（嵌套组，不再展开） | 同左 |

第 3–5 处**列出全部授权对象，不看角色**（只有 Browser、Job User、Metadata Viewer 等读不到数据的也列出），带条件的授权同样列出（数据集 ACL 用 `accessPolicyVersion=3` 读取，`source` 标「（带条件）」）。非具体账号也写入 CSV：`domain:`（类型 `domain`）、`allUsers` / `allAuthenticatedUsers`（`public`）、`principal://` / `principalSet://`（`federated`）、`deleted:`（`deleted`，已删除账号残留的授权）。数据集 ACL 的 `projectOwners` / `projectWriters` / `projectReaders` 特殊组跳过（就是项目 IAM 中的 Owner / Editor / Viewer，第 3 处已列出）。

**授权视图 / 数据集 / 例程**（只提示）：数据集 ACL 中授权了其它项目的视图 / 数据集 / 例程读取本数据集时，能查询它们的人也能间接读到数据；这些项目不在本次扫描范围内时打印 `[NOTE]` 列出，需要的话把它们加入 `--projects` 重跑。

任何读取失败都 `[ERROR]` 并以退出码 1 结束（其余结果照常写入），绝不悄悄跳过。唯一例外：列出表之后、读取它的 IAM 之前表被删除（404）→ `[NOTE] 表已不存在（扫描期间被删除），跳过`，不影响退出码（表已不存在，它的授权也随之失效）。

**展不开的 Group**（第 6 处）：照样写入 CSV，`source` 末尾注明未展开，按域名分两类：

| Group | 处理 | 退出码 |
|---|---|---|
| 外部域（不属于本组织域名）：Cloud Identity 不允许读取其它组织的 Group，超级管理员也读不到 | `[NOTE]`，`source` 末尾「（外部域，未展开）」 | 不影响 |
| 本组织域名的 Group 读不到（多半缺「群组 → 读取」权限），或展开出错（API 未启用、限流重试用尽等） | `[ERROR]`，`source` 末尾「（未能展开）」 | 1 |

本组织域名 = 组织的主域名（组织显示名称）+ 账号目录里 user 的域名（只在组织范围）+ 跑脚本账号的域名（SA 除外），日志 `[DOMAIN]` 行列出。只指定项目时不读账号目录，辅助域名（如 `ctrip.com`）的 Group 会按外部域处理（照样写入 CSV）。

**输出**：CSV 三列 `email, principal_type, source`：

| 列 | 内容 |
|---|---|
| `email` | 邮箱；非邮箱的主体写原始值，如 `trip.com`、`allAuthenticatedUsers`、`principalSet://…`、`deleted:user:a@trip.com?uid=1` |
| `principal_type` | `serviceAccount` / `serviceAgent`（Google 服务代理）/ `user` / `group` / `domain` / `public` / `federated` / `deleted` |
| `source` | 在哪里、以什么角色被找到，多处用「；」分隔，最多列 5 处（超过时写「…共 N 处」） |

`source` 的写法：`项目 SA: <项目>`（待删除项目加「（待删除项目）」）、`账号目录`、`账号目录 Group`、`组织 IAM: <角色>`、`文件夹 IAM folders/<id>: <角色>`、`项目 IAM <项目>: <角色>`、`数据集 ACL <项目.数据集>: <角色>`、`表 IAM <项目.数据集.表>: <角色>`、`Group 成员: <组>`（嵌套组加「（嵌套组，未展开）」）；带条件的授权加「（带条件）」。例如：

```
email,principal_type,source
audit@trip.com,user,组织 IAM: roles/browser
bi-sub@trip.com,group,Group 成员: bi-team@trip.com（嵌套组，未展开）
etl@trip-prod.iam.gserviceaccount.com,serviceAccount,项目 SA: trip-prod；项目 IAM trip-prod: roles/bigquery.dataEditor
partner@vendor.com,user,数据集 ACL trip-prod.dw: READER
trip.com,domain,表 IAM trip-prod.dw.orders: roles/bigquery.dataViewer
```

客户可据此判断哪些要加白名单：例如 `audit@trip.com` 只有组织 Browser（读不到数据），可以不加；`partner@vendor.com` 能读 `trip-prod.dw`，要加。

```bash
python list_principals.py --organizations 123456789012
python list_principals.py --projects trip-prod,trip-etl --exclude-patterns 'copilot-*@*' -o existing.csv
```

### 2. apply_bypass_rls.py：白名单 Group 不受行级过滤（第 4 步）

为**一个**白名单 Group 在目标表上建 `FILTER USING (TRUE)` 规则：组内成员不受行级过滤、可见全部记录（前提是本来就有读表权限；**本脚本不授予读表权限**）。ReadOnly、Writable 各运行一次。

```sql
CREATE OR REPLACE ROW ACCESS POLICY `rls_bypass_full_access_group_existingsa_read_trip_com`
ON `trip-prod.dw.orders`
GRANT TO ("group:group_existingsa_read@trip.com")
FILTER USING (TRUE)
```

**参数**

| 参数 | 说明 |
|---|---|
| `--group` | 白名单 Group 邮箱，只能一个；每个 Group 一条规则。**与 `--principals` 二选一（必须且只能给一个）** |
| `--principals` | 多个主体**共用一条**规则（用来减少每张表的规则数）：每个都**必须带前缀** `user:` / `group:` / `serviceAccount:`；值或 `.csv`，可重复累加 |
| `--policy-name` | 与 `--principals` 搭配时必填：规则名后缀（小写字母、数字、下划线），脚本自动加前缀，如 `existing_all` → `rls_bypass_full_access_existing_all` |
| `--registry-table`（必填） | 登记表 `project.dataset.table`：处理其中 `rls_enabled = 1` 的**全部**表 |
| `--verify-sa` | 可选：执行后扮演该 Group 里的一个 SA 查表，300 秒内查到任意一行即通过；SA 无法扮演时立即失败 |
| `--parallel` | 默认 16 |
| `--apply` | 真正执行 |
| `--gcloud-account` / `--quota-project` | 可选 |

**目标表 = 登记表中 `rls_enabled = 1` 的全部表**：不再扫描项目 / 数据集，耗时只与登记的表数有关（项目里有几万张表也不受影响）。
`--tables` / `--datasets` / `--projects` 已删除，传入即参数错误（退出码 2）。`rls_enabled ≠ 1` 的表不处理，只在 `[SCAN]` 行汇总数量。

| 登记表中的情况 | 结果 |
|---|---|
| 登记的表不存在（如已被 drop） | `[SKIP] 表不存在`，其余表照常，退出码 1 |
| 登记了视图 | BigQuery 拒绝建规则（视图不支持 RLS），`[ERROR]`，其余表照常，退出码 1 |
| `table_name` 不是 `project.dataset.table` | `[WARN]` + `[SKIP]`，退出码 1 |
| 同一 `table_name` 多行且 `rls_enabled` 不一致 | `[WARN]` + `[SKIP]`，退出码 1 |

**多个主体共用一条规则（`--principals`）**：

```sql
CREATE OR REPLACE ROW ACCESS POLICY `rls_bypass_full_access_existing_all`
ON `trip-prod.dw.orders`
GRANT TO ("group:group_existingsa_read@trip.com", "group:group_existingsa_write@trip.com",
          "serviceAccount:etl@trip-prod.iam.gserviceaccount.com")
FILTER USING (TRUE)
```

- 任何一个主体不带前缀，或写成 `domain:` / `allUsers` / `allAuthenticatedUsers` → 整次运行拒绝（退出码 2）；`serviceAccount:` 后必须是 `*.gserviceaccount.com`。
- **完整名单**：规则的授权对象 = 本次 `--principals` 的全部。与表上现有的同名规则不同 → `[REPLACE]`，日志逐表列出 `将新增` / `将移除`（演练即可看到）。**少写的主体会被去掉**，对应账号立刻失去「全部可见」。
- 同名即覆盖，**不检查**是否与 `--group` 建的规则撞名，请自行避免。
- 主体不存在时与 `--group` 相同：第一张表即停止，退出码 2，未做任何变更。
- 从共享规则里去掉某个主体：用去掉它之后的完整名单重跑；或用 rollback_rls `--principals`（只去掉该主体，见第 4 节）。
- 一条规则可写多少个主体，BigQuery 文档未写明；实测 50 个可以。主体很多时建议先放进 Group。

**首次设置提示**：表上原本没有任何规则时，新建第一条会让其它未被授权的账号查到 0 行；这些表在日志中以 `[NOTE]` 列出（「将为以下这些表首次设置RLS规则」），只提示、不拦截。

```bash
python apply_bypass_rls.py --group group_existingsa_read@trip.com \
    --registry-table trip-bq-admin.bq_auth.adm_user_mem_copilot_tb --apply
python apply_bypass_rls.py --group group_existingsa_write@trip.com \
    --registry-table trip-bq-admin.bq_auth.adm_user_mem_copilot_tb --apply --verify-sa etl@trip-prod.iam.gserviceaccount.com
# 多个主体共用一条规则（principals.csv：单列无表头，每行一个，必须带前缀）
python apply_bypass_rls.py --policy-name existing_all --principals principals.csv \
    --registry-table trip-bq-admin.bq_auth.adm_user_mem_copilot_tb --apply
```

### 3. apply_copilot_rls.py：Copilot Group 按条件表过滤（第 8 步）

每张表给 `--group` 建**一条**规则，组内每个 SA / user 按条件表各自只看到规定的数据。

**参数**

| 参数 | 说明 |
|---|---|
| `--group`（必填） | Copilot Group 邮箱，只能一个；多个 Copilot Group 各运行一次 |
| `--condition-table`（必填） | 条件表 |
| `--mapping-table`（必填） | 映射表 |
| `--registry-table`（必填） | 登记表 |
| `--tables` | 可选：只处理这些表（值或 .csv） |
| `-o` | 审核 CSV，默认 `copilot_rls_plan.csv` |
| `--parallel` / `--apply` / `--gcloud-account` / `--quota-project` | 同上 |

**处理逻辑**

1. **维度** = 条件表中除 `id`、`sa`、`status` 外的 `ARRAY<STRING>` 列；条件表必须有 `status` 列（INT64），**只有 `status = 1` 的行生效**（缺列或类型不对 → `[ERROR]`，退出码 2，未做任何变更）。
2. **选表**：映射表中 `to_name` 属于维度的行（一张表多行 = 多个维度）∩ 登记表 `rls_enabled = 1`；未开启 / 未登记的表 `[SKIP]`；登记为开启但没有任何校验维度的表 `[SKIP]`。映射列不存在 / 是数组 / 是 RECORD → 跳过该表；表本身不存在（如已被 drop）→ `[SKIP] 表不存在`，其余表照常，退出码 1。
3. **每张表一条规则**，`GRANT TO ("group:<group>")`，过滤条件与客户 sample 写法相同——每个维度一段、多段 AND，每个子查询都带 `c.status = 1`：

```sql
CREATE OR REPLACE ROW ACCESS POLICY `rls_copilot_group_copilot_trip_com`
ON `trip-prod.dw.orders`
GRANT TO ("group:group_copilot@trip.com")
FILTER USING (
  (`region` IN (SELECT v FROM `trip-bq-admin.bq_auth.adm_user_mem_copilot_condition` AS c, UNNEST(c.region) AS v
                WHERE c.status = 1 AND c.sa = SESSION_USER())
   OR EXISTS (SELECT 1 FROM `trip-bq-admin.bq_auth.adm_user_mem_copilot_condition` AS c
              WHERE c.status = 1 AND c.sa = SESSION_USER() AND (c.region IS NULL OR ARRAY_LENGTH(c.region) = 0)))
  AND
  (`prd_type` IN (SELECT v FROM `…condition` AS c, UNNEST(c.prdtype) AS v WHERE c.status = 1 AND c.sa = SESSION_USER())
   OR EXISTS (SELECT 1 FROM `…condition` AS c WHERE c.status = 1 AND c.sa = SESSION_USER() AND (c.prdtype IS NULL OR ARRAY_LENGTH(c.prdtype) = 0)))
)
```

（`col_name` 来自映射表，`c.<维度>` 来自 `to_name`；非 STRING 列自动 `CAST(... AS STRING)`。）

**什么时候需要重跑**

| 变化 | 是否重跑 |
|---|---|
| 新增账号（加入 Group + 条件表加一行） | **不用** |
| 修改某账号的可见范围（改条件表） | **不用**（实时生效） |
| 撤销账号（移出 Group、删除条件表行，或把 `status` 改为非 1） | **不用** |
| 恢复账号（`status` 改回 1） | **不用** |
| 新增业务表、改映射维度、登记表开启新表、条件表新增维度列 | 要（只会 CREATE / REPLACE 有变化的表，其余 NOOP） |

**账号生效的前提**（脚本不检查，由客户维护）：① 账号在 `--group` 里；② 条件表里有该账号 `status = 1` 的行；③ `--group` 对条件表有读权限（BigQuery 以查询者身份执行子查询；因此组内成员能读到整张条件表）。

**数据校验**（只提醒，规则照建；**只看 `status = 1` 的行**）：条件表 `sa` 值非小写 / 有首尾空白 / 带前缀 / 不是邮箱（这些账号永远匹配不到，查到 0 行）、同一 `sa` 多行（各维度独立判断会出现交叉组合）→ `[WARN]`、退出码 1；没有 `status = 1` 的行 → `[NOTE]`。另打印 `[NOTE] 条件表共 N 行，其中 status = 1 的 M 行生效`。

**输出**：审核 CSV，每张表一行，只含 CREATE / REPLACE：`table, policy_name, action, dimensions, filter, note`（执行模式另加 `result`）；REPLACE 时 `note` 记录旧内容。

```bash
python apply_copilot_rls.py --group group_copilot@trip.com \
    --condition-table trip-bq-admin.bq_auth.adm_user_mem_copilot_condition \
    --mapping-table   trip-bq-admin.bq_auth.adm_user_mem_copilot_tb_col_mapping \
    --registry-table  trip-bq-admin.bq_auth.adm_user_mem_copilot_tb            # 演练，看 copilot_rls_plan.csv
python apply_copilot_rls.py ...同上... --apply
```

> [!NOTE]
> 表上原本没有任何规则时，Copilot 规则会让现存账号查到 0 行（日志 `[NOTE]` 列出这些表）。正常流程中第 4 步已为现存账号的 Group 建好 bypass 规则；如有遗漏，用 apply_bypass_rls.py 补上即可。

### 4. rollback_rls.py：回退（第 9 步）

删除目标表上的 RLS 规则，或从规则里去掉指定主体。

| 参数 | 说明 |
|---|---|
| `--tables` / `--datasets` / `--projects` | 目标范围（必填至少一类，可叠加） |
| `--principals` | 邮箱（Group / SA / user 均可，不分类型，不用写前缀）：授权对象里含这些邮箱的规则（能覆盖手工建的规则）——**只从规则里去掉这些主体**（`[REMOVE]`），规则的授权对象全部命中时才删除整条（`[DROP]`） |
| `--policy-names` | 规则名：删除整条规则 |
| `--verify-sa` | 可选：删除后扮演该 SA 逐表查询，打印「可见 N 行 / 表共 M 行」，只报告不判定 |
| `--parallel` / `--apply` / `--gcloud-account` / `--quota-project` | 同上 |

- `--principals` 与 `--policy-names` 同时给出时取**交集**（只在这些规则里去掉主体）；**两者都不给 = 删除目标表上的全部规则**。
- `[REMOVE]`：用**原过滤条件**和剩余主体重建这条规则（`CREATE OR REPLACE`），例如从 apply_bypass_rls `--principals` 建的共享规则里去掉一个账号，其余账号不受影响。只授权给一个对象的规则（`--group` 建的规则、Copilot 规则）仍整条删除。剩余主体里有脚本无法写进 `GRANT TO` 的值（`principalSet://`、`allUsers`、`deleted:` 等）→ 这条规则 `[ERROR]`、不动它，退出码 1。
- 某张表的规则将被全部删除时（删除后所有有读表权限的账号都能看到全部数据），日志 `[NOTE]` 列出，只提示不拦截；此时用 `DROP ALL ROW ACCESS POLICIES`。
- 演练和执行都逐条打印被删除 / 被去掉主体的规则的完整内容（表、规则名、授权对象、过滤条件）和 DDL，可代替备份用于事后追查。

```bash
python rollback_rls.py --datasets trip-prod.dw --principals group_copilot@trip.com --apply        # 撤销 Copilot 规则
python rollback_rls.py --tables tables.csv --policy-names rls_bypass_full_access_group_existingsa_read_trip_com --apply
python rollback_rls.py --tables tables.csv --apply                                                 # 删除这些表上的全部规则
python rollback_rls.py --tables tables.csv --principals etl@trip-prod.iam.gserviceaccount.com --apply  # 从共享规则里只去掉这个 SA
```

### 5. grant_table_viewer.py：给 Group 统一授予表级读权限（第 3 步）

给一个或多个 Group 授予一批表的**表级** BigQuery Data Viewer（`roles/bigquery.dataViewer`）。新增业务表后重跑即可，已授权的表 `[NOOP]`。

| 参数 | 说明 |
|---|---|
| `--groups`（必填） | Group 邮箱：裸邮箱，不带 `group:` 前缀，不能是 SA；可写多个、可写 `.csv`、可重复累加 |
| `--tables` / `--datasets` / `--projects` | 目标范围，至少给一类，可叠加；数据集 / 项目展开为其中全部**普通表**（视图不包括；显式写在 `--tables` 里的视图照样授权） |
| `--parallel` / `--apply` / `--gcloud-account` / `--quota-project` / `--log-dir` | 同上 |

- 角色固定为 `roles/bigquery.dataViewer`；**只看这张表自己的 IAM**（数据集 / 项目层级已有的授权不读、不改）。
- 逐表：所有 Group 都已在无条件的 dataViewer 授权里 → `[NOOP]`；否则 `[GRANT] <表>: 新增 [...]；已有 [...]`，只加缺少的。其它角色、其它成员原样保留（BigQuery 表级 IAM 只支持 v1 策略，没有条件授权）。
- 并发修改冲突（etag）→ 重新读取、重新合并后重试；表不存在 → `[SKIP]`、退出码 1；其它失败 → `[ERROR]`、其余照常、退出码 1。
- Group 不存在：与 apply_bypass 相同，第一张需要变更的表即停止，退出码 2，未做任何变更。
- **不看登记表、不检查 RLS**：表上还没有任何 RLS 规则时，授权后 Group 成员能看到全部数据；有规则时只能看到规则允许的行。
- **不提供撤销**（需要时在控制台或用 `bq remove-iam-policy-binding` 手工处理）。
- 配额：每张表读、写 IAM 各一次，受 BigQuery IamPolicy 配额限制（脚本自动限速，约每分钟 700 张表）。范围很大时，考虑改为数据集级授权。
- 不输出 CSV，运行日志即记录。

```bash
python grant_table_viewer.py --groups group_high@trip.com,group_low@trip.com --tables tables.csv            # 演练
python grant_table_viewer.py --groups groups.csv --datasets trip-prod.dw --apply                            # 执行
```

### 6. list_table_readers.py：查看指定表的读者（上线前评估）

大规模推广 RLS 之前，先弄清楚**指定的表现在有哪些人能读数据**。从表出发扫描四层授权，列出角色含 `bigquery.tables.getData` 的全部主体；Group 展开一层，定位到具体的 SA / user。只读，不做任何变更；不属于 9 个步骤，随时可以运行。

| 参数 | 说明 |
|---|---|
| `--tables`（必填） | `project.dataset.table`（值或 `.csv`，可混用、自动去重） |
| `-o` | 输出 CSV，默认 `table_readers.csv` |
| `--parallel` / `--gcloud-account` / `--quota-project` / `--log-dir` | 同上 |

**扫描哪里**（授在上层的角色继承到表；每个上级 / 项目 / 数据集 / 角色 / Group 只读一次，多张表共用）：

| 层 | 怎么读 |
|---|---|
| 组织 / 文件夹 IAM | `getAncestry` 找到表所在项目的全部上级，逐个 `getIamPolicy` |
| 项目 IAM | `getIamPolicy` |
| 数据集 ACL | `datasets.get`（含带 IAM 条件的条目） |
| 表 IAM | `tables.getIamPolicy`（每张表一次，与其它脚本共用 1200 次/分钟限速：1000 张表约 1 分钟） |

**怎样算「能读」**：角色含 `bigquery.tables.getData`。

| 角色 | 判断 |
|---|---|
| 预定义角色（Data Viewer / Data Editor / Data Owner / BigQuery Admin 等）、自定义角色 | 读取角色定义的权限列表（每个角色只读一次）。Job User、Metadata Viewer、BigQuery User 等**不列** |
| **已删除**（删除后 7 天内仍可读到，`deleted = true`）或**不存在**（404）的自定义角色 | **不算**：绑定到它的授权不生效（7 天内恢复会重新生效）；`[NOTE]` 提示，其成员不列入 |
| **读不到定义**的自定义角色（403 无权读取，多半缺 `iam.roles.get`；或限流重试用尽等其它原因） | 按「能读」处理（宁可多列），`[WARN]` 提示，`source` 末尾标「（角色定义读不到，按能读列出）」，不影响退出码。测试环境实测：缺组织层 Security Reviewer 时同一张表多列了 9 个主体 |
| 基本角色 Owner / Editor / Viewer | 按「能读」处理：IAM 权限里没有 getData，但数据集 ACL 默认带特殊组 `projectOwners` / `projectWriters` / `projectReaders`，借此能读表。**数据集手工删掉了这些特殊组时会多列** |
| 数据集旧式 ACL 的 READER / WRITER / OWNER | 等同 Data Viewer / Data Editor / Data Owner。在数据集上授予的预定义 Data Viewer / Data Editor / Data Owner，读回来也显示为这三个名字（含带条件的授权，实测），所以 `source` 里看到的是 `READER` 等，与 Console 中显示的角色名不同 |

带条件的授权同样列出，`source` 标「（带条件）」（**不判断条件是否成立**）；数据集 ACL 用 REST `datasets.get?accessPolicyVersion=3` 读取，否则 BigQuery 会把带条件的条目返回为 `<角色>_withcond_<hash>`（万一仍读到这种写法，脚本会还原成原始角色并标注）。非具体账号照样写入：`domain` / `public` / `federated` / `deleted`（同 list_principals）。

**Group**：授权中出现的 Group 展开一层——直接成员中的 user / SA 列出，`source` 注明经由哪个 Group 以及**该 Group 在这张表上的权限来源**；成员中的 Group 只列组名（嵌套组，不再展开）；Group 本身也单独成行。
**展不开的 Group 一律只提示、不影响退出码**（不论原因：外部域、已删除、执行账号没有「群组 → 读取」权限、Cloud Identity API 未启用、限流重试用尽等）：照样写入 CSV，`source` 末尾注明「未展开：原因」，结尾按原因分类汇总。

> [!WARNING]
> 如果 quota 项目没启用 Cloud Identity API、或执行账号没有「群组 → 读取」权限，**所有 Group 都展不开、但退出码仍是 0**。请看结尾的 `[NOTE] N 个 Group 未展开：…` 汇总行，原因是「Cloud Identity API 未在 quota 项目启用…」或「无权读取…」时，修正配置后重跑。

**授权视图 / 数据集 / 例程**（只提示）：表所在数据集的 ACL 授权了视图 / 数据集 / 例程时打 `[NOTE]`，并以 `authorizedView` / `authorizedDataset` / `authorizedRoutine` 单独成行；**不展开它们的读者**（能读到哪些行列取决于视图 SQL，需人工判断）。

**输出**：CSV 四列 `table, email, principal_type, source`，每行一个「表 × 主体」，按表、再按类型（SA → 服务代理 → user → group → 其它 → 授权对象）和 email 排序；`source` **全部列出、不截断**。结束时屏幕打印每张表的主体数。

```
table,email,principal_type,source
trip-prod.ods.orders,etl@trip-prod.iam.gserviceaccount.com,serviceAccount,项目 IAM trip-prod: roles/bigquery.dataViewer；表 IAM: roles/bigquery.dataEditor
trip-prod.ods.orders,alice@trip.com,user,Group 成员: bi-team@trip.com（该组：项目 IAM trip-prod: roles/viewer）
trip-prod.ods.orders,bob@trip.com,user,组织 IAM organizations/123456789012: roles/bigquery.admin
trip-prod.ods.orders,bi-team@trip.com,group,项目 IAM trip-prod: roles/viewer
trip-prod.ods.orders,sub-team@trip.com,group,Group 成员: bi-team@trip.com（该组：项目 IAM trip-prod: roles/viewer）（嵌套组，未展开）
trip-prod.ods.orders,partner@partner.com,group,数据集 ACL trip-prod.ods: READER（未展开：无权读取或不存在（含外部域的 Group））
trip-prod.ods.orders,trip-prod.mart.v_orders,authorizedView,数据集 ACL trip-prod.ods: 授权视图
```

`source` 的位置写法：`组织 IAM organizations/<id>`、`文件夹 IAM folders/<id>`、`项目 IAM <项目>`、`数据集 ACL <项目.数据集>`、`表 IAM`、`Group 成员: <组>（该组：…）`；只列含 getData 的角色（同一主体在别处的 Job User 等不写）。

| 情况 | 结果 |
|---|---|
| 表不存在 / 表所在数据集不存在 | `[SKIP]`，其余表照常，退出码 1 |
| 读取表 IAM / 数据集 ACL / 项目或上级 IAM / getAncestry 失败 | `[ERROR]`，其余层与其余表照常写入，退出码 1 |
| Group 展不开、自定义角色读不到定义 | `[NOTE]` / `[WARN]`，退出码 0 |

**结尾汇总**（有才打印）：`[NOTE] N 个角色已删除 / 不存在（其成员未列入）`；`[WARN] N 个角色无权读取（HTTP 403；…多半缺少组织层 Security Reviewer）`；`[WARN] N 个角色因其它原因读不到定义`；`[NOTE] N 个 Group 未展开：<原因> n`。

**不评估**：IAM 条件是否成立；IAM 拒绝策略（deny policy）与主体访问边界；表上已有的行级规则（能读 ≠ 能看到全部行）；授权视图 / 数据集 / 例程的读者；Analytics Hub 链接数据集的订阅者。

**运行者权限**（只读）：组织层 **Browser**、**Security Reviewer**、**BigQuery Metadata Viewer**；quota 项目启用 `cloudresourcemanager`、`iam`、`bigquery`、`cloudidentity` 并有 **Service Usage Consumer**；可选 Workspace「群组 → 读取」（展开 Group）。

```bash
python list_table_readers.py --tables trip-prod.ods.orders,trip-prod.ods.users
python list_table_readers.py --tables tables.csv -o readers.csv
```

---

## 权限要求汇总

与 [RUNBOOK 0.2](RUNBOOK.md#02-授予跑脚本的-user--sa-权限一次) 一致：跑脚本的 user / SA 被授予下面这些权限后，便可运行全部脚本（第 1、3、4、8、9 步的五个脚本已在测试环境用新建、无任何权限的 user 和 SA 各实测一遍；list_table_readers 只需其中第 1、3、4 行，Groups → Read 可选）。

| # | 在哪里 | 授予跑脚本的 user / SA | 用于 |
|---|---|---|---|
| 1 | quota 项目（APIs & Services） | 启用 API：`cloudresourcemanager`、`iam`、`bigquery`、`cloudidentity`、`admin`、`iamcredentials` | 全部脚本 |
| 2 | admin.google.com（Workspace / Cloud Identity） | 自定义管理员角色，只勾 **Users → Read**、**Groups → Read** | 第 1 步：列出账号目录中的 user 和 Group、展开 Group 成员 |
| 3 | 组织层级 IAM | **Browser**、**Security Reviewer**、**BigQuery Metadata Viewer** | 第 1 步：遍历项目、列出 SA、读取各层级 IAM 与 BigQuery 授权；读取自定义角色的定义（list_table_readers 判断能否读表） |
| 4 | quota 项目 IAM | **Service Usage Consumer** | 全部脚本：以 quota 项目的名义调用 API（缺少时所有调用报 403 `USER_PROJECT_DENIED`） |
| 5 | quota 项目 IAM | **BigQuery Job User** | 第 4、8、9 步：运行查询与 DDL |
| 5 | 业务表所在项目（或数据集） | **BigQuery Data Owner** | 第 3 步：读写表级 IAM（`bigquery.tables.getIamPolicy` / `setIamPolicy`）；第 4、8、9 步：创建、修改、删除行级规则 |
| 5 | 三张控制表所在项目（或数据集） | **BigQuery Data Viewer** | 第 4、8 步：读取登记表、条件表、映射表 |
| 6 | 登录方式 | user：`gcloud auth login`；SA：由运维人员扮演（需对该 SA 有 Service Account Token Creator，`gcloud config set auth/impersonate_service_account <SA>`），或在挂载该 SA 的 GCE 虚拟机 / Cloud Run 上运行 | 全部脚本 |

可选：使用 `--verify-sa` 或按 RUNBOOK「验收」以某个 SA 身份查表时，需在该 SA 上给跑脚本的 user / SA 授予 **Service Account Token Creator**。

## 安全须知（信任边界）

- **条件表 / 映射表 / 登记表是 RLS 的控制平面**：谁能写这三张表，谁就能决定每个 Copilot 账号看到哪些行、哪些表设置 RLS。必须只允许客户的权限系统写入。
- **维度为空数组 = 该维度全部可见**：录入失误会放大权限，审核条件表时要特别注意。
- 账号不在条件表中 → 0 行（安全的默认）；条件表 `sa` 大小写不一致 → 0 行（`[WARN]` 提醒）。
- 规则按名字识别：手工创建 / 改名的规则不在 apply_* 的识别范围内；rollback `--principals` 按授权对象匹配，能覆盖手工规则。
- 视图不支持 RLS；直接列出视图会在该表上失败（退出码 1），不影响其它表。

## 限制与注意事项

- **Copilot Group 成员能读整张条件表**：规则里的子查询以查询者身份执行，所以 Copilot Group 必须有条件表的读权限，组内每个账号因此都能看到所有账号的可见范围。这是 BigQuery 子查询规则的固有特性（被规则引用的表不能再加 RLS），请知悉。
- **REPLACE 时有极短的无过滤窗口**：规则内容变化时脚本用 `CREATE OR REPLACE ROW ACCESS POLICY` 覆盖。若该表上只有这一条规则，BigQuery 官方说明替换瞬间可能短暂不过滤。首次设置或 NOOP 不受影响；如需避免，可在业务低峰执行。
- **rollback 不要与 apply 同时对同一批表运行**：rollback 先读取规则再删除，「这张表的规则将被全部删除」的判断在读取时做出；同时有 apply 在建规则时，判断可能与执行时的实际情况不一致。
- **list_principals 的覆盖范围**：嵌套组只列组名，其成员不逐个列出；用公司域名注册、但不受公司管理的个人 Google 账号（不在账号目录里）只有出现在授权记录或 Group 成员中时才会列出——完整名单请管理员在 Admin 控制台的「非受管用户转移工具」中导出；用 `--projects` 跑时，通过 `domain:` 授权的 user 只体现为一行 `domain`；不扫描 Analytics Hub 订阅（linked dataset）和其它组织中的授权视图。
- **映射表 `col_name` 不区分大小写**：与 BigQuery 列名规则一致（`Region` 与 `region` 视为同一列），生成的过滤条件使用表中的真实写法。
- **Group 写错或刚创建尚未同步**：执行时 BigQuery 报「Group … does not exist」，脚本不再等待重试——第一张需要变更的表失败即停止，其余表都不执行（退出码 2，未做任何变更）。Group 刚创建或刚改过成员时，等几分钟后重跑即可。演练不执行 DDL，发现不了这类问题。

## 审计日志

脚本自己的运行过程（含被跳过的表及原因）保存在运行日志 `logs/*.log`（见[通用约定](#通用约定)）；**实际执行的**规则变更另由 BigQuery 自带的 Cloud Audit Logs 记录（管理活动日志，始终开启、免费、保留 400 天）。
在 Logs Explorer（表所在项目）中查询：

```
protoPayload.serviceName="bigquery.googleapis.com"
(protoPayload.metadata.rowAccessPolicyCreation:* OR protoPayload.metadata.rowAccessPolicyChange:*
 OR protoPayload.metadata.rowAccessPolicyDeletion:*)
```

或命令行：

```bash
gcloud logging read 'protoPayload.serviceName="bigquery.googleapis.com" AND protoPayload.metadata.rowAccessPolicyDeletion:*' \
    --project trip-prod --freshness 7d \
    --format='value(timestamp,protoPayload.resourceName,protoPayload.authenticationInfo.principalEmail)'
```

## 环境变量

| 变量 | 默认 | 作用 |
|---|---|---|
| `RLS_DEBUG` | 未设置 | 设为 `1` 时出错打印完整 Python 堆栈 |
| `RLS_IAM_RPM` | 1200 | 读取规则授权对象（getIamPolicy）的全局限速（次 / 分钟）；BigQuery 配额为 1500 |
| `RLS_HTTP_TIMEOUT` | 120 | 单个 HTTP 请求超时（秒） |
