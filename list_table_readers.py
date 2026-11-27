#!/usr/bin/env python3
"""
列出指定表的读者（上线前评估，独立工具，不占用步骤编号）：对每张表，找出能读取其数据的全部主体，
即在下面四层授权中持有含 bigquery.tables.getData 权限角色的 SA、user、Group 等。只读，不修改任何资源。

输入:
  --tables   project.dataset.table，逗号 / 空格分隔，也可写单列无表头的 .csv 文件，可混用（去重）。

判定「能读表数据」（角色含 bigquery.tables.getData）:
  - 预定义角色（roles/bigquery.dataViewer / dataEditor / dataOwner / admin 等）与自定义角色：读取角色定义的权限列表判断
    （每个角色只读一次）。自定义角色已删除（7 天内 deleted = true）或不存在（404）：绑定到它的授权不生效 → 不算，[NOTE]；
    无权读取（403，多半缺 iam.roles.get）或其它原因读不到定义：按「能读」处理（宁可多列），[WARN]，
    source 末尾标「（角色定义读不到，按能读列出）」。
  - 基本角色 Owner / Editor / Viewer：IAM 权限里没有 getData，但数据集 ACL 默认带特殊组 projectOwners / projectWriters /
    projectReaders，借此能读表 → 一律按「能读」处理（数据集手工删掉了这些特殊组时会多列）。
  - 数据集旧式 ACL 的 READER / WRITER / OWNER：等同 dataViewer / dataEditor / dataOwner（数据集上授予的这三个预定义角色，
    读回来也显示为 READER / WRITER / OWNER）。

扫描的四层授权（授在上层的角色继承到表）:
  1. 组织 / 文件夹 IAM：用 getAncestry 找到表所在项目的全部上级
  2. 项目 IAM
  3. 数据集 ACL（REST datasets.get?accessPolicyVersion=3，带 IAM 条件的条目读到原始角色与条件）
  4. 表 IAM
  带条件的授权同样纳入，source 标「（带条件）」（不判断条件是否成立）。
  每个上级 / 项目 / 数据集 / 角色 / Group 只读取一次，多张表共用；每张表读一次表 IAM（与其它脚本共用 1200 次/分钟限速）。

Group 展开一层: 授权中出现的 Group 用 Cloud Identity 列出直接成员：user / SA 列出（source 注明经由哪个 Group，
  以及该 Group 在这张表上的权限来源）；成员中的 Group 只列组名（嵌套组，不再展开）。Group 本身也单独成行。
  展不开的 Group（外部域、已删除、执行账号无「群组 → 读取」权限、Cloud Identity API 未启用、限流重试用尽等）
  照样写入 CSV，source 末尾注明「未展开：原因」，只打 [NOTE]，不影响退出码；结尾按原因分类汇总。

非具体账号: domain:（domain）、allUsers / allAuthenticatedUsers（public）、principal:// / principalSet://（federated）、
  deleted:（deleted，已删除账号残留的授权）照样写入 CSV。
间接访问（只提示）: 表所在数据集的 ACL 授权了视图 / 数据集 / 例程时，打 [NOTE]，并以 principal_type =
  authorizedView / authorizedDataset / authorizedRoutine 单独成行；不展开它们的读者（能读到哪些行列取决于视图 SQL）。

不评估（需要时人工核对）: IAM 条件是否成立；IAM 拒绝策略（deny policy）与主体访问边界；表上已有的行级规则
  （能读不等于能看到全部行）；授权视图 / 数据集 / 例程的读者；Analytics Hub 链接数据集的订阅者。

输出: CSV（UTF-8 BOM，默认 table_readers.csv），四列 table, email, principal_type, source，每行一个「表 × 主体」:
  principal_type ∈ serviceAccount / serviceAgent / user / group / domain / public / federated / deleted /
                   authorizedView / authorizedDataset / authorizedRoutine；
  source 写「位置: 角色」，多处用「；」分隔，全部列出不截断，例如
    项目 IAM trip-prod: roles/viewer；数据集 ACL trip-prod.ods: READER
    Group 成员: bi-team@trip.com（该组：项目 IAM trip-prod: roles/viewer）
  按表、再按类型和 email 排序；结束时屏幕打印每张表的主体数。
运行日志: 屏幕输出原样另存到 logs/list_table_readers_<YYYYMMDD_HHMMSS>.log（--log-dir 可改目录；与其它脚本相同）。

示例:
  python list_table_readers.py --tables trip-prod.ods.orders,trip-prod.ods.users
  python list_table_readers.py --tables tables.csv -o readers.csv

执行账号与 quota 项目（与其它脚本相同）:
  账号：--gcloud-account → gcloud 当前活动账号（gcloud auth login 后的那个）→ application-default 凭证 → 报错
  quota 项目：--quota-project → gcloud 默认项目（gcloud config set project）→ application-default 凭证的 quota 项目 → 报错

运行者权限（授予执行账号，均为只读）:
  - GCP（在组织上授予）：roles/browser（getAncestry 找项目的上级）、roles/iam.securityReviewer（组织 / 文件夹 / 项目
    IAM 策略、读自定义角色定义、表 IAM 策略）、roles/bigquery.metadataViewer（读数据集 ACL）
  - 可选：Workspace / Cloud Identity「群组 → 读取」管理员权限（展开 Group；没有时 Group 只列组名并 [NOTE]）
  - quota 项目：启用 cloudresourcemanager、iam、bigquery、cloudidentity API；执行账号在该项目上有
    roles/serviceusage.serviceUsageConsumer

退出码: 0 成功（展不开的 Group、已删除 / 不存在 / 读不到定义的自定义角色都不算失败）；
        1 有表不存在 [SKIP] 或读取失败 [ERROR]（其余表照常扫描，结果仍写入 CSV）；2 参数错误
"""

import argparse
import csv
import sys
import threading

import gcp_ops as ops
import rls_core as core
from apply_bypass_rls import run_main
from gcp_auth import AuthConfigError, describe_auth, resolve_auth

_SKIP_GROUP_MEMBER_TYPES = {"SHARED_DRIVE", "CBCM_BROWSER"}      # 共享云端硬盘、Chrome 浏览器等不是主体


def build_parser():
    p = argparse.ArgumentParser(description="列出指定表的读者（角色含 bigquery.tables.getData 的主体）", allow_abbrev=False)
    p.add_argument("--tables", nargs="*", action="extend", default=[],
                   help="project.dataset.table，逗号或空格分隔；也可写单列无表头的 .csv 文件")
    p.add_argument("-o", "--output", default="table_readers.csv")
    p.add_argument("--quota-project", default=None,
                   help="quota 项目（默认 gcloud 默认项目，其次 application-default 凭证的 quota 项目）")
    p.add_argument("--parallel", type=int, default=16, help="并行读取的并发数（默认 16）")
    p.add_argument("--gcloud-account", default=None, help="执行账号（默认 gcloud 当前活动账号，其次 application-default 凭证）")
    ops.add_log_dir_arg(p)
    return p


def iam_where(resource):
    """IAM 策略所在资源 -> source 中的位置描述。"""
    kind, _, rid = resource.partition("/")
    if kind == "organizations":
        return f"组织 IAM {resource}"
    if kind == "folders":
        return f"文件夹 IAM {resource}"
    return f"项目 IAM {rid}"


UNREADABLE_ROLE_NOTE = "角色定义读不到，按能读列出"


class RoleChecker:
    """
    角色是否含 bigquery.tables.getData；同一角色只查询一次（线程安全）。
      - 正常读到：按权限判断
      - 已删除（deleted = true）/ 不存在（404）：绑定到它的授权不生效 → 不算能读，[NOTE]（gone）
      - 无权读取（403）/ 其它错误 / 无法识别的 _withcond_ 角色名：读不到定义 → 按能读处理（宁可多列），[WARN]，
        source 末尾标「（角色定义读不到，按能读列出）」（denied / other）
    """

    def __init__(self, ctx):
        self.ctx = ctx
        self._cache = {}
        self._lock = threading.Lock()
        self.gone = {}                        # 角色 -> 「已删除」/「不存在」
        self.denied = set()                   # 无权读取（403）
        self.other = set()                    # 其它原因读不到

    def note(self, role):
        """source 末尾的标注：读不到定义、按能读列出的角色返回标注文字，其余返回 None。"""
        return UNREADABLE_ROLE_NOTE if role in self.denied or role in self.other else None

    def _classify(self, role):
        """-> (是否算能读, 类别 None / gone / denied / other, 说明)。"""
        if core.WITHCOND_MARK in role:        # 严格格式的 _withcond_<hex> 已在 rls_core 还原；到这里的是无法识别的写法
            return True, "other", "无法识别的带条件角色名"
        try:
            perms, deleted = ops.role_definition(self.ctx, role)
        except Exception as e:  # noqa: BLE001
            status = getattr(getattr(e, "resp", None), "status", None)
            if status == 404:
                return False, "gone", "不存在"
            return True, ("denied" if status == 403 else "other"), ops.brief_error(e, 150)
        if deleted:
            return False, "gone", "已删除"
        return core.GET_DATA_PERMISSION in perms, None, ""

    def __call__(self, role):
        if not role:
            return False
        if role in core.BASIC_ROLES:          # 基本角色：借数据集默认 ACL 的特殊组能读表 → 按能读处理，不查定义
            return True
        with self._lock:
            if role in self._cache:
                return self._cache[role]
        ok, kind, detail = self._classify(role)
        with self._lock:
            first = role not in self._cache
            self._cache[role] = ok
            if kind == "gone":
                self.gone[role] = detail
            elif kind == "denied":
                self.denied.add(role)
            elif kind == "other":
                self.other.add(role)
        if first and kind == "gone":
            extra = "（绑定到它的授权不生效；7 天内恢复会重新生效）" if detail == "已删除" else "（绑定到它的授权不生效）"
            ops.log(f"[NOTE] 角色 {role} {detail}{extra}，其成员未列入")
        elif first and kind in ("denied", "other"):
            ops.log(f"[WARN] 读不到角色 {role} 的定义（{detail}），按「能读表数据」处理，其成员照常列出，"
                    f"source 标「{UNREADABLE_ROLE_NOTE}」")
        return ok


def _count_by_type(book):
    counts = {}
    for t in book.types.values():
        counts[t] = counts.get(t, 0) + 1
    order = {t: i for i, t in enumerate(core._READER_TYPE_ORDER)}
    return "、".join(f"{t} {n}" for t, n in sorted(counts.items(), key=lambda x: order.get(x[0], 99))) or "无"


def _main(argv):
    p = build_parser()
    args = p.parse_args(argv)
    ops.start_log_file("list_table_readers", args.log_dir)
    try:
        tables = list(dict.fromkeys(core.parse_table_arg(x) for x in core.collect_values(args.tables)))
    except (ValueError, OSError) as e:
        p.error(str(e))
    if not tables:
        p.error("请指定 --tables")
    try:
        auth = resolve_auth(args.gcloud_account, args.quota_project)
    except AuthConfigError as e:
        ops.log(f"[ERROR] {e}")
        return 2
    ops.log(describe_auth(auth))
    ctx = ops.Ctx(auth.creds, auth.project)
    workers = max(1, args.parallel)

    failed = False
    skipped = []                                       # 不存在的表
    projects = list(dict.fromkeys(core.parse_table(t)[0] for t in tables))
    datasets = list(dict.fromkeys(".".join(core.parse_table(t)[:2]) for t in tables))
    ops.log(f"[TABLES] {len(tables)} 张表，分布在 {len(datasets)} 个数据集、{len(projects)} 个项目")

    # ---- 上级文件夹 / 组织 ----
    ancestors = {}                                     # 项目 -> [上级资源，由近到远]
    for prj, res, err in ops.parallel_map(lambda x: ops.project_ancestors(ctx, x), projects, workers=workers,
                                          desc="ancestry"):
        if err:
            failed = True
            ancestors[prj] = []
            ops.log(f"[ERROR] 项目 {prj}: 读取上级文件夹 / 组织失败（需要组织层 Browser），"
                    f"继承自上级的授权未计入: {ops.brief_error(err)}")
            continue
        ancestors[prj] = res
        ops.log(f"[ANCESTOR] {prj}: " + (" → ".join(res) if res else "无上级（不在组织下）"))

    # ---- 组织 / 文件夹 / 项目 IAM（每个资源只读一次） ----
    iam_resources = list(dict.fromkeys([a for prj in projects for a in ancestors[prj]]
                                       + [f"projects/{prj}" for prj in projects]))
    iam = {}                                           # 资源 -> bindings（读取失败的不在其中）
    for res_name, res, err in ops.parallel_map(lambda r: ops.resource_iam_bindings(ctx, r), iam_resources,
                                               workers=workers, desc="iam"):
        if err:
            failed = True
            hint = "" if res_name.startswith("projects/") else "（读取文件夹 / 组织的 IAM 策略需要组织层 Security Reviewer）"
            ops.log(f"[ERROR] {res_name}: 读取 IAM 策略失败{hint}: {ops.brief_error(err)}")
            continue
        iam[res_name] = res

    # ---- 数据集 ACL ----
    acl, missing_ds = {}, set()
    for ds, res, err in ops.parallel_map(lambda d: ops.dataset_access_entries(ctx, d), datasets, workers=workers,
                                         desc="acl"):
        if err and ops.is_not_found_error(err):
            missing_ds.add(ds)
            continue
        if err:
            failed = True
            ops.log(f"[ERROR] 数据集 {ds}: 读取 ACL 失败: {ops.brief_error(err)}")
            continue
        acl[ds] = res

    # ---- 表 IAM ----
    table_iam = {}
    todo = []
    for t in tables:
        ds = ".".join(core.parse_table(t)[:2])
        if ds in missing_ds:
            skipped.append(t)
            ops.log(f"[SKIP] {t}: 数据集 {ds} 不存在")
        else:
            todo.append(t)
    for t, res, err in ops.parallel_map(lambda x: ops.table_iam_bindings(ctx, x), todo, workers=workers,
                                        desc="table_iam"):
        if err and ops.is_not_found_error(err):
            skipped.append(t)
            ops.log(f"[SKIP] {t}: 表不存在")
            continue
        if err:
            failed = True
            ops.log(f"[ERROR] 表 {t}: 读取 IAM 策略失败: {ops.brief_error(err)}")
            continue
        table_iam[t] = res
    scanned = [t for t in tables if t not in skipped]

    # ---- 角色是否含 getData（每个角色只查一次，并行预取） ----
    roles = {bd.get("role") for bds in list(iam.values()) + list(table_iam.values()) for bd in bds}
    roles |= {core.dataset_role_name(core.split_withcond(r)[0]) for entries in acl.values() for r, *_ in entries}
    roles = sorted(r for r in roles if r and r not in core.BASIC_ROLES)
    checker = RoleChecker(ctx)
    ops.parallel_map(checker, roles, workers=workers, desc="role")

    # ---- 每张表：合并四层中含 getData 的授权 ----
    books = {}
    authz_noted = set()
    for t in scanned:
        prj, dset, _ = core.parse_table(t)
        ds = f"{prj}.{dset}"
        book = core.PrincipalBook()
        for res_name in ancestors.get(prj, []) + [f"projects/{prj}"]:
            if res_name in iam:
                for v, ptype, src in core.reader_binding_members(iam[res_name], iam_where(res_name), checker, checker.note):
                    book.add(v, ptype, src)
        if ds in acl:
            where = f"数据集 ACL {ds}"
            for v, ptype, src in core.reader_acl_members(acl[ds], where, checker, checker.note):
                book.add(v, ptype, src)
            authz = core.authorized_rows(acl[ds], where)
            for ref, ptype, src in authz:
                book.add(ref, ptype, src)
            if authz and ds not in authz_noted:
                authz_noted.add(ds)
                ops.log(f"[NOTE] 数据集 {ds} 的 ACL 授权了 {len(authz)} 个视图 / 数据集 / 例程（能查询它们的人可能间接读到"
                        f"数据，需人工判断；已单独写入 CSV）：{', '.join(r for r, _, _ in authz)}")
        if t in table_iam:
            for v, ptype, src in core.reader_binding_members(table_iam[t], "表 IAM", checker, checker.note):
                book.add(v, ptype, src)
        books[t] = book

    # ---- Group 展开一层（每个 Group 只展开一次；展不开的只提示） ----
    direct_groups = {t: sorted(b.of_type("group")) for t, b in books.items()}
    all_groups = sorted({g for gs in direct_groups.values() for g in gs})

    def fetch(g):
        reasons = {}
        return ops.group_members_typed(ctx, g, reasons), reasons

    members_of, unexpanded = {}, {}                    # group -> [(email, type)]；group -> (类别, 说明)
    for g, res, err in ops.parallel_map(fetch, all_groups, workers=workers, desc="group"):
        if err:
            unexpanded[g] = ops.describe_group_error(err)
        elif res[0] is None:
            unexpanded[g] = (ops.GROUP_REASON_UNREADABLE, res[1].get(g, ops.GROUP_UNREADABLE_REASON))
        else:
            members_of[g] = res[0]
    for g in sorted(unexpanded):
        cat, detail = unexpanded[g]
        ops.log(f"[NOTE] group:{g} 未展开：{cat}（{detail}）；已作为 group 写入 CSV，成员未列入")
    nested = set()
    for t, book in books.items():
        # 展开前先记下每个 Group 在这张表上的来源（避免把别的 Group 展开时加上的「Group 成员: …」算进去）
        group_srcs = {g: set(book.sources[g]) for g in direct_groups[t]}
        for g in direct_groups[t]:
            if g in unexpanded:
                book.note(g, f"未展开：{unexpanded[g][0]}")
                continue
            group_src = group_srcs[g]
            for email, mtype in members_of.get(g, []):
                email = email.lower()
                if mtype in _SKIP_GROUP_MEMBER_TYPES:
                    continue
                if mtype == "GROUP":
                    nested.add(email)
                    book.add(email, "group", core.group_member_source(g, group_src, nested=True))
                else:
                    book.add(email, core.principal_type(email), core.group_member_source(g, group_src))
    if all_groups:
        ops.log(f"[GROUP] 授权中的 Group {len(all_groups)} 个，展开一层：成功 {len(members_of)}、"
                f"未展开 {len(unexpanded)}、嵌套组 {len(nested)} 个（只列组名）")

    # ---- 输出 ----
    rows = []
    for t in sorted(books):
        rows += core.build_reader_rows(t, books[t])
        ops.log(f"[TABLE] {t}: {len(books[t])} 个主体（{_count_by_type(books[t])}）")
    with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=core.READER_COLUMNS)
        w.writeheader()
        w.writerows(core.csv_safe_row(r) for r in rows)
    if unexpanded:
        by_cat = {}
        for cat, _ in unexpanded.values():
            by_cat[cat] = by_cat.get(cat, 0) + 1
        ops.log(f"[NOTE] {len(unexpanded)} 个 Group 未展开（成员未列入 CSV）："
                + "、".join(f"{c} {n}" for c, n in sorted(by_cat.items(), key=lambda x: -x[1])))
    if checker.gone:
        ops.log(f"[NOTE] {len(checker.gone)} 个角色已删除 / 不存在（其成员未列入）："
                + ", ".join(f"{r}（{k}）" for r, k in sorted(checker.gone.items())))
    if checker.denied:
        ops.log(f"[WARN] {len(checker.denied)} 个角色无权读取（HTTP 403；已按能读列出，source 已标注；执行账号多半缺少组织层 "
                f"Security Reviewer（iam.roles.get），补授权后重跑即可消除）：{', '.join(sorted(checker.denied))}")
    if checker.other:
        ops.log(f"[WARN] {len(checker.other)} 个角色因其它原因读不到定义（已按能读列出，source 已标注）："
                f"{', '.join(sorted(checker.other))}")
    extra = []
    if skipped:
        extra.append(f"{len(skipped)} 张表不存在")
    if failed:
        extra.append("有读取失败，见上方 [ERROR]")
    code = 1 if (failed or skipped) else 0
    ops.log(f"===== 完成：{len(scanned)} 张表、{len(rows)} 行，已写入 {args.output}；退出码 {code}"
            + (f"（{'；'.join(extra)}）" if extra else "") + " =====")
    return code


def main(argv=None):
    return run_main(_main, argv)


if __name__ == "__main__":
    sys.exit(main())
