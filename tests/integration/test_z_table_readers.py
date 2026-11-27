"""
真实环境：list_table_readers.py（指定表的读者）。
使用独立数据集 rls_it_readers（表 r1）与测试 Group rlsit-readers-outer（成员：Group rlsit-acl、SA cop-a），
在四层授权上构造各种情况后运行脚本，对照 CSV。只读脚本；测试自己加的授权在数据集 / 表上，随表重建而清除。
"""

import csv
import os
import tempfile
import time

import pytest
from google.cloud import bigquery
from googleapiclient.errors import HttpError

from tests.integration import itlib as L

pytestmark = pytest.mark.integration

R_DATASET = "rls_it_readers"
T_R1 = L.tbl("r1", R_DATASET)
T_MISSING = L.tbl("no_such_table", R_DATASET)
V_READERS = L.tbl("v_readers")                          # 授权视图（在 rls_it 数据集中）
G_OUTER = L.grp("readers-outer")                        # 成员：Group rlsit-acl（嵌套组）+ SA cop-a
ROLE_READ = f"projects/{L.PROJECT}/roles/rlsitTableReader"     # 自定义角色：含 getData
ROLE_META = f"projects/{L.PROJECT}/roles/rlsitTableMeta"       # 自定义角色：不含 getData
# 自定义角色：含 getData，绑定后软删除（绑定不生效）。每次运行用新的角色 ID：删除超过 7 天的角色既不能恢复，ID 也暂时不能复用
ROLE_DELETED = f"projects/{L.PROJECT}/roles/rlsitDel{time.strftime('%Y%m%d%H%M%S')}"
SA_COND_DV = f"{L.PREFIX}-cond-dv@{L.SA_POOL_PROJECT}.iam.gserviceaccount.com"      # 数据集 ACL：带条件的 Data Viewer（应列出并标注）
SA_COND_META = f"{L.PREFIX}-cond-meta@{L.SA_POOL_PROJECT}.iam.gserviceaccount.com"  # 数据集 ACL：带条件的 Metadata Viewer（不应列出）
SA_DELETED = f"{L.PREFIX}-deleted-probe@{L.SA_POOL_PROJECT}.iam.gserviceaccount.com"   # 只通过已删除角色被授权
COND = {"title": "rlsit-cond", "expression": "request.time < timestamp('2099-01-01T00:00:00Z')"}


def set_dataset_access_v3(ds_id, entries):
    """用 REST datasets.patch?accessPolicyVersion=3 整体设置 ACL：保留项目特殊组 + entries（REST 形状，可带 condition）。"""
    api = L.api("bigquery", "v2").datasets()
    d = api.get(projectId=L.PROJECT, datasetId=ds_id, accessPolicyVersion=3).execute()
    keep = [a for a in d.get("access", []) if "specialGroup" in a and not a.get("condition")]
    api.patch(projectId=L.PROJECT, datasetId=ds_id, accessPolicyVersion=3,
              body={"access": keep + entries, "etag": d["etag"]}).execute()


def ensure_custom_role(role_name, permissions):
    iam = L.api("iam", "v1").projects().roles()
    role_id = role_name.rsplit("/", 1)[1]
    try:
        r = iam.get(name=role_name).execute()
        if r.get("deleted"):
            iam.undelete(name=role_name, body={}).execute()
        return
    except HttpError as e:
        if e.resp.status != 404:
            raise
    iam.create(parent=f"projects/{L.PROJECT}", body={
        "roleId": role_id, "role": {"title": role_id, "includedPermissions": permissions, "stage": "GA"}}).execute()


def table_policy(t):
    p, d, n = t.split(".")
    return L.api("bigquery", "v2").tables().getIamPolicy(resource=f"projects/{p}/datasets/{d}/tables/{n}", body={}).execute()


def set_table_bindings(t, bindings):
    p, d, n = t.split(".")
    pol = table_policy(t)
    pol["bindings"] = bindings
    L.api("bigquery", "v2").tables().setIamPolicy(resource=f"projects/{p}/datasets/{d}/tables/{n}",
                                                  body={"policy": pol}).execute()


def run(*tables):
    out = os.path.join(tempfile.mkdtemp(prefix="rlsit_readers_"), "readers.csv")
    code, log = L.run_cli("list_table_readers.py", "--tables", *tables, "-o", out)
    rows = []
    if os.path.exists(out):
        with open(out, encoding="utf-8-sig") as f:
            rows = list(csv.DictReader(f))
    return code, log, rows


@pytest.fixture(scope="module")
def tr(world):
    client = L.bq()
    ds = bigquery.Dataset(f"{L.PROJECT}.{R_DATASET}")
    ds.location = L.LOCATION
    client.create_dataset(ds, exists_ok=True)
    values = ", ".join(f"STRUCT('{r}' AS region, '{p}' AS prd_type, '{f}' AS refername, {a} AS amount)"
                       for r, p, f, a in L.ROWS)
    L.run_sql(f"CREATE OR REPLACE TABLE `{T_R1}` AS SELECT * FROM UNNEST([{values}])")
    L.run_sql(f"DROP TABLE IF EXISTS `{T_MISSING}`")
    L.run_sql(f"CREATE OR REPLACE VIEW `{V_READERS}` AS SELECT region, amount FROM `{T_R1}`")
    ensure_custom_role(ROLE_READ, ["bigquery.tables.getData", "bigquery.tables.get"])
    ensure_custom_role(ROLE_META, ["bigquery.tables.get"])
    ensure_custom_role(ROLE_DELETED, ["bigquery.tables.getData", "bigquery.tables.get"])
    for e in (SA_COND_DV, SA_COND_META, SA_DELETED):
        L.ensure_sa(e)
    L.ensure_group(G_OUTER, L.customer_id())
    for m in (L.G_ACL, L.SA_COP_A):
        L.eventually(lambda m=m: L.set_group_member(G_OUTER, m), timeout=300, interval=15, desc=f"outer ⊃ {m}")

    # 数据集 ACL：只保留项目特殊组 + 本测试的条目（每次从干净状态开始；含带 IAM 条件的条目，须用 accessPolicyVersion=3）
    acl = [{"role": "WRITER", "userByEmail": L.SA_ETL},
           {"role": "READER", "groupByEmail": L.G_ACL},
           {"role": "READER", "domain": L.DOMAIN},
           {"role": "roles/bigquery.metadataViewer", "userByEmail": L.SA_COP_B},
           {"role": "roles/bigquery.dataViewer", "userByEmail": SA_COND_DV, "condition": COND},
           {"role": "roles/bigquery.metadataViewer", "userByEmail": SA_COND_META, "condition": COND},
           {"view": {"projectId": L.PROJECT, "datasetId": L.DATASET, "tableId": "v_readers"}}]
    L.eventually(lambda: set_dataset_access_v3(R_DATASET, acl), timeout=300, interval=10, desc="readers dataset acl")

    # 表 IAM（v1）：dataViewer、含 getData 的自定义角色、不含 getData 的自定义角色、新建 Group（同步到 BigQuery 需几分钟）
    bindings = [{"role": "roles/bigquery.dataViewer", "members": [f"serviceAccount:{L.SA_READER}", f"group:{G_OUTER}"]},
                {"role": ROLE_READ, "members": [f"serviceAccount:{L.SA_COP_N}"]},
                {"role": ROLE_META, "members": [f"serviceAccount:{L.SA_COP_M}"]},
                {"role": ROLE_DELETED, "members": [f"serviceAccount:{SA_DELETED}"]}]
    L.eventually(lambda: set_table_bindings(T_R1, bindings), timeout=900, interval=30, desc="r1 table iam")
    L.api("iam", "v1").projects().roles().delete(name=ROLE_DELETED).execute()   # 软删除：绑定保留但不生效
    yield


def test_tr01_readers_from_all_layers(tr):
    code, log, rows = run(T_R1)
    assert code == 0, log
    r = {x["email"]: x for x in rows}
    assert all(x["table"] == T_R1 for x in rows)
    # 表 IAM：预定义角色 / 含 getData 的自定义角色；不含 getData 的自定义角色不列
    assert r[L.SA_READER]["source"] == "表 IAM: roles/bigquery.dataViewer"
    assert r[L.SA_COP_N]["source"] == f"表 IAM: {ROLE_READ}"
    assert L.SA_COP_M not in r
    # 数据集 ACL：旧式 WRITER、domain；metadataViewer 不列
    assert r[L.SA_ETL]["source"] == f"数据集 ACL {L.PROJECT}.{R_DATASET}: WRITER"
    assert r[L.DOMAIN]["principal_type"] == "domain"
    assert L.SA_COP_B not in r                          # 项目上只有 jobUser、本数据集只有 metadataViewer
    # 项目 IAM：基本角色 Owner（执行账号）
    assert f"项目 IAM {L.PROJECT}: roles/owner" in r[L.ACCOUNT]["source"]
    # 授权视图单独成行
    assert r[V_READERS]["principal_type"] == "authorizedView"
    assert "[NOTE] 数据集" in log and "v_readers" in log


def test_tr02_group_expanded_one_level(tr):
    code, log, rows = run(T_R1)
    assert code == 0, log
    r = {x["email"]: x for x in rows}
    acl_src = f"数据集 ACL {L.PROJECT}.{R_DATASET}: READER"
    assert r[L.G_ACL]["principal_type"] == "group"
    assert r[L.SA_ACL]["source"] == f"Group 成员: {L.G_ACL}（该组：{acl_src}）"
    outer = f"Group 成员: {G_OUTER}（该组：表 IAM: roles/bigquery.dataViewer）"
    assert r[L.SA_COP_A]["source"] == outer
    # rlsit-acl 既直接授权在 ACL 上，又是 rlsit-readers-outer 的嵌套成员：两条来源都列出
    assert r[L.G_ACL]["source"] == f"{acl_src}；{outer}（嵌套组，未展开）"
    assert "[GROUP] 授权中的 Group" in log


def test_tr03_missing_table_skip_exit_1(tr):
    code, log, rows = run(T_R1, T_MISSING)
    assert code == 1, log
    assert f"[SKIP] {T_MISSING}: 表不存在" in log
    assert {x["table"] for x in rows} == {T_R1}


def test_tr04_missing_dataset_skip(tr):
    code, log, rows = run(L.tbl("x", "rls_it_no_such_dataset"))
    assert code == 1, log
    assert "数据集 " in log and "不存在" in log and rows == []


def test_tr05_org_ancestors_read(tr):
    if not L.ORG:
        pytest.skip("未设置 RLS_IT_ORG")
    code, log, _ = run(T_R1)
    assert code == 0 and f"organizations/{L.ORG}" in log, log


def test_tr06_conditional_dataset_acl(tr):
    # R-02：带条件的 Data Viewer 读到原始角色并标「（带条件）」；带条件的 Metadata Viewer 不列；不出现 _withcond_ / 角色读不到
    code, log, rows = run(T_R1)
    assert code == 0, log
    r = {x["email"]: x for x in rows}
    # 实测：v3 响应里 BigQuery 把 roles/bigquery.dataViewer 规范成旧式名 READER，条件保留
    assert r[SA_COND_DV]["source"] in (f"数据集 ACL {L.PROJECT}.{R_DATASET}: READER（带条件）",
                                       f"数据集 ACL {L.PROJECT}.{R_DATASET}: roles/bigquery.dataViewer（带条件）")
    assert SA_COND_META not in r
    assert "_withcond_" not in log and "_withcond_" not in str(rows)


def test_tr07_deleted_custom_role_not_listed(tr):
    # R-05：表 IAM 上绑定到已软删除的自定义角色 → 成员不列，[NOTE] 说明
    code, log, rows = run(T_R1)
    assert code == 0, log
    assert SA_DELETED not in {x["email"] for x in rows}
    assert f"[NOTE] 角色 {ROLE_DELETED} 已删除" in log
