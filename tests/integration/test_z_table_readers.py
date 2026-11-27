"""
真实环境：list_table_readers.py（指定表的读者）。
使用独立数据集 rls_it_readers（表 r1）与测试 Group rlsit-readers-outer（成员：Group rlsit-acl、SA cop-a），
在四层授权上构造各种情况后运行脚本，对照 CSV。只读脚本；测试自己加的授权在数据集 / 表上，随表重建而清除。
"""

import csv
import os
import tempfile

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
    L.ensure_group(G_OUTER, L.customer_id())
    for m in (L.G_ACL, L.SA_COP_A):
        L.eventually(lambda m=m: L.set_group_member(G_OUTER, m), timeout=300, interval=15, desc=f"outer ⊃ {m}")

    # 数据集 ACL：只保留项目特殊组 + 本测试的条目（每次从干净状态开始）
    def set_acl():
        d = client.get_dataset(f"{L.PROJECT}.{R_DATASET}")
        keep = [e for e in d.access_entries if e.entity_type == "specialGroup"]
        d.access_entries = keep + [
            bigquery.AccessEntry("WRITER", "userByEmail", L.SA_ETL),
            bigquery.AccessEntry("READER", "groupByEmail", L.G_ACL),
            bigquery.AccessEntry("READER", "domain", L.DOMAIN),
            bigquery.AccessEntry("roles/bigquery.metadataViewer", "userByEmail", L.SA_COP_B),
            bigquery.AccessEntry(None, "view", {"projectId": L.PROJECT, "datasetId": L.DATASET, "tableId": "v_readers"}),
        ]
        client.update_dataset(d, ["access_entries"])
    L.eventually(set_acl, timeout=300, interval=10, desc="readers dataset acl")

    # 表 IAM（v1）：dataViewer、含 getData 的自定义角色、不含 getData 的自定义角色、新建 Group（同步到 BigQuery 需几分钟）
    bindings = [{"role": "roles/bigquery.dataViewer", "members": [f"serviceAccount:{L.SA_READER}", f"group:{G_OUTER}"]},
                {"role": ROLE_READ, "members": [f"serviceAccount:{L.SA_COP_N}"]},
                {"role": ROLE_META, "members": [f"serviceAccount:{L.SA_COP_M}"]}]
    L.eventually(lambda: set_table_bindings(T_R1, bindings), timeout=900, interval=30, desc="r1 table iam")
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
