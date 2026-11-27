"""
list_table_readers.py（2026-11-27 新增）：列出指定表的读者 —— 四层授权（组织 / 文件夹 IAM、项目 IAM、数据集 ACL、
表 IAM）中持有含 bigquery.tables.getData 角色的主体；Group 展开一层；展不开的 Group 只 [NOTE]、不影响退出码；
授权视图 / 数据集 / 例程单独成行；输出 4 列 table, email, principal_type, source（source 不截断）。
"""

import csv
import os

import pytest

import gcp_ops as ops
import list_table_readers as ltr
import rls_core as core
from tests.unit.fakes import FakeWorld, http_error, install

ORG = "111"
F1 = "folders/10"
P, P2 = "prod", "dev"
T_ORD, T_USR, T_SALES, T_DEV = "prod.ods.orders", "prod.ods.users", "prod.mart.sales", "dev.sb.t1"
DV = "roles/bigquery.dataViewer"


def b(role, *members, condition=None):
    out = {"role": role, "members": list(members)}
    if condition:
        out["condition"] = condition
    return out


def read_csv(path):
    with open(path, encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


@pytest.fixture
def world(monkeypatch):
    w = FakeWorld()
    # 组织 111 → folders/10 → prod；dev 直接在组织下
    w.crm_children[f"organizations/{ORG}"] = {"folders": [F1], "projects": [(P2, "ACTIVE")]}
    w.crm_children[F1] = {"folders": [], "projects": [(P, "ACTIVE")]}
    w.roles["organizations/111/roles/customReader"] = {"bigquery.tables.getData"}
    w.roles["projects/prod/roles/customMeta"] = {"bigquery.tables.get"}
    w.roles["projects/prod/roles/deletedRole"] = {"bigquery.tables.getData"}     # 软删除：仍可读到定义，deleted = True
    w.deleted_roles.add("projects/prod/roles/deletedRole")
    w.role_errors["organizations/111/roles/hiddenRole"] = http_error(403, "You don't have permission to get the role")
    # projects/prod/roles/goneRole 没有登记：读定义返回 404（不存在）
    # 组织 / 文件夹 / 项目 IAM
    w.iam_policies[f"organizations/{ORG}"] = [b(DV, "user:orgreader@partner.com"),
                                              b("roles/storage.admin", "user:gcs-only@partner.com"),
                                              b("organizations/111/roles/hiddenRole", "user:hidden@partner.com")]
    w.iam_policies[F1] = [b("roles/viewer", "serviceAccount:folder-sa@other.iam.gserviceaccount.com"),
                          b("organizations/111/roles/customReader", "user:custom-org@partner.com")]
    w.iam_policies[f"projects/{P}"] = [
        b(DV, "group:bi-team@trip.com", "serviceAccount:etl@prod.iam.gserviceaccount.com",
          "deleted:user:gone@trip.com?uid=1", "domain:trip.com",
          "principalSet://iam.googleapis.com/locations/global/workforcePools/p/*"),
        b(DV, "serviceAccount:cond-sa@prod.iam.gserviceaccount.com", condition={"title": "t", "expression": "true"}),
        b("roles/bigquery.jobUser", "user:jobonly@partner.com"),
        b("projects/prod/roles/customMeta", "user:custommeta@partner.com"),
        b("projects/prod/roles/deletedRole", "user:ghostrole@partner.com"),
        b("projects/prod/roles/goneRole", "user:gonerole@partner.com"),
        b("roles/owner", "user:Owner@Vendor.com"),
    ]
    w.iam_policies[f"projects/{P2}"] = [b(DV, "user:dev-reader@trip.com")]
    # 数据集 ACL
    w.add_table(T_ORD, rls_enabled=None)
    w.add_table(T_USR, rls_enabled=None)
    w.add_table(T_SALES, rls_enabled=None)
    w.add_table(T_DEV, rls_enabled=None)
    w.dataset_acl["prod.ods"] = [
        ("READER", "userByEmail", "acl-reader@partner.com"),
        ("WRITER", "groupByEmail", "acl-g@trip.com"),
        ("OWNER", "userByEmail", "acl-owner@trip.com"),
        ("roles/bigquery.metadataViewer", "userByEmail", "meta@partner.com"),
        ("roles/bigquery.dataViewer", "iamMember", "serviceAccount:svc@p9.iam.gserviceaccount.com"),
        ("READER", "specialGroup", "projectReaders"),
        ("READER", "specialGroup", "allAuthenticatedUsers"),
        ("READER", "groupByEmail", "partner@partner.com"),
        ("READER", "userByEmail", "cond-user@trip.com", True),
        (None, "view", {"projectId": "prod", "datasetId": "mart", "tableId": "v_orders"}),
        (None, "routine", {"projectId": "prod", "datasetId": "mart", "routineId": "f_mask"}),
        (None, "dataset", {"dataset": {"projectId": "prod", "datasetId": "rpt"}, "targetTypes": ["VIEWS"]}),
    ]
    w.dataset_acl["prod.mart"] = []
    w.dataset_acl["dev.sb"] = []
    # 表 IAM
    w.table_iam[T_ORD] = [b(DV, "user:table-reader@vendor.com"),
                          b("roles/bigquery.dataEditor", "serviceAccount:etl@prod.iam.gserviceaccount.com"),
                          b("roles/bigquery.metadataViewer", "user:table-meta@vendor.com")]
    # Group
    w.groups["bi-team@trip.com"] = [("ana@trip.com", "USER"), ("nested@trip.com", "GROUP"),
                                    ("svc-in@p7.iam.gserviceaccount.com", "SERVICE_ACCOUNT"),
                                    ("drive-id", "SHARED_DRIVE")]
    w.groups["nested@trip.com"] = [("deep@trip.com", "USER")]       # 嵌套组：不展开
    w.groups["acl-g@trip.com"] = [("carol@vendor.com", "USER")]
    w.groups["partner@partner.com"] = None                          # 外部域：读不到
    install(monkeypatch, w, ltr)
    return w


def run(tmp_path, *args, name="readers.csv"):
    out = tmp_path / name
    code = ltr.main([*args, "-o", str(out)])
    rows = read_csv(out) if out.exists() else []
    return code, rows, out


def by_email(rows, table):
    return {r["email"]: r for r in rows if r["table"] == table}


ORDERS_EXPECTED = {
    # 组织 / 文件夹 IAM（继承）
    "orgreader@partner.com": "user", "folder-sa@other.iam.gserviceaccount.com": "serviceAccount",
    "hidden@partner.com": "user",                                   # 角色定义 403：按能读列出（标注）
    "custom-org@partner.com": "user",
    # 项目 IAM
    "bi-team@trip.com": "group", "etl@prod.iam.gserviceaccount.com": "serviceAccount",
    "cond-sa@prod.iam.gserviceaccount.com": "serviceAccount",       # 已删除 / 不存在的角色的成员不列
    "owner@vendor.com": "user", "deleted:user:gone@trip.com?uid=1": "deleted", "trip.com": "domain",
    "principalSet://iam.googleapis.com/locations/global/workforcePools/p/*": "federated",
    # 数据集 ACL
    "acl-reader@partner.com": "user", "acl-g@trip.com": "group", "acl-owner@trip.com": "user",
    "svc@p9.iam.gserviceaccount.com": "serviceAccount", "allAuthenticatedUsers": "public",
    "partner@partner.com": "group", "cond-user@trip.com": "user",
    "prod.mart.v_orders": "authorizedView", "prod.mart.f_mask": "authorizedRoutine", "prod.rpt": "authorizedDataset",
    # 表 IAM
    "table-reader@vendor.com": "user",
    # Group 展开一层
    "ana@trip.com": "user", "svc-in@p7.iam.gserviceaccount.com": "serviceAccount", "nested@trip.com": "group",
    "carol@vendor.com": "user",
}


# =========================================================================== #
# 正常系
# =========================================================================== #
class TestNormal:
    def test_tr_n_01_orders_full_reader_set(self, world, tmp_path):
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert code == 0
        got = {e: r["principal_type"] for e, r in by_email(rows, T_ORD).items()}
        assert got == ORDERS_EXPECTED

    def test_tr_n_02_roles_without_getdata_excluded(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        emails = set(by_email(rows, T_ORD))
        for e in ("gcs-only@partner.com", "jobonly@partner.com", "custommeta@partner.com", "meta@partner.com",
                  "table-meta@vendor.com", "deep@trip.com", "drive-id", "projectReaders"):
            assert e not in emails

    def test_tr_n_03_source_per_layer(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        r = by_email(rows, T_ORD)
        assert r["orgreader@partner.com"]["source"] == "组织 IAM organizations/111: roles/bigquery.dataViewer"
        assert r["folder-sa@other.iam.gserviceaccount.com"]["source"] == "文件夹 IAM folders/10: roles/viewer"
        assert r["custom-org@partner.com"]["source"] == "文件夹 IAM folders/10: organizations/111/roles/customReader"
        assert r["owner@vendor.com"]["source"] == "项目 IAM prod: roles/owner"
        assert r["acl-reader@partner.com"]["source"] == "数据集 ACL prod.ods: READER"
        assert r["acl-owner@trip.com"]["source"] == "数据集 ACL prod.ods: OWNER"
        assert r["table-reader@vendor.com"]["source"] == "表 IAM: roles/bigquery.dataViewer"

    def test_tr_n_04_multiple_sources_ordered_outer_to_inner(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert by_email(rows, T_ORD)["etl@prod.iam.gserviceaccount.com"]["source"] == \
            "项目 IAM prod: roles/bigquery.dataViewer；表 IAM: roles/bigquery.dataEditor"

    def test_tr_n_05_conditional_grants_marked(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        r = by_email(rows, T_ORD)
        assert r["cond-sa@prod.iam.gserviceaccount.com"]["source"] == "项目 IAM prod: roles/bigquery.dataViewer（带条件）"
        assert r["cond-user@trip.com"]["source"] == "数据集 ACL prod.ods: READER（带条件）"

    def test_tr_n_06_deleted_and_missing_roles_not_listed(self, world, tmp_path, capsys):
        # R-05：软删除（200 + deleted）与不存在（404）的自定义角色，绑定不生效 → 其成员不列、[NOTE] 每个角色一次
        code, rows, _ = run(tmp_path, "--tables", T_ORD, T_USR)
        err = capsys.readouterr().err
        assert code == 0
        for t in (T_ORD, T_USR):
            assert "ghostrole@partner.com" not in by_email(rows, t) and "gonerole@partner.com" not in by_email(rows, t)
        assert err.count("[NOTE] 角色 projects/prod/roles/deletedRole 已删除（绑定到它的授权不生效；7 天内恢复会重新生效）") == 1
        assert err.count("[NOTE] 角色 projects/prod/roles/goneRole 不存在（绑定到它的授权不生效）") == 1
        assert ("[NOTE] 2 个角色已删除 / 不存在（其成员未列入）：projects/prod/roles/deletedRole（已删除）, "
                "projects/prod/roles/goneRole（不存在）") in err

    def test_tr_n_06b_denied_role_listed_with_source_note(self, world, tmp_path, capsys):
        # R-07：读定义 403 → 按能读列出，source 标注；[WARN] 每个角色一次；汇总单独一行并提示 Security Reviewer
        code, rows, _ = run(tmp_path, "--tables", T_ORD, T_USR)
        err = capsys.readouterr().err
        assert code == 0
        assert by_email(rows, T_ORD)["hidden@partner.com"]["source"] == \
            "组织 IAM organizations/111: organizations/111/roles/hiddenRole（角色定义读不到，按能读列出）"
        assert err.count("[WARN] 读不到角色 organizations/111/roles/hiddenRole 的定义") == 1
        assert ("[WARN] 1 个角色无权读取（HTTP 403；已按能读列出，source 已标注；执行账号多半缺少组织层 Security Reviewer"
                in err)
        assert "因其它原因读不到定义" not in err

    def test_tr_n_06c_other_error_listed_with_note_and_own_summary(self, world, tmp_path, capsys):
        world.role_errors["organizations/111/roles/customReader"] = http_error(503, "backend unavailable")
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        assert code == 0
        assert by_email(rows, T_ORD)["custom-org@partner.com"]["source"].endswith("（角色定义读不到，按能读列出）")
        assert "[WARN] 1 个角色因其它原因读不到定义（已按能读列出，source 已标注）：organizations/111/roles/customReader" in err

    def test_tr_n_06d_normal_rows_have_no_note(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        notes = [r["email"] for r in rows if "角色定义读不到" in r["source"]]
        assert notes == ["hidden@partner.com"]

    def test_tr_n_06e_restored_role_counts_again(self, world, tmp_path):
        # 7 天内恢复（deleted 不再为真）→ 绑定重新生效 → 照常列出
        world.deleted_roles.clear()
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert by_email(rows, T_ORD)["ghostrole@partner.com"]["source"] == "项目 IAM prod: projects/prod/roles/deletedRole"

    def test_tr_n_07_basic_roles_not_looked_up(self, world, tmp_path, capsys):
        world.roles.pop("roles/owner", None)
        world.roles.pop("roles/viewer", None)
        run(tmp_path, "--tables", T_ORD)
        assert "roles/owner" not in capsys.readouterr().err

    def test_tr_n_08_each_role_looked_up_once(self, world, tmp_path):
        run(tmp_path, "--tables", T_ORD, T_USR, T_SALES, T_DEV)
        # 不同角色：dataViewer、storage.admin、hiddenRole、customReader、jobUser、customMeta、deletedRole、goneRole、
        # dataEditor、metadataViewer、dataOwner（READER / WRITER / OWNER 换成 dataViewer / dataEditor / dataOwner）
        assert world.calls["role"] == 11

    def test_tr_n_09_group_expanded_one_level_with_group_source(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        r = by_email(rows, T_ORD)
        bi = "Group 成员: bi-team@trip.com（该组：项目 IAM prod: roles/bigquery.dataViewer）"
        assert r["ana@trip.com"]["source"] == bi
        assert r["svc-in@p7.iam.gserviceaccount.com"]["source"] == bi
        assert r["nested@trip.com"]["source"] == bi + "（嵌套组，未展开）"
        assert r["carol@vendor.com"]["source"] == "Group 成员: acl-g@trip.com（该组：数据集 ACL prod.ods: WRITER）"
        assert r["bi-team@trip.com"]["source"] == "项目 IAM prod: roles/bigquery.dataViewer"

    def test_tr_n_10_each_group_expanded_once_across_tables(self, world, tmp_path):
        run(tmp_path, "--tables", T_ORD, T_USR, T_SALES)
        assert world.calls["group"] == 3              # bi-team、acl-g、partner；嵌套组不展开

    def test_tr_n_11_group_also_direct_reader_keeps_both_sources(self, world, tmp_path):
        world.table_iam[T_ORD].append(b(DV, "user:ana@trip.com"))
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert by_email(rows, T_ORD)["ana@trip.com"]["source"] == \
            "表 IAM: roles/bigquery.dataViewer；Group 成员: bi-team@trip.com（该组：项目 IAM prod: roles/bigquery.dataViewer）"

    def test_tr_n_12_nested_group_sources_not_leaked_into_group_text(self, world, tmp_path):
        # nested@ 同时直接授权在表上：展开 nested@ 时「该组」只写它自己的授权，不含「Group 成员: bi-team…」
        world.table_iam[T_ORD].append(b(DV, "group:nested@trip.com"))
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        r = by_email(rows, T_ORD)
        assert r["deep@trip.com"]["source"] == "Group 成员: nested@trip.com（该组：表 IAM: roles/bigquery.dataViewer）"

    def test_tr_n_13_authorized_refs_rows_and_note_once(self, world, tmp_path, capsys):
        _, rows, _ = run(tmp_path, "--tables", T_ORD, T_USR)
        r = by_email(rows, T_ORD)
        assert r["prod.mart.v_orders"]["source"] == "数据集 ACL prod.ods: 授权视图"
        assert r["prod.mart.f_mask"]["source"] == "数据集 ACL prod.ods: 授权例程"
        assert r["prod.rpt"]["source"] == "数据集 ACL prod.ods: 授权数据集"
        assert capsys.readouterr().err.count("[NOTE] 数据集 prod.ods 的 ACL 授权了 3 个视图") == 1

    def test_tr_n_14_other_project_inherits_org_not_folder(self, world, tmp_path):
        _, rows, _ = run(tmp_path, "--tables", T_DEV)
        got = set(by_email(rows, T_DEV))
        assert got == {"orgreader@partner.com", "hidden@partner.com", "dev-reader@trip.com"}

    def test_tr_n_15_each_resource_read_once(self, world, tmp_path):
        run(tmp_path, "--tables", T_ORD, T_USR, T_SALES, T_DEV)
        assert world.calls["ancestry"] == 2           # prod、dev
        assert world.calls["iam_policy"] == 4         # 组织、folders/10、prod、dev
        assert world.calls["dataset_acl"] == 3        # prod.ods、prod.mart、dev.sb
        assert world.calls["table_iam"] == 4

    def test_tr_n_16_source_not_truncated(self, world, tmp_path):
        many = [b(DV, "user:busy@trip.com")]
        world.iam_policies[f"organizations/{ORG}"] += many
        world.iam_policies[F1] += many
        world.iam_policies[f"projects/{P}"] += [b("roles/bigquery.dataEditor", "user:busy@trip.com"),
                                               b("roles/bigquery.admin", "user:busy@trip.com"), *many]
        world.dataset_acl["prod.ods"].append(("WRITER", "userByEmail", "busy@trip.com"))
        world.table_iam[T_ORD].append(b("roles/bigquery.dataOwner", "user:busy@trip.com"))
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        src = by_email(rows, T_ORD)["busy@trip.com"]["source"]
        assert src.count("；") == 6 and "…共" not in src

    def test_tr_n_17_csv_bom_columns_and_sort(self, world, tmp_path):
        _, rows, out = run(tmp_path, "--tables", T_USR, T_ORD)
        assert out.read_bytes().startswith(b"\xef\xbb\xbf")
        assert list(rows[0].keys()) == ["table", "email", "principal_type", "source"]
        assert [r["table"] for r in rows] == sorted(r["table"] for r in rows)
        order = core._READER_TYPE_ORDER
        for t in (T_ORD, T_USR):
            keys = [(order.index(r["principal_type"]), r["email"]) for r in rows if r["table"] == t]
            assert keys == sorted(keys)

    def test_tr_n_18_tables_from_csv_file_mixed_and_deduped(self, world, tmp_path):
        f = tmp_path / "t.csv"
        f.write_text(f"{T_ORD}\n`{T_USR}`\n{T_ORD}\n", encoding="utf-8")
        code, rows, _ = run(tmp_path, "--tables", str(f), f"{T_USR},{T_SALES}")
        assert code == 0
        assert {r["table"] for r in rows} == {T_ORD, T_USR, T_SALES}
        assert world.calls["table_iam"] == 3

    def test_tr_n_19_per_table_summary_and_done(self, world, tmp_path, capsys):
        run(tmp_path, "--tables", T_ORD, T_DEV)
        err = capsys.readouterr().err
        assert f"[TABLE] {T_DEV}: 3 个主体（user 3）" in err
        assert f"[TABLE] {T_ORD}: {len(ORDERS_EXPECTED)} 个主体" in err
        assert "===== 完成：2 张表" in err and "退出码 0" in err

    def test_tr_n_20_read_only(self, world, tmp_path):
        run(tmp_path, "--tables", T_ORD, T_USR)
        assert world.calls["ddl"] == 0 and world.iam_set_log == [] and world.ddl_log == []

    def test_tr_n_21_log_file_written(self, world, tmp_path):
        logs = tmp_path / "mylogs"
        ltr.main(["--tables", T_ORD, "-o", str(tmp_path / "x.csv"), "--log-dir", str(logs)])
        files = os.listdir(logs)
        assert len(files) == 1 and files[0].startswith("list_table_readers_")
        assert "[TABLE]" in (logs / files[0]).read_text(encoding="utf-8")

    def test_tr_n_22_csv_injection_guarded(self, world, tmp_path):
        world.groups["acl-g@trip.com"].append(("=cmd@evil.com", "USER"))
        _, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert any(r["email"] == "'=cmd@evil.com" for r in rows)

    def test_tr_n_23_empty_reader_table_still_counts(self, world, tmp_path, capsys):
        world.iam_policies[f"organizations/{ORG}"] = []
        world.iam_policies[f"projects/{P2}"] = []
        code, rows, _ = run(tmp_path, "--tables", T_DEV)
        assert code == 0 and rows == []
        assert f"[TABLE] {T_DEV}: 0 个主体（无）" in capsys.readouterr().err


# =========================================================================== #
# Group 展不开：一律只 [NOTE]，不影响退出码
# =========================================================================== #
class TestUnexpandableGroups:
    def test_tr_g_01_unreadable_group_noted_exit_0(self, world, tmp_path, capsys):
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        assert code == 0
        r = by_email(rows, T_ORD)["partner@partner.com"]
        assert r["principal_type"] == "group"
        assert r["source"] == f"数据集 ACL prod.ods: READER（未展开：{ops.GROUP_REASON_UNREADABLE}）"
        assert "[NOTE] group:partner@partner.com 未展开" in err
        assert "[ERROR]" not in err

    @pytest.mark.parametrize("exc, cat", [
        (http_error(403, "Cloud Identity API has not been used in project 1 before or it is disabled. SERVICE_DISABLED"),
         ops.GROUP_REASON_CONFIG),
        (http_error(429, "Quota exceeded for quota metric"), ops.GROUP_REASON_RATE),
        (http_error(503, "backend unavailable"), ops.GROUP_REASON_RATE),
        (http_error(404, "Not found"), ops.GROUP_REASON_UNREADABLE),
        (RuntimeError("socket closed"), ops.GROUP_REASON_OTHER),
    ])
    def test_tr_g_02_any_error_noted_with_category(self, world, tmp_path, capsys, exc, cat):
        world.group_errors["acl-g@trip.com"] = exc
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        assert code == 0
        r = by_email(rows, T_ORD)
        assert r["acl-g@trip.com"]["source"].endswith(f"（未展开：{cat}）")
        assert "carol@vendor.com" not in r
        assert f"[NOTE] group:acl-g@trip.com 未展开：{cat}" in err

    def test_tr_g_03_summary_by_category(self, world, tmp_path, capsys):
        world.group_errors["acl-g@trip.com"] = http_error(403, "SERVICE_DISABLED is disabled")
        world.group_errors["bi-team@trip.com"] = http_error(403, "has not been used; is disabled")
        run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        assert (f"[NOTE] 3 个 Group 未展开（成员未列入 CSV）：{ops.GROUP_REASON_CONFIG} 2、"
                f"{ops.GROUP_REASON_UNREADABLE} 1") in err
        assert "[GROUP] 授权中的 Group 3 个，展开一层：成功 0、未展开 3" in err


# =========================================================================== #
# 异常系
# =========================================================================== #
class TestAbnormal:
    def test_tr_a_01_table_not_found_skip_exit_1(self, world, tmp_path, capsys):
        world.not_found_resources.add("table_iam:prod.ods.nope")
        code, rows, _ = run(tmp_path, "--tables", T_ORD, "prod.ods.nope")
        err = capsys.readouterr().err
        assert code == 1
        assert "[SKIP] prod.ods.nope: 表不存在" in err
        assert {r["table"] for r in rows} == {T_ORD}
        assert "1 张表不存在" in err

    def test_tr_a_02_dataset_not_found_skips_its_tables(self, world, tmp_path, capsys):
        world.not_found_resources.add("acl:prod.gone")
        code, rows, _ = run(tmp_path, "--tables", "prod.gone.a", "prod.gone.b", T_DEV)
        err = capsys.readouterr().err
        assert code == 1
        assert "[SKIP] prod.gone.a: 数据集 prod.gone 不存在" in err and "[SKIP] prod.gone.b" in err
        assert world.calls["table_iam"] == 1
        assert {r["table"] for r in rows} == {T_DEV}

    def test_tr_a_03_table_iam_failure_error_other_layers_kept(self, world, tmp_path, capsys):
        world.fail_resources.add(f"table_iam:{T_ORD}")
        code, rows, _ = run(tmp_path, "--tables", T_ORD, T_USR)
        err = capsys.readouterr().err
        assert code == 1
        assert f"[ERROR] 表 {T_ORD}: 读取 IAM 策略失败" in err
        r = by_email(rows, T_ORD)
        assert "table-reader@vendor.com" not in r and "orgreader@partner.com" in r
        assert by_email(rows, T_USR)

    def test_tr_a_04_dataset_acl_failure(self, world, tmp_path, capsys):
        world.fail_resources.add("acl:prod.ods")
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert code == 1
        assert "[ERROR] 数据集 prod.ods: 读取 ACL 失败" in capsys.readouterr().err
        r = by_email(rows, T_ORD)
        assert "acl-reader@partner.com" not in r and "table-reader@vendor.com" in r

    def test_tr_a_05_project_iam_failure(self, world, tmp_path, capsys):
        world.fail_resources.add(f"iam:projects/{P}")
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert code == 1
        assert "[ERROR] projects/prod: 读取 IAM 策略失败" in capsys.readouterr().err
        assert "bi-team@trip.com" not in by_email(rows, T_ORD)

    def test_tr_a_06_org_iam_failure_hint(self, world, tmp_path, capsys):
        world.fail_resources.add(f"iam:organizations/{ORG}")
        code, _, _ = run(tmp_path, "--tables", T_ORD)
        assert code == 1
        assert "需要组织层 Security Reviewer" in capsys.readouterr().err

    def test_tr_a_07_ancestry_failure_project_iam_still_used(self, world, tmp_path, capsys):
        world.fail_resources.add(f"ancestry:{P}")
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        assert code == 1
        assert f"[ERROR] 项目 {P}: 读取上级文件夹 / 组织失败" in capsys.readouterr().err
        r = by_email(rows, T_ORD)
        assert "bi-team@trip.com" in r and "orgreader@partner.com" not in r

    def test_tr_a_08_no_tables_exit_2_no_calls(self, world, tmp_path):
        with pytest.raises(SystemExit) as e:
            ltr.main(["-o", str(tmp_path / "x.csv")])
        assert e.value.code == 2
        assert sum(world.calls.values()) == 0

    @pytest.mark.parametrize("bad", ["a.b", "p:d.t", "`p.d.t", "p.d.t;drop"])
    def test_tr_a_09_bad_table_name_exit_2(self, world, tmp_path, bad):
        with pytest.raises(SystemExit) as e:
            ltr.main(["--tables", bad, "-o", str(tmp_path / "x.csv")])
        assert e.value.code == 2
        assert sum(world.calls.values()) == 0

    def test_tr_a_10_missing_csv_file_exit_2(self, world, tmp_path):
        with pytest.raises(SystemExit) as e:
            ltr.main(["--tables", str(tmp_path / "none.csv"), "-o", str(tmp_path / "x.csv")])
        assert e.value.code == 2

    def test_tr_a_11_unexpected_exception_exit_1(self, world, tmp_path, monkeypatch, capsys):
        monkeypatch.setattr(core, "build_reader_rows", lambda *a: (_ for _ in ()).throw(ValueError("boom")))
        code = ltr.main(["--tables", T_ORD, "-o", str(tmp_path / "x.csv")])
        assert code == 1
        assert "[ERROR] ValueError: boom" in capsys.readouterr().err


# =========================================================================== #
# 纯函数
# =========================================================================== #
class TestCore:
    ok = staticmethod(lambda r: r in {DV, "roles/bigquery.dataEditor", "roles/bigquery.dataOwner", "roles/viewer"})

    def test_tr_c_01_reader_binding_members(self):
        out = core.reader_binding_members(
            [b(DV, "user:A@x.com", "group:g@x.com"), b("roles/bigquery.jobUser", "user:j@x.com"),
             b(DV, "serviceAccount:s@p.iam.gserviceaccount.com", condition={"expression": "x"}), {"members": ["user:n@x"]}],
            "项目 IAM p", self.ok)
        assert out == [("a@x.com", "user", "项目 IAM p: roles/bigquery.dataViewer"),
                       ("g@x.com", "group", "项目 IAM p: roles/bigquery.dataViewer"),
                       ("s@p.iam.gserviceaccount.com", "serviceAccount", "项目 IAM p: roles/bigquery.dataViewer（带条件）")]

    def test_tr_c_02_reader_acl_members_legacy_roles_and_special_groups(self):
        entries = [("READER", "userByEmail", "r@x.com", False), ("WRITER", "groupByEmail", "G@x.com", False),
                   ("OWNER", "iamMember", "serviceAccount:o@p.iam.gserviceaccount.com", True),
                   ("roles/bigquery.metadataViewer", "userByEmail", "m@x.com", False),
                   ("READER", "specialGroup", "projectReaders", False), ("READER", "domain", "x.com", False),
                   (None, "view", {"projectId": "p", "datasetId": "d", "tableId": "v"}, False)]
        assert core.reader_acl_members(entries, "数据集 ACL p.d", self.ok) == [
            ("r@x.com", "user", "数据集 ACL p.d: READER"), ("g@x.com", "group", "数据集 ACL p.d: WRITER"),
            ("o@p.iam.gserviceaccount.com", "serviceAccount", "数据集 ACL p.d: OWNER（带条件）"),
            ("x.com", "domain", "数据集 ACL p.d: READER")]

    def test_tr_c_03_authorized_rows(self):
        entries = [(None, "view", {"projectId": "p", "datasetId": "d", "tableId": "v"}, False),
                   (None, "routine", {"projectId": "p", "datasetId": "d", "routineId": "r"}, False),
                   (None, "dataset", {"dataset": {"projectId": "p", "datasetId": "e"}, "targetTypes": ["VIEWS"]}, False),
                   ("READER", "userByEmail", "u@x.com", False)]
        assert core.authorized_rows(entries, "数据集 ACL p.x") == [
            ("p.d.v", "authorizedView", "数据集 ACL p.x: 授权视图"),
            ("p.d.r", "authorizedRoutine", "数据集 ACL p.x: 授权例程"),
            ("p.e", "authorizedDataset", "数据集 ACL p.x: 授权数据集")]

    def test_tr_c_04_format_sources_no_limit(self):
        srcs = [f"表 IAM: r{i}" for i in range(8)]
        assert core.format_sources(srcs, limit=None).count("；") == 7
        assert "…共 8 处" in core.format_sources(srcs)          # 默认仍最多 5 处（list_principals 不变）

    def test_tr_c_05_dataset_role_name(self):
        assert core.dataset_role_name("READER") == DV
        assert core.dataset_role_name("roles/x") == "roles/x"
        assert core.dataset_role_name(None) is None

    def test_tr_c_06_acl_members_unchanged_for_list_principals(self):
        entries = [("READER", "userByEmail", "U@x.com"), ("READER", "specialGroup", "projectReaders"),
                   ("READER", "specialGroup", "allAuthenticatedUsers"), (None, "view", {"projectId": "p"})]
        assert core.acl_members(entries, "数据集 ACL p.d") == [
            ("u@x.com", "user", "数据集 ACL p.d: READER"), ("allAuthenticatedUsers", "public", "数据集 ACL p.d: READER")]

    @pytest.mark.parametrize("exc, cat", [
        (http_error(403, "Permission denied"), ops.GROUP_REASON_UNREADABLE),
        (http_error(403, "User does not have serviceusage.services.use on the quota project"), ops.GROUP_REASON_CONFIG),
        (http_error(500, "Internal error"), ops.GROUP_REASON_RATE),
        (TimeoutError("timed out"), ops.GROUP_REASON_OTHER),
    ])
    def test_tr_c_07_describe_group_error(self, exc, cat):
        assert ops.describe_group_error(exc)[0] == cat


# =========================================================================== #
# R-02：数据集 ACL 的条件授权（REST accessPolicyVersion=3）与 _withcond_ 残留
# =========================================================================== #
class TestConditionalDatasetAcl:
    def test_tr_c2_01_conditional_dataviewer_listed_marked_no_warn(self, world, tmp_path, capsys):
        # R-02 + R-05 同时覆盖：带条件的 Data Viewer（v3 读到原始角色）列出并标注，且没有任何「读不到角色」的提示
        world.dataset_acl["prod.ods"] += [(DV, "userByEmail", "cond-dv@trip.com", True),
                                          ("roles/bigquery.metadataViewer", "userByEmail", "cond-meta@trip.com", True)]
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        r = by_email(rows, T_ORD)
        assert code == 0
        assert r["cond-dv@trip.com"]["source"] == "数据集 ACL prod.ods: roles/bigquery.dataViewer（带条件）"
        assert "cond-meta@trip.com" not in r
        assert "roles/bigquery.dataViewer" not in "".join(l for l in err.splitlines() if "[WARN]" in l or "角色 " in l)

    def test_tr_c2_02_strict_withcond_residue_restored(self, world, tmp_path, capsys):
        # 保险：万一仍读到 <角色>_withcond_<hex>（未带 v3 时的形状），还原成原始角色判断并标「（带条件）」
        world.dataset_acl["prod.ods"] += [(DV + "_withcond_9b1e0d91d484ce6af1f9", "userByEmail", "res-dv@trip.com"),
                                          ("roles/bigquery.metadataViewer_withcond_0a1b2c", "userByEmail", "res-meta@trip.com")]
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        r = by_email(rows, T_ORD)
        assert code == 0
        assert r["res-dv@trip.com"]["source"] == "数据集 ACL prod.ods: roles/bigquery.dataViewer（带条件）"
        assert "res-meta@trip.com" not in r
        assert "_withcond_" not in err.replace(str(tmp_path), "")                 # 无提示、无误报（去掉含用例名的临时路径）

    @pytest.mark.parametrize("odd", [DV + "_withcond_XYZ", DV + "_withcond_", "projects/prod/roles/foo_withcond_9b1e-x"])
    def test_tr_c2_03_unrecognized_withcond_listed_never_gone(self, world, tmp_path, capsys, odd):
        # 不符合严格格式的 _withcond_ 名字：按「无法判断」处理——列出 + [WARN] + 标注，不调 API，绝不当作「不存在」
        world.dataset_acl["prod.ods"].append((odd, "userByEmail", "odd@trip.com"))
        code, rows, _ = run(tmp_path, "--tables", T_ORD)
        err = capsys.readouterr().err
        assert code == 0
        assert by_email(rows, T_ORD)["odd@trip.com"]["source"] == \
            f"数据集 ACL prod.ods: {odd}（角色定义读不到，按能读列出）"
        assert f"[WARN] 读不到角色 {odd} 的定义（无法识别的带条件角色名）" in err
        assert f"{odd}（不存在）" not in err

    def test_tr_c2_04_split_withcond(self):
        assert core.split_withcond(DV + "_withcond_9b1e0d91d484ce6af1f9") == (DV, True)
        assert core.split_withcond(DV + "_withcond_ABC") == (DV + "_withcond_ABC", False)   # 只认小写十六进制
        assert core.split_withcond(DV) == (DV, False)
        assert core.split_withcond(None) == (None, False)
        assert core.split_withcond("_withcond_abc") == ("_withcond_abc", False)          # 前面必须有角色名

    def test_tr_c2_05_acl_members_marks_conditional(self):
        entries = [(DV, "userByEmail", "a@x.com", True), (DV + "_withcond_abc123", "userByEmail", "b@x.com"),
                   ("READER", "userByEmail", "c@x.com", False), ("READER", "userByEmail", "d@x.com")]
        assert core.acl_members(entries, "数据集 ACL p.d") == [
            ("a@x.com", "user", "数据集 ACL p.d: roles/bigquery.dataViewer（带条件）"),
            ("b@x.com", "user", "数据集 ACL p.d: roles/bigquery.dataViewer（带条件）"),
            ("c@x.com", "user", "数据集 ACL p.d: READER"), ("d@x.com", "user", "数据集 ACL p.d: READER")]


class _Req:
    def __init__(self, resp):
        self.resp = resp

    def execute(self):
        return self.resp


class _FakeBqApi:
    """只实现 datasets().get(...)：记录参数，返回给定的 REST 响应。"""

    def __init__(self, resp):
        self.resp, self.kwargs = resp, None

    def datasets(self):
        return self

    def get(self, **kwargs):
        self.kwargs = kwargs
        return _Req(self.resp)


class TestDatasetAccessRest:
    def test_tr_r_01_rest_v3_parsed_with_all_entity_types(self, capsys):
        real_ops = ops                                           # 本用例不用 world fixture：gcp_ops 是真实实现
        real_ops._unknown_acl_keys_noted.clear()
        resp = {"access": [
            {"role": "READER", "specialGroup": "projectReaders"},
            {"role": "WRITER", "userByEmail": "etl@p.iam.gserviceaccount.com"},
            {"role": "roles/bigquery.dataViewer", "iamMember": "user:a@x.com",
             "condition": {"title": "t", "expression": "request.time < timestamp('2027-01-01T00:00:00Z')"}},
            {"role": "READER", "groupByEmail": "g@x.com"},
            {"role": "READER", "domain": "x.com"},
            {"view": {"projectId": "p", "datasetId": "d", "tableId": "v"}},
            {"routine": {"projectId": "p", "datasetId": "d", "routineId": "r"}},
            {"dataset": {"dataset": {"projectId": "p", "datasetId": "e"}, "targetTypes": ["VIEWS"]}},
            {"role": "READER", "someFutureKey": "zzz"},             # 不认识的类型：跳过
        ]}
        api = _FakeBqApi(resp)

        class C:
            bqapi = api
        out = real_ops.dataset_access_entries(C(), "p.d")
        assert api.kwargs == {"projectId": "p", "datasetId": "d", "accessPolicyVersion": 3}
        assert out == [
            ("READER", "specialGroup", "projectReaders", False),
            ("WRITER", "userByEmail", "etl@p.iam.gserviceaccount.com", False),
            ("roles/bigquery.dataViewer", "iamMember", "user:a@x.com", True),
            ("READER", "groupByEmail", "g@x.com", False),
            ("READER", "domain", "x.com", False),
            (None, "view", {"projectId": "p", "datasetId": "d", "tableId": "v"}, False),
            (None, "routine", {"projectId": "p", "datasetId": "d", "routineId": "r"}, False),
            (None, "dataset", {"dataset": {"projectId": "p", "datasetId": "e"}, "targetTypes": ["VIEWS"]}, False)]
        # 授权视图 / 例程 / 数据集仍能从新格式拿到引用
        assert core.authorized_refs(out) == [("授权视图", "p.d.v", "p"), ("授权例程", "p.d.r", "p"), ("授权数据集", "p.e", "p")]
        assert real_ops.dataset_access(C(), "p.d") == out              # list_principals 共用
        # 不认识的授权类型：跳过，[NOTE] 报出键名，同一类型只提示一次（两次读取共一行）
        err = capsys.readouterr().err
        assert err.count("[NOTE] 数据集 p.d 的 ACL 中有不认识的授权类型 someFutureKey，已跳过") == 1


class _FakeIam:
    """只实现 roles / organizations().roles() / projects().roles() 的 get(name=...)。"""

    def __init__(self, resp):
        self.resp, self.calls = resp, []

    def roles(self):
        return self

    def organizations(self):
        return self

    def projects(self):
        return self

    def get(self, name):
        self.calls.append(name)
        return _Req(self.resp)


class TestRoleDefinition:
    @pytest.mark.parametrize("resp, expected", [
        ({"includedPermissions": ["bigquery.tables.getData"]}, ({"bigquery.tables.getData"}, False)),
        ({"includedPermissions": ["bigquery.tables.getData"], "deleted": True}, ({"bigquery.tables.getData"}, True)),
        ({}, (set(), False)),
    ])
    def test_tr_rd_01_parses_permissions_and_deleted(self, resp, expected):
        iam = _FakeIam(resp)

        class C:
            def _build(self, name, version):
                assert (name, version) == ("iam", "v1")
                return iam
        for role in ("roles/bigquery.dataViewer", "organizations/1/roles/x", "projects/p/roles/y"):
            assert ops.role_definition(C(), role) == expected
        assert iam.calls == ["roles/bigquery.dataViewer", "organizations/1/roles/x", "projects/p/roles/y"]
