"""Teams, roles and permissions: who can see and do what."""

from __future__ import annotations

import copy

import pytest
from httpx import ASGITransport, AsyncClient

from app import apikeys, iam, state
from app import auth as auth_module
from app.config import settings
from app.llm import config as llm_config
from app.main import app

_INVITE = settings.invite_code


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(settings, "iam_default_role", "lead")
    monkeypatch.setattr(settings, "iam_shared_reports", False)
    monkeypatch.setattr(settings, "hig_enabled", False)
    stores = (
        auth_module._users,
        auth_module._username_index,
        auth_module._attempt_counts,
        auth_module._lockout_until,
        auth_module._lockout_level,
        iam._teams,
        iam._roles,
        state._stores,
        state._target_indexes,
        state._user_cases,
        state._user_folders,
        state._user_alerts,
        state._user_llm_runs,
        llm_config._configs,
        apikeys._keys,
        apikeys._hash_index,
    )
    for s in stores:
        s.clear()
    yield
    for s in stores:
        s.clear()


def _client() -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def _user(username: str, admin: bool = False) -> tuple[AsyncClient, str]:
    """A signed-in client for a fresh account."""
    c = _client()
    await c.post(
        "/auth/register",
        json={"username": username, "password": "password123", "invite_code": _INVITE},
    )
    r = await c.post("/auth/login", json={"username": username, "password": "password123"})
    assert r.status_code == 200
    uid = (await c.get("/auth/me")).json()["id"]
    if admin:
        auth_module._users[uid].is_admin = True
    return c, uid


def _result(rid: str, target: str, case_id: str | None, base: dict) -> dict:
    r = copy.deepcopy(base)
    r.update({"_id": rid, "target": target, "case_id": case_id})
    return r


async def _team_setup(domain_result):
    """Admin, a team with a lead, an analyst and a viewer, an outsider, and a
    team case holding one result scanned by the analyst."""
    admin, _ = await _user("boss", admin=True)
    lead, lead_id = await _user("lea")
    analyst, analyst_id = await _user("ana")
    viewer, viewer_id = await _user("vic")
    outsider, _ = await _user("oscar")
    team = (await admin.post("/admin/api/iam/teams", json={"name": "Blue"})).json()
    for uid, role in ((lead_id, "lead"), (analyst_id, "analyst"), (viewer_id, "viewer")):
        r = await admin.put(f"/teams/{team['id']}/members/{uid}", json={"role_id": role})
        assert r.status_code == 200
    case = (await analyst.post("/cases", json={"name": "Shared op", "team_id": team["id"]})).json()
    state._store_for(analyst_id)["r1"] = _result("r1", "evil.example", case["id"], domain_result)
    clients = {
        "admin": admin,
        "lead": lead,
        "analyst": analyst,
        "viewer": viewer,
        "outsider": outsider,
    }
    return clients, team, case


# ── Roles and resolution ──────────────────────────────────────────────────────


def test_builtin_roles_nest_and_cover_the_catalogue():
    viewer = iam.role_permissions("viewer")
    analyst = iam.role_permissions("analyst")
    lead = iam.role_permissions("lead")
    assert viewer < analyst < lead == iam.ALL
    assert "scan.run" not in viewer and "report.publish" not in analyst
    assert iam.role_permissions("no-such-role") == frozenset()


async def test_me_reports_role_permissions_and_teams(domain_result):
    clients, team, _ = await _team_setup(domain_result)
    me = (await clients["viewer"].get("/auth/me")).json()
    assert me["role_id"] == "lead" and "scan.run" in me["permissions"]  # personal default
    assert me["teams"] == [
        {
            "id": team["id"],
            "name": "Blue",
            "role_id": "viewer",
            "permissions": ["case.view", "export"],
        }
    ]
    assert (await clients["outsider"].get("/auth/me")).json()["teams"] == []


# ── Team cases: visibility ────────────────────────────────────────────────────


async def test_team_case_is_visible_to_members_only(domain_result):
    clients, team, case = await _team_setup(domain_result)
    for who in ("lead", "analyst", "viewer", "admin"):
        cases = (await clients[who].get("/cases")).json()
        assert [c["name"] for c in cases] == ["Shared op"], who
        assert cases[0]["team_name"] == "Blue"
        hits = (
            await clients[who].post(
                "/query", json={"query": 'kind == "domain"', "case_id": case["id"]}
            )
        ).json()
        assert [h["target"] for h in hits] == ["evil.example"], who
        assert (await clients[who].get(f"/cases/{case['id']}/graph")).status_code == 200, who
    out = clients["outsider"]
    assert (await out.get("/cases")).json() == []
    assert (
        await out.post("/query", json={"query": 'kind == "domain"', "case_id": case["id"]})
    ).status_code == 404
    assert (await out.get(f"/cases/{case['id']}/graph")).status_code == 404
    assert (await out.get("/store", params={"case_id": case["id"]})).status_code == 404
    assert (await out.patch(f"/cases/{case['id']}", json={"name": "x"})).status_code == 404
    assert (await out.patch("/store/r1", json={"is_private": True})).status_code == 404
    assert (await out.post("/results/r1/efi")).status_code == 404


async def test_case_list_carries_the_callers_permissions(domain_result):
    clients, _, _ = await _team_setup(domain_result)
    viewer_case = (await clients["viewer"].get("/cases")).json()[0]
    assert viewer_case["permissions"] == ["case.view", "export"] and viewer_case["mine"] is False
    analyst_case = (await clients["analyst"].get("/cases")).json()[0]
    assert "scan.run" in analyst_case["permissions"] and analyst_case["mine"] is True


async def test_personal_cases_stay_private_even_from_an_administrator_list(domain_result):
    clients, _, _ = await _team_setup(domain_result)
    mine = (await clients["viewer"].post("/cases", json={"name": "Private notes"})).json()
    assert "Private notes" not in [c["name"] for c in (await clients["lead"].get("/cases")).json()]
    assert "Private notes" not in [c["name"] for c in (await clients["admin"].get("/cases")).json()]
    assert (
        await clients["lead"].patch(f"/cases/{mine['id']}", json={"name": "x"})
    ).status_code == 404
    # An administrator can still act on it by id when needed.
    assert (
        await clients["admin"].patch(f"/cases/{mine['id']}", json={"name": "Renamed"})
    ).status_code == 200


# ── Team cases: what each role may do ─────────────────────────────────────────

# (method, path, body, permission needed). {case} is replaced by the case id.
_ACTIONS = [
    ("patch", "/cases/{case}", {"name": "Renamed"}, "case.write"),
    ("patch", "/cases/{case}", {"notes_md": "# draft"}, "report.write"),
    ("patch", "/store/r1", {"is_private": True}, "case.write"),
    ("post", "/analyse/domain", {"targets": ["x.example"], "case_id": "{case}"}, "scan.run"),
    ("post", "/cases/{case}/efi", None, "scan.run"),
    ("post", "/results/r1/efa/disasm?path=/nope", None, "scan.run"),
    ("delete", "/results/r1/efa?path=/nope", None, "case.write"),
    ("post", "/alerts", {"case_id": "{case}", "query": ""}, "alert.manage"),
    (
        "post",
        "/llm/runs",
        {"agent": "explainer", "scope": {"type": "case", "case_id": "{case}"}},
        "llm.run",
    ),
    ("delete", "/cases/{case}", None, "case.write"),
]


@pytest.mark.parametrize("role", ["viewer", "analyst", "lead"])
async def test_each_action_needs_its_permission(role, domain_result, monkeypatch):
    clients, team, case = await _team_setup(domain_result)
    # A member with no rights of its own outside the team: only the team role counts.
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    # Nothing is really scanned: an allowed scan stops at the target limit.
    monkeypatch.setattr(settings, "max_targets_per_request", 0)
    held = iam.role_permissions(role)
    client = clients[role]
    for method, path, body, perm in _ACTIONS:
        path = path.replace("{case}", case["id"])
        if body is not None:
            body = {k: (case["id"] if v == "{case}" else v) for k, v in body.items()}
            if "scope" in body:
                body = {**body, "scope": {**body["scope"], "case_id": case["id"]}}
        r = await client.request(method.upper(), path, json=body)
        if perm in held:
            assert r.status_code != 403, (role, method, path, r.text)
        else:
            assert r.status_code == 403, (role, method, path, r.status_code, r.text)
            assert perm in r.json()["detail"]


async def test_viewer_reads_and_exports_but_changes_nothing(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    monkeypatch.setattr(settings, "iam_shared_reports", False)
    v = clients["viewer"]
    assert (await v.get(f"/cases/{case['id']}/export")).status_code == 200
    assert (await v.get(f"/cases/{case['id']}/report")).status_code == 200
    assert (await v.put(f"/cases/{case['id']}/report", json={"notes_md": "x"})).status_code == 403
    assert (await v.post("/cases", json={"name": "mine"})).status_code == 403
    assert (await v.post("/analyse/domain", json={"targets": ["x.example"]})).status_code == 403
    assert (await v.post("/analyse/ip/hig", json={"target": "8.8.8.8"})).status_code == 403
    assert (await v.post("/folders", json={"name": "f"})).status_code == 403
    assert state._store_for(next(iter(state._stores)))["r1"]["target"] == "evil.example"


async def test_member_scan_lands_in_the_team_case(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    r = await clients["lead"].patch("/store/r1", json={"is_private": True})
    assert r.status_code == 200  # the analyst's result, edited by the lead
    owner, result = next((u, s["r1"]) for u, s in state._stores.items() if "r1" in s)
    assert result["is_private"] is True
    assert (await clients["lead"].delete("/store/r1")).status_code == 200
    assert "r1" not in state._store_for(owner)


# ── Reports, export and publishing ────────────────────────────────────────────


async def test_reports_follow_the_case_when_sharing_is_off(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    await clients["analyst"].put(f"/cases/{case['id']}/report", json={"notes_md": "# Findings"})
    out = clients["outsider"]
    # Historical behaviour, still available as a setting: every signed-in user
    # reaches every report.
    monkeypatch.setattr(settings, "iam_shared_reports", True)
    assert (await out.get(f"/cases/{case['id']}/report")).status_code == 200
    assert (await out.get(f"/cases/{case['id']}/export")).status_code == 200
    assert len((await out.get("/reports")).json()["reports"]) == 1
    monkeypatch.setattr(settings, "iam_shared_reports", False)
    assert (await out.get(f"/cases/{case['id']}/report")).status_code == 404
    assert (await out.get(f"/cases/{case['id']}/report-results")).status_code == 404
    assert (await out.get(f"/cases/{case['id']}/export")).status_code == 404
    assert (await out.put(f"/cases/{case['id']}/report", json={"notes_md": "x"})).status_code == 404
    assert (await out.get("/reports")).json()["reports"] == []
    assert len((await clients["viewer"].get("/reports")).json()["reports"]) == 1


async def test_publishing_needs_the_publish_permission(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    monkeypatch.setattr(settings, "iam_shared_reports", False)
    post = {"title": "Report", "body_md": "x", "case_id": case["id"]}
    assert (await clients["analyst"].post("/api/blog/posts", json=post)).status_code == 403
    assert (await clients["viewer"].post("/api/blog/posts", json=post)).status_code == 403
    assert (await clients["outsider"].post("/api/blog/posts", json=post)).status_code == 404
    assert (await clients["lead"].post("/api/blog/posts", json=post)).status_code < 300


# ── Personal role ─────────────────────────────────────────────────────────────


async def test_admin_sets_a_personal_role(domain_result):
    admin, _ = await _user("boss", admin=True)
    user, uid = await _user("ana")
    assert (await user.post("/cases", json={"name": "ok"})).status_code == 201
    r = await admin.patch(f"/admin/api/iam/users/{uid}", json={"role_id": "viewer"})
    assert r.json()["effective_role"] == "viewer"
    assert (await user.post("/cases", json={"name": "no"})).status_code == 403
    assert (await user.get("/cases")).status_code == 200
    assert (
        await admin.patch(f"/admin/api/iam/users/{uid}", json={"role_id": "nope"})
    ).status_code == 400
    r = await admin.patch(f"/admin/api/iam/users/{uid}", json={"role_id": None})
    assert r.json()["effective_role"] == "lead"
    assert (
        await user.patch(f"/admin/api/iam/users/{uid}", json={"role_id": "lead"})
    ).status_code == 403


# ── Team and role management ──────────────────────────────────────────────────


async def test_custom_role_grants_exactly_its_permissions(domain_result, monkeypatch):
    clients, team, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    admin = clients["admin"]
    r = await admin.post(
        "/admin/api/iam/roles",
        json={"name": "Scanner", "permissions": ["case.view", "scan.run"]},
    )
    assert r.status_code == 201
    role = r.json()
    _, uid = await _user("sam")
    sam = _client()
    await sam.post("/auth/login", json={"username": "sam", "password": "password123"})
    await admin.put(f"/teams/{team['id']}/members/{uid}", json={"role_id": role["id"]})
    assert (await sam.post(f"/cases/{case['id']}/efi")).status_code != 403
    assert (await sam.patch(f"/cases/{case['id']}", json={"name": "x"})).status_code == 403
    # Editing the role takes effect immediately.
    await admin.patch(
        f"/admin/api/iam/roles/{role['id']}",
        json={"name": "Scanner", "permissions": ["case.view", "scan.run", "case.write"]},
    )
    assert (await sam.patch(f"/cases/{case['id']}", json={"name": "x"})).status_code == 200
    # In use: cannot be deleted. Unknown permissions and built-ins are refused.
    assert (await admin.delete(f"/admin/api/iam/roles/{role['id']}")).status_code == 400
    assert (
        await admin.post("/admin/api/iam/roles", json={"name": "Bad", "permissions": ["root"]})
    ).status_code == 400
    assert (
        await admin.patch("/admin/api/iam/roles/viewer", json={"name": "V", "permissions": []})
    ).status_code == 400
    assert (
        await admin.post("/admin/api/iam/roles", json={"name": "viewer", "permissions": []})
    ).status_code == 400


async def test_lead_manages_members_without_escalating(domain_result):
    clients, team, _ = await _team_setup(domain_result)
    _, new_id = await _user("nina")
    tid = team["id"]
    lead, analyst, outsider = clients["lead"], clients["analyst"], clients["outsider"]
    assert (
        await analyst.put(f"/teams/{tid}/members/{new_id}", json={"role_id": "viewer"})
    ).status_code == 403
    assert (
        await outsider.put(f"/teams/{tid}/members/{new_id}", json={"role_id": "viewer"})
    ).status_code == 404
    assert (await outsider.get(f"/teams/{tid}/candidates")).status_code == 404
    names = [u["username"] for u in (await lead.get(f"/teams/{tid}/candidates")).json()]
    assert "nina" in names and "lea" not in names
    r = await lead.put(f"/teams/{tid}/members/{new_id}", json={"role_id": "analyst"})
    assert r.status_code == 200 and len(r.json()["members"]) == 4
    assert (
        await lead.put(f"/teams/{tid}/members/{new_id}", json={"role_id": "nope"})
    ).status_code == 400
    assert (await lead.delete(f"/teams/{tid}/members/{new_id}")).status_code == 200
    teams = (await lead.get("/teams")).json()["teams"]
    assert teams[0]["role_id"] == "lead" and "team.manage" in teams[0]["permissions"]
    assert (await outsider.get("/teams")).json()["teams"] == []


async def test_deleting_a_team_returns_its_cases_to_their_owners(domain_result):
    clients, team, case = await _team_setup(domain_result)
    r = await clients["admin"].delete(f"/admin/api/iam/teams/{team['id']}")
    assert r.json()["detached_cases"] == 1
    assert [c["name"] for c in (await clients["analyst"].get("/cases")).json()] == ["Shared op"]
    assert (await clients["lead"].get("/cases")).json() == []
    assert (await clients["lead"].get(f"/cases/{case['id']}/graph")).status_code == 404


async def test_case_can_move_into_and_out_of_a_team(domain_result):
    clients, team, _ = await _team_setup(domain_result)
    analyst, viewer, lead = clients["analyst"], clients["viewer"], clients["lead"]
    solo = (await analyst.post("/cases", json={"name": "Solo"})).json()
    assert "Solo" not in [c["name"] for c in (await lead.get("/cases")).json()]
    r = await analyst.patch(f"/cases/{solo['id']}", json={"team_id": team["id"]})
    assert r.json()["team_name"] == "Blue"
    assert "Solo" in [c["name"] for c in (await lead.get("/cases")).json()]
    # Only the creator (or an administrator) can take it back out.
    assert (await lead.patch(f"/cases/{solo['id']}", json={"team_id": None})).status_code == 403
    assert (await analyst.patch(f"/cases/{solo['id']}", json={"team_id": None})).status_code == 200
    # A viewer cannot file cases into the team; an unknown team is a 404.
    assert (
        await viewer.post("/cases", json={"name": "v", "team_id": team["id"]})
    ).status_code == 403
    assert (await analyst.post("/cases", json={"name": "v", "team_id": "nope"})).status_code == 404


async def test_admin_dashboard_lists_users_teams_roles(domain_result):
    clients, team, _ = await _team_setup(domain_result)
    data = (await clients["admin"].get("/admin/api/iam")).json()
    assert {p["id"] for p in data["permissions"]} == set(iam.PERMISSIONS)
    assert [r["id"] for r in data["roles"]][:3] == ["viewer", "analyst", "lead"]
    blue = data["teams"][0]
    assert blue["member_count"] == 3 and blue["case_count"] == 1
    vic = next(u for u in data["users"] if u["username"] == "vic")
    assert vic["teams"] == [{"id": team["id"], "name": "Blue", "role_id": "viewer"}]
    assert vic["effective_role"] == "lead" and vic["role_id"] is None
    assert (await clients["lead"].get("/admin/api/iam")).status_code == 403


async def test_deleted_account_leaves_its_teams(domain_result):
    clients, team, _ = await _team_setup(domain_result)
    vic = auth_module._username_index["vic"]
    assert (await clients["admin"].delete(f"/admin/api/users/{vic}")).status_code == 200
    assert vic not in iam.get_team(team["id"]).members


# ── Read-only API keys ────────────────────────────────────────────────────────


async def test_read_only_api_key_cannot_change_anything(domain_result):
    user, uid = await _user("ana")
    case = (await user.post("/cases", json={"name": "Mine"})).json()
    state._store_for(uid)["r9"] = _result("r9", "evil.example", case["id"], domain_result)
    created = (await user.post("/auth/api-keys", json={"name": "siem", "scope": "read"})).json()
    assert created["scope"] == "read"
    assert (
        await user.post("/auth/api-keys", json={"name": "x", "scope": "root"})
    ).status_code == 422
    api = _client()
    api.headers["Authorization"] = f"Bearer {created['key']}"
    assert [c["name"] for c in (await api.get("/api/v1/cases")).json()] == ["Mine"]
    assert (await api.get(f"/api/v1/cases/{case['id']}/export")).status_code == 200
    hits = (await api.post("/api/v1/query", json={"query": 'kind == "domain"'})).json()
    assert len(hits) == 1
    for method, path, body in [
        ("POST", "/api/v1/cases", {"name": "x"}),
        ("POST", "/api/v1/analyse/domain", {"targets": ["x.example"]}),
        ("DELETE", f"/api/v1/cases/{case['id']}", None),
        ("DELETE", "/api/v1/store", None),
        ("PUT", f"/api/v1/cases/{case['id']}/report", {"notes_md": "x"}),
        ("POST", "/api/v1/auth/api-keys", {"name": "more"}),
        ("POST", "/cases", {"name": "unprefixed"}),
    ]:
        r = await api.request(method, path, json=body)
        assert r.status_code == 403 and "read-only" in r.json()["detail"], (method, path)
    assert (await api.get("/api/v1/auth/me")).json()["permissions"] == ["case.view", "export"]
    # A full key keeps the account's rights.
    full = (await user.post("/auth/api-keys", json={"name": "soar"})).json()
    api.headers["Authorization"] = f"Bearer {full['key']}"
    assert (await api.post("/api/v1/cases", json={"name": "ok"})).status_code == 201


# ── Assistant ─────────────────────────────────────────────────────────────────


async def test_agents_follow_case_access(domain_result, monkeypatch):
    from app.llm import runner
    from tests.test_llm import FakeClient, _text, _wait

    clients, _, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    monkeypatch.setattr(settings, "llm_api_key", "team-key-0000000000")
    monkeypatch.setattr(llm_config, "_save_file", lambda: None)
    fake = FakeClient([_text("Seen from the team.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    body = {"agent": "explainer", "scope": {"type": "case", "case_id": case["id"]}}
    # The lead did not scan the result, but the case is the team's.
    r = await clients["lead"].post("/llm/runs", json=body)
    assert r.status_code == 202
    run = await _wait(clients["lead"], r.json()["id"])
    assert run["status"] == "done" and "evil.example" in fake.calls[0]["messages"][0]["content"]
    assert (await clients["viewer"].post("/llm/runs", json=body)).status_code == 403
    # An outsider with no right to run agents anywhere is refused outright; one
    # who can run agents on its own cases is told the case does not exist.
    assert (await clients["outsider"].post("/llm/runs", json=body)).status_code == 403
    monkeypatch.setattr(settings, "iam_default_role", "lead")
    assert (await clients["outsider"].post("/llm/runs", json=body)).status_code == 404
    monkeypatch.setattr(settings, "iam_default_role", "viewer")
    result = {"agent": "explainer", "scope": {"type": "result", "result_id": "r1"}}
    assert (await clients["viewer"].post("/llm/runs", json=result)).status_code == 403
    monkeypatch.setattr(settings, "iam_default_role", "lead")
    assert (await clients["outsider"].post("/llm/runs", json=result)).status_code == 404


# ── Feeds: Intel is the team feed, Public is every non-private scan ───────────


async def _targets(client, path: str) -> set[str]:
    return {r["target"] for r in (await client.get(path)).json()["results"]}


async def test_intel_is_the_team_feed_and_public_is_everything_shared(domain_result):
    clients, team, case = await _team_setup(domain_result)
    ana = auth_module._username_index["ana"]
    oscar = auth_module._username_index["oscar"]
    # Team case: one shared scan (r1 from the setup) and one private scan.
    state._store_for(ana)["r2"] = {
        **_result("r2", "team-private.example", case["id"], domain_result),
        "is_private": True,
    }
    # The outsider's own scans: one public, one private, in no team.
    state._store_for(oscar)["r3"] = _result("r3", "other-public.example", None, domain_result)
    state._store_for(oscar)["r4"] = {
        **_result("r4", "other-private.example", None, domain_result),
        "is_private": True,
    }

    team_feed = {"evil.example", "team-private.example"}
    for who in ("lead", "analyst", "viewer"):
        assert await _targets(clients[who], "/feed/results") == team_feed, who
    assert await _targets(clients["outsider"], "/feed/results") == {
        "other-public.example",
        "other-private.example",
    }
    assert await _targets(clients["admin"], "/feed/results") == team_feed | {
        "other-public.example",
        "other-private.example",
    }
    # Public: every non-private scan, whatever the team, and nothing private.
    assert await _targets(_client(), "/public/results") == {"evil.example", "other-public.example"}

    # The detail, query and similarity endpoints follow the same rule.
    assert (await clients["viewer"].get("/feed/results/r2")).status_code == 200
    assert (await clients["viewer"].get("/feed/results/r3")).status_code == 404
    assert (await clients["outsider"].get("/feed/results/r1")).status_code == 404
    assert (await clients["admin"].get("/feed/results/r4")).status_code == 200
    hits = (
        await clients["outsider"].post("/feed/query", json={"query": 'kind == "domain"'})
    ).json()
    assert {h["target"] for h in hits} == {"other-public.example", "other-private.example"}
    assert (await _client().get("/public/results/r2")).status_code == 404


async def test_without_teams_the_instance_is_one_team(domain_result):
    a, a_id = await _user("ana")
    b, b_id = await _user("bob")
    state._store_for(a_id)["r1"] = _result("r1", "shared.example", None, domain_result)
    state._store_for(a_id)["r2"] = {
        **_result("r2", "mine.example", None, domain_result),
        "is_private": True,
    }
    assert await _targets(b, "/feed/results") == {"shared.example"}
    assert await _targets(a, "/feed/results") == {"shared.example", "mine.example"}


# ── Report review before publishing ───────────────────────────────────────────


async def test_report_needs_every_reviewer_before_publishing(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "iam_shared_reports", False)
    lead, analyst, viewer, outsider = (
        clients[k] for k in ("lead", "analyst", "viewer", "outsider")
    )
    cid = case["id"]
    lea, ana, vic = (auth_module._username_index[n] for n in ("lea", "ana", "vic"))
    post = {"title": "Report", "body_md": "x", "case_id": cid}

    # Nothing to review yet, and no review requested: publishing is free.
    r = await analyst.post(f"/cases/{cid}/review", json={"reviewers": [lea]})
    assert r.status_code == 400 and "empty" in r.json()["detail"]
    await analyst.put(f"/cases/{cid}/report", json={"notes_md": "# Findings v1"})
    state0 = (await analyst.get(f"/cases/{cid}/review")).json()
    assert state0["review"] is None and state0["blocking"] is None
    # Reviewers are the people whose role allows it, never the author.
    assert [c["username"] for c in state0["candidates"]] == ["boss", "lea"]
    assert (
        await analyst.post(f"/cases/{cid}/review", json={"reviewers": [ana]})
    ).status_code == 400
    assert (
        await analyst.post(f"/cases/{cid}/review", json={"reviewers": [vic]})
    ).status_code == 400
    assert (await viewer.post(f"/cases/{cid}/review", json={"reviewers": [lea]})).status_code == 403
    assert (await outsider.get(f"/cases/{cid}/review")).status_code == 404

    boss = auth_module._username_index["boss"]
    r = await analyst.post(
        f"/cases/{cid}/review", json={"reviewers": [lea, boss], "message": "ready"}
    )
    review = r.json()["review"]
    assert review["status"] == "pending" and review["requested_by"] == "ana"
    assert (await lead.get("/reviews")).json()["waiting"][0]["case_id"] == cid
    assert (await analyst.get("/reviews")).json()["requested"][0]["status"] == "pending"
    blocked = await lead.post("/api/blog/posts", json=post)
    assert blocked.status_code == 409 and "lea, boss" in blocked.json()["detail"]

    # Only a named reviewer decides; asking for changes needs a reason.
    assert (
        await analyst.post(f"/cases/{cid}/review/decision", json={"decision": "approved"})
    ).status_code == 403
    assert (
        await lead.post(f"/cases/{cid}/review/decision", json={"decision": "changes_requested"})
    ).status_code == 400
    r = await lead.post(
        f"/cases/{cid}/review/decision",
        json={"decision": "changes_requested", "comment": "cite sources"},
    )
    assert r.json()["review"]["status"] == "changes_requested"
    assert "asked for changes" in (await lead.post("/api/blog/posts", json=post)).json()["detail"]
    await lead.post(f"/cases/{cid}/review/decision", json={"decision": "approved", "comment": "ok"})
    assert (await lead.post("/api/blog/posts", json=post)).status_code == 409  # boss still pending
    r = await clients["admin"].post(f"/cases/{cid}/review/decision", json={"decision": "approved"})
    assert r.json()["review"]["status"] == "approved"
    assert (await analyst.get(f"/cases/{cid}/review")).json()["blocking"] is None

    # Editing the report dismisses the approvals: what is published was reviewed.
    saved = await analyst.put(f"/cases/{cid}/report", json={"notes_md": "# Findings v2"})
    assert saved.json()["review_dismissed"] is True
    review = (await analyst.get(f"/cases/{cid}/review")).json()["review"]
    assert review["status"] == "pending" and all(r["dismissed"] for r in review["reviewers"])
    assert (await lead.post("/api/blog/posts", json=post)).status_code == 409
    for c in (lead, clients["admin"]):
        await c.post(f"/cases/{cid}/review/decision", json={"decision": "approved"})
    assert (await lead.post("/api/blog/posts", json=post)).status_code < 300
    # The case list never exposes reviewer ids, only the status.
    listed = (await analyst.get("/cases")).json()[0]
    assert listed["review_status"] == "approved" and "review" not in listed
    # Withdrawing the request frees publishing again.
    assert (await analyst.delete(f"/cases/{cid}/review")).status_code == 200
    assert (await analyst.get(f"/cases/{cid}/review")).json()["review"] is None


async def test_review_can_be_made_mandatory(domain_result, monkeypatch):
    clients, _, case = await _team_setup(domain_result)
    monkeypatch.setattr(settings, "review_required", True)
    await clients["analyst"].put(f"/cases/{case['id']}/report", json={"notes_md": "# Findings"})
    r = await clients["lead"].post(
        "/api/blog/posts", json={"title": "R", "body_md": "x", "case_id": case["id"]}
    )
    assert r.status_code == 409 and "requires a review" in r.json()["detail"]
    # A draft (not published) can still be saved.
    draft = {"title": "R", "body_md": "x", "case_id": case["id"], "is_published": False}
    assert (await clients["lead"].post("/api/blog/posts", json=draft)).status_code < 300


# ── Team workspace, edit lock and activity log ────────────────────────────────


async def test_coworking_lists_team_cases_only(domain_result):
    clients, team, case = await _team_setup(domain_result)
    await clients["viewer"].post("/cases", json={"name": "Personal"})  # default role allows it
    rows = (await clients["viewer"].get("/coworking")).json()
    assert rows["teams"] == ["Blue"]
    assert [r["name"] for r in rows["cases"]] == ["Shared op"]
    row = rows["cases"][0]
    assert row["team_name"] == "Blue" and row["owner"] == "ana" and row["result_count"] == 1
    assert row["has_report"] is False and row["permissions"] == ["case.view", "export"]
    assert (await clients["outsider"].get("/coworking")).json() == {"cases": [], "teams": []}


async def test_only_one_person_edits_a_case_at_a_time(domain_result):
    from app import locks

    clients, _, case = await _team_setup(domain_result)
    cid = case["id"]
    analyst, lead, viewer, outsider = (
        clients[k] for k in ("analyst", "lead", "viewer", "outsider")
    )
    locks._locks.clear()
    assert (await analyst.post(f"/cases/{cid}/lock")).json()["holder"] == "ana"
    assert (await analyst.post(f"/cases/{cid}/lock")).status_code == 200  # renewing is fine
    # The second person is told who has it, and can change nothing.
    r = await lead.post(f"/cases/{cid}/lock")
    assert r.status_code == 423 and "ana is editing this case" in r.json()["detail"]
    assert (await lead.put(f"/cases/{cid}/report", json={"notes_md": "mine"})).status_code == 423
    assert (await lead.patch(f"/cases/{cid}", json={"name": "Hijack"})).status_code == 423
    assert (await lead.delete(f"/cases/{cid}")).status_code == 423
    state_for_lead = (await lead.get(f"/cases/{cid}/lock")).json()
    assert (
        state_for_lead["locked"]
        and not state_for_lead["mine"]
        and "ana" in state_for_lead["message"]
    )
    assert (await lead.get(f"/cases/{cid}/report")).status_code == 200  # reading still works
    # The holder keeps working; roles still apply to the lock itself.
    assert (await analyst.put(f"/cases/{cid}/report", json={"notes_md": "# ok"})).status_code == 200
    assert (await viewer.post(f"/cases/{cid}/lock")).status_code == 403
    assert (await outsider.post(f"/cases/{cid}/lock")).status_code == 404
    # Someone else cannot release it, unless they manage the team.
    assert (await viewer.delete(f"/cases/{cid}/lock")).json()["released"] is False
    assert (await viewer.delete(f"/cases/{cid}/lock", params={"force": True})).status_code == 403
    assert (await lead.delete(f"/cases/{cid}/lock", params={"force": True})).json()[
        "released"
    ] is True
    assert (await lead.post(f"/cases/{cid}/lock")).status_code == 200
    # A lock nobody renews frees itself.
    locks._locks[cid]["expires"] = 0
    assert (await analyst.post(f"/cases/{cid}/lock")).json()["holder"] == "ana"
    assert (await analyst.delete(f"/cases/{cid}/lock")).json()["released"] is True
    assert (
        await lead.put(f"/cases/{cid}/report", json={"notes_md": "# now mine"})
    ).status_code == 200
    locks._locks.clear()


async def test_changes_to_a_team_case_are_logged(domain_result):
    from app import audit, locks

    audit._entries.clear()
    locks._locks.clear()
    clients, team, case = await _team_setup(domain_result)
    cid = case["id"]
    await clients["lead"].patch(f"/cases/{cid}", json={"name": "Shared op v2"})
    await clients["analyst"].put(f"/cases/{cid}/report", json={"notes_md": "# Findings"})
    await clients["analyst"].put(
        f"/cases/{cid}/report", json={"notes_md": "# Findings"}
    )  # unchanged
    await clients["lead"].patch("/store/r1", json={"is_private": True})
    log = (await clients["viewer"].get(f"/cases/{cid}/activity")).json()
    assert [(e["username"], e["action"]) for e in log] == [
        ("lea", "result.update"),
        ("ana", "report.save"),
        ("lea", "case.update"),
        ("ana", "case.create"),
    ]
    assert log[0]["target"] == "evil.example" and "is_private=True" in log[0]["detail"]
    assert (await clients["outsider"].get(f"/cases/{cid}/activity")).status_code == 404
    # The administrator sees everything, team changes included, and can filter.
    everything = (await clients["admin"].get("/admin/api/audit")).json()
    actions = {e["action"] for e in everything}
    assert {"team.create", "team.member.set", "case.create", "report.save"} <= actions
    lea = auth_module._username_index["lea"]
    mine = (await clients["admin"].get("/admin/api/audit", params={"user_id": lea})).json()
    assert mine and all(e["username"] == "lea" for e in mine)
    assert (await clients["lead"].get("/admin/api/audit")).status_code == 403
    audit._entries.clear()
