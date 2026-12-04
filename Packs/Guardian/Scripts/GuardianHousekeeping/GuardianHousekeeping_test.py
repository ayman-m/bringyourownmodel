import json
import pathlib

import pytest

import GuardianHousekeeping as hk


# --- test harness ----------------------------------------------------------------


def _multi_command_stub(handlers):
    def fake_execute(command, args):
        if command not in handlers:
            raise AssertionError("unexpected command: {} {}".format(command, args))
        return handlers[command](args)

    return fake_execute


def _get_list_router(lists):
    """`lists`: {list_name: contents_string_or_value}. Missing keys ->
    "item not found" error entry."""

    def handler(args):
        name = args["listName"]
        if name not in lists:
            return [{"Type": 4, "Contents": "Item not found (8) on list [{}]".format(name)}]
        return [{"Type": 1, "Contents": lists[name]}]

    return handler


def _capturing_set_list(sink):
    def handler(args):
        sink.setdefault("calls", []).append(dict(args))
        return [{"Type": 1, "Contents": "Done: list updated"}]

    return handler


def _capturing_create_list(sink, ok=True):
    def handler(args):
        sink.setdefault("calls", []).append(dict(args))
        if ok:
            return [{"Type": 1, "Contents": "Done: list created"}]
        return [{"Type": 4, "Contents": "disk full"}]

    return handler


def _get_time_handler(ts="2026-07-06T12:00:00.000Z"):
    def handler(args):
        return [{"Type": 1, "Contents": ts}]

    return handler


def _api_post_router(routes):
    """`routes`: {uri: fn(body_obj) -> response_value}. Wraps like the real
    Core REST API integration (`{"response": ...}`)."""

    def handler(args):
        uri = args["uri"]
        body = json.loads(args["body"])
        for prefix, fn in routes.items():
            if uri == prefix or (callable(prefix) and prefix(uri)):
                return [{"Type": 1, "Contents": {"response": fn(uri, body)}}]
        raise AssertionError("unrouted demisto-api-post uri: {}".format(uri))

    return handler


def _install(monkeypatch, handlers):
    monkeypatch.setattr(hk.demisto, "executeCommand", _multi_command_stub(handlers))
    monkeypatch.setattr(hk.demisto, "error", lambda msg: None)


#: Sentinel telling `_entry_execute_sync_router` to simulate a FAILED remote
#: probe (a `Type==4` inner entry) for that investigationId, instead of a
#: successful JSON payload.
_PROBE_ERROR = object()


def _entry_execute_sync_router(probe_map):
    """Fake `demisto-api-post` handler for `/entry/execute/sync` calls that
    distinguishes a `probe_key=` remote self-invocation (see
    `guardian_hk_read_incident_context`'s docstring -- the REAL mechanism,
    not a `${...}` DT-query) from a real remote action (`Set`/
    `GuardianReasoningTick`/`GuardianAuditWrite`), which always gets a
    generic success response. `probe_map`: ``{investigationId: value}``
    (or `_PROBE_ERROR` for that id to simulate a failed remote probe).
    Mirrors the RAW REST shape `/entry/execute/sync` actually returns
    (lowercase `contents`/`type` keys, confirmed live -- distinct from the
    CAPITALIZED `Contents`/`Type` shape `demisto.executeCommand` hands back
    to Python code, which is what wraps this as the OUTER entry).
    """

    def handler(args):
        assert args["uri"] == "/entry/execute/sync"
        body = json.loads(args["body"])
        inv_id = body["investigationId"]
        data = body["data"]
        if "probe_key=" in data:
            if inv_id not in probe_map:
                raise AssertionError("no probe response configured for investigationId {}".format(inv_id))
            value = probe_map[inv_id]
            if value is _PROBE_ERROR:
                inner = [{"type": 4, "contents": "boom"}]
            else:
                inner = [{"type": 1, "contents": json.dumps(value)}]
        else:
            inner = [{"type": 1, "contents": "ok"}]
        return [{"Type": 1, "Contents": {"response": inner}}]

    return handler


# --- guardian_hk_parse_iso / minutes_since ---------------------------------------


def test_parse_iso_z_suffix():
    dt = hk.guardian_hk_parse_iso("2026-07-06T12:00:00.000Z")
    assert dt is not None
    assert dt.year == 2026 and dt.month == 7 and dt.day == 6


def test_parse_iso_rejects_go_zero_value():
    assert hk.guardian_hk_parse_iso("0001-01-01T00:00:00Z") is None


def test_parse_iso_rejects_blank_and_none():
    assert hk.guardian_hk_parse_iso("") is None
    assert hk.guardian_hk_parse_iso("   ") is None
    assert hk.guardian_hk_parse_iso(None) is None


def test_parse_iso_rejects_garbage():
    assert hk.guardian_hk_parse_iso("not-a-date") is None


def test_minutes_since_normal():
    minutes = hk.guardian_hk_minutes_since("2026-07-06T11:00:00.000Z", "2026-07-06T12:00:00.000Z")
    assert abs(minutes - 60.0) < 0.01


def test_minutes_since_unparseable_returns_none():
    assert hk.guardian_hk_minutes_since("garbage", "2026-07-06T12:00:00.000Z") is None
    assert hk.guardian_hk_minutes_since("2026-07-06T11:00:00.000Z", None) is None


# --- guardian_hk_load_settings ----------------------------------------------------


def test_load_settings_defaults_when_missing(monkeypatch):
    _install(monkeypatch, {"getList": _get_list_router({})})
    settings = hk.guardian_hk_load_settings()
    assert settings["approval_sla_minutes"] == 60
    assert settings["audit_retention_days"] == 30
    assert settings["stalled_run_minutes"] == 15
    assert settings["awaiting_minutes"] == 30
    assert "watchdog_policy" not in settings


def test_load_settings_honors_overrides(monkeypatch):
    _install(
        monkeypatch,
        {
            "getList": _get_list_router(
                {
                    "guardian_settings": json.dumps(
                        {
                            "approval_sla_minutes": 30,
                            "audit_retention_days": 7,
                            "stalled_run_minutes": 20,
                            "awaiting_minutes": 10,
                            "watchdog_policy": {"running": "rearm"},
                        }
                    )
                }
            )
        },
    )
    settings = hk.guardian_hk_load_settings()
    assert settings["approval_sla_minutes"] == 30
    assert settings["audit_retention_days"] == 7
    assert settings["stalled_run_minutes"] == 20
    assert settings["awaiting_minutes"] == 10
    assert "watchdog_policy" not in settings  # an old key is ignored


def test_load_settings_ignores_non_positive_numbers(monkeypatch):
    _install(
        monkeypatch,
        {"getList": _get_list_router({"guardian_settings": json.dumps({"approval_sla_minutes": -5, "audit_retention_days": 0})})},
    )
    settings = hk.guardian_hk_load_settings()
    assert settings["approval_sla_minutes"] == 60
    assert settings["audit_retention_days"] == 30


# --- guardian_hk_reap_stale_approvals ---------------------------------------------


def test_reap_stale_approvals_expires_old_pending(monkeypatch):
    ledger = [
        {"approval_id": "a1", "status": "pending", "created_ts": "2026-07-06T10:00:00.000Z"},
        {"approval_id": "a2", "status": "pending", "created_ts": "2026-07-06T11:58:00.000Z"},
        {"approval_id": "a3", "status": "approved", "created_ts": "2026-07-06T09:00:00.000Z"},
        {"approval_id": "a4", "status": "pending", "created_ts": None},
    ]
    set_calls = {}
    _install(
        monkeypatch,
        {
            "getList": _get_list_router({"guardian_approvals_ledger": json.dumps(ledger)}),
            "setList": _capturing_set_list(set_calls),
        },
    )
    result = hk.guardian_hk_reap_stale_approvals("2026-07-06T12:00:00.000Z", 60)
    assert result["ok"] is True
    assert result["expired_count"] == 1
    assert result["expired_ids"] == ["a1"]
    saved = json.loads(set_calls["calls"][0]["listData"])
    by_id = {row["approval_id"]: row for row in saved}
    assert by_id["a1"]["status"] == "expired"
    assert by_id["a1"]["reason"].startswith("sla_expired")
    assert by_id["a2"]["status"] == "pending"  # too fresh
    assert by_id["a3"]["status"] == "approved"  # not pending
    assert by_id["a4"]["status"] == "pending"  # unparseable created_ts -- untouched


def test_reap_stale_approvals_no_op_when_nothing_stale(monkeypatch):
    ledger = [{"approval_id": "a1", "status": "pending", "created_ts": "2026-07-06T11:59:00.000Z"}]

    def boom_set_list(args):
        raise AssertionError("setList must not be called when nothing changed")

    _install(monkeypatch, {"getList": _get_list_router({"guardian_approvals_ledger": json.dumps(ledger)}), "setList": boom_set_list})
    result = hk.guardian_hk_reap_stale_approvals("2026-07-06T12:00:00.000Z", 60)
    assert result["ok"] is True
    assert result["expired_count"] == 0


def test_reap_stale_approvals_unreadable_list(monkeypatch):
    _install(monkeypatch, {"getList": _get_list_router({})})
    result = hk.guardian_hk_reap_stale_approvals("2026-07-06T12:00:00.000Z", 60)
    assert result["ok"] is False
    assert "unreadable" in result["error"]


# --- guardian_hk_release_approval -------------------------------------------------


def test_release_approval_marks_expired(monkeypatch):
    ledger = [{"approval_id": "a1", "status": "pending"}]
    set_calls = {}
    _install(
        monkeypatch,
        {"getList": _get_list_router({"guardian_approvals_ledger": json.dumps(ledger)}), "setList": _capturing_set_list(set_calls)},
    )
    result = hk.guardian_hk_release_approval("a1", "2026-07-06T12:00:00.000Z")
    assert result == {"ok": True, "released": True}
    saved = json.loads(set_calls["calls"][0]["listData"])
    assert saved[0]["status"] == "expired"
    assert saved[0]["reason"] == "stalled-watchdog-reap"


def test_release_approval_no_op_when_already_resolved(monkeypatch):
    ledger = [{"approval_id": "a1", "status": "denied"}]

    def boom_set_list(args):
        raise AssertionError("must not write when nothing to release")

    _install(monkeypatch, {"getList": _get_list_router({"guardian_approvals_ledger": json.dumps(ledger)}), "setList": boom_set_list})
    result = hk.guardian_hk_release_approval("a1", "2026-07-06T12:00:00.000Z")
    assert result == {"ok": True, "released": False}


def test_release_approval_no_op_when_missing(monkeypatch):
    _install(monkeypatch, {"getList": _get_list_router({"guardian_approvals_ledger": "[]"})})
    result = hk.guardian_hk_release_approval("missing", "2026-07-06T12:00:00.000Z")
    assert result == {"ok": True, "released": False}


def test_release_approval_none_id_no_op():
    assert hk.guardian_hk_release_approval(None, "2026-07-06T12:00:00.000Z") == {"ok": True, "released": False}


# --- guardian_hk_reap_expired_memory -----------------------------------------------


def test_reap_expired_memory_drops_only_expired_ttl_rows(monkeypatch):
    memory = [
        {"key": "m1", "updated_at": "2026-07-06T10:00:00.000Z", "ttl_seconds": 60},  # 2h old, 60s ttl -> expired
        {"key": "m2", "updated_at": "2026-07-06T11:59:30.000Z", "ttl_seconds": 3600},  # fresh, 1h ttl -> kept
        {"key": "m3", "updated_at": "2026-07-06T09:00:00.000Z", "ttl_seconds": None},  # permanent -> kept
        {"key": "m4", "updated_at": None, "ttl_seconds": 60},  # unparseable age -> kept (conservative)
    ]
    set_calls = {}
    _install(
        monkeypatch,
        {"getList": _get_list_router({"guardian_memory": json.dumps(memory)}), "setList": _capturing_set_list(set_calls)},
    )
    result = hk.guardian_hk_reap_expired_memory("2026-07-06T12:00:00.000Z")
    assert result["ok"] is True
    assert result["reaped_count"] == 1
    assert result["reaped_keys"] == ["m1"]
    saved = json.loads(set_calls["calls"][0]["listData"])
    kept_keys = {row["key"] for row in saved}
    assert kept_keys == {"m2", "m3", "m4"}


def test_reap_expired_memory_no_op_when_empty(monkeypatch):
    _install(monkeypatch, {"getList": _get_list_router({"guardian_memory": "[]"})})
    result = hk.guardian_hk_reap_expired_memory("2026-07-06T12:00:00.000Z")
    assert result == {"ok": True, "reaped_count": 0, "reaped_keys": []}


# --- guardian_hk_rotate_audit -----------------------------------------------------


def test_rotate_audit_shards_old_rows_and_trims_live_list(monkeypatch):
    rows = [
        {"ts": "2026-05-01T00:00:00.000Z", "action": "old1"},
        {"ts": "2026-05-01T01:00:00.000Z", "action": "old2"},
        {"ts": "2026-07-06T11:00:00.000Z", "action": "recent"},
        {"ts": None, "action": "no-ts"},
    ]
    set_calls = {}
    create_calls = {}

    _install(
        monkeypatch,
        {
            "getList": _get_list_router({"guardian_audit": json.dumps(rows)}),
            "setList": _capturing_set_list(set_calls),
            "createList": _capturing_create_list(create_calls),
        },
    )
    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)
    assert result["ok"] is True
    assert result["rotated_count"] == 2
    assert result["shards_touched"] == ["guardian_audit_shard_2026-05-01"]

    # the shard was created (didn't exist) with the two old rows
    shard_call = create_calls["calls"][0]
    assert shard_call["listName"] == "guardian_audit_shard_2026-05-01"
    shard_rows = json.loads(shard_call["listData"])
    assert [r["action"] for r in shard_rows] == ["old1", "old2"]

    # the live list keeps everything else
    live_calls = [c for c in set_calls.get("calls", []) if c["listName"] == "guardian_audit"]
    kept = json.loads(live_calls[0]["listData"])
    assert {r["action"] for r in kept} == {"recent", "no-ts"}


def test_rotate_audit_appends_to_existing_shard(monkeypatch):
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old-new"}]
    existing_shard = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old-existing"}]
    set_calls = {}

    def get_list(args):
        if args["listName"] == "guardian_audit":
            return [{"Type": 1, "Contents": json.dumps(rows)}]
        if args["listName"] == "guardian_audit_shard_2026-05-01":
            return [{"Type": 1, "Contents": json.dumps(existing_shard)}]
        raise AssertionError("unexpected getList: {}".format(args))

    _install(monkeypatch, {"getList": get_list, "setList": _capturing_set_list(set_calls)})
    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)
    assert result["ok"] is True
    shard_calls = [c for c in set_calls["calls"] if c["listName"] == "guardian_audit_shard_2026-05-01"]
    merged = json.loads(shard_calls[0]["listData"])
    assert {r["action"] for r in merged} == {"old-existing", "old-new"}


def test_rotate_audit_no_op_when_nothing_old(monkeypatch):
    rows = [{"ts": "2026-07-06T11:00:00.000Z", "action": "recent"}]

    def boom_set_list(args):
        raise AssertionError("must not write when nothing to rotate")

    _install(monkeypatch, {"getList": _get_list_router({"guardian_audit": json.dumps(rows)}), "setList": boom_set_list})
    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)
    assert result == {"ok": True, "rotated_count": 0, "shards_touched": []}


def test_rotate_audit_refuses_on_unparseable_now(monkeypatch):
    _install(monkeypatch, {"getList": _get_list_router({"guardian_audit": "[]"})})
    result = hk.guardian_hk_rotate_audit("not-a-date", 30)
    assert result["ok"] is False
    assert "refusing to rotate" in result["error"]


def test_rotate_audit_shard_write_failure_keeps_rows_in_live_list(monkeypatch):
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}]

    def get_list(args):
        if args["listName"] == "guardian_audit":
            return [{"Type": 1, "Contents": json.dumps(rows)}]
        return [{"Type": 4, "Contents": "some transient shard read error"}]

    set_calls = {}
    _install(monkeypatch, {"getList": get_list, "setList": _capturing_set_list(set_calls)})
    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)
    assert result["ok"] is False
    assert result["rotated_count"] == 0
    # the live list write, if any, must still contain the row (never lost)
    live_calls = [c for c in set_calls.get("calls", []) if c["listName"] == "guardian_audit"]
    if live_calls:
        kept = json.loads(live_calls[-1]["listData"])
        assert any(r["action"] == "old1" for r in kept)


def _rotation_world(monkeypatch, shard_contents):
    """One old audit row; the day-shard for it holds `shard_contents` (a text) or does not exist (``None``)."""
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}, {"ts": "2026-07-06T11:00:00.000Z", "action": "recent"}]
    lists = {"guardian_audit": json.dumps(rows)}
    if shard_contents is not None:
        lists["guardian_audit_shard_2026-05-01"] = shard_contents
    set_calls, create_calls = {}, {}
    _install(
        monkeypatch,
        {
            "getList": _get_list_router(lists),
            "setList": _capturing_set_list(set_calls),
            "createList": _capturing_create_list(create_calls),
        },
    )
    return set_calls, create_calls


@pytest.mark.parametrize("damaged", ["{not json", "this is not json at all", json.dumps({"a": "dict, not a list"}), json.dumps("a string")])
def test_rotate_audit_leaves_a_damaged_shard_untouched_and_writes_a_fresh_one(monkeypatch, damaged):
    set_calls, create_calls = _rotation_world(monkeypatch, damaged)

    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)

    assert result["ok"] is True and result["rotated_count"] == 1
    assert result["shards_touched"] == ["guardian_audit_shard_2026-05-01_r1"]
    assert result["damaged_shards"] == [{"shard": "guardian_audit_shard_2026-05-01", "written_to": "guardian_audit_shard_2026-05-01_r1"}]
    written = [c["listName"] for c in set_calls.get("calls", []) + create_calls.get("calls", [])]
    assert "guardian_audit_shard_2026-05-01" not in written  # the damaged shard is never written to
    fresh = [c for c in create_calls["calls"] if c["listName"] == "guardian_audit_shard_2026-05-01_r1"]
    assert [r["action"] for r in json.loads(fresh[0]["listData"])] == ["old1"]
    live = [c for c in set_calls["calls"] if c["listName"] == "guardian_audit"]
    assert [r["action"] for r in json.loads(live[0]["listData"])] == ["recent"]  # the rows are archived, so trimmed


@pytest.mark.parametrize("blank", ["", "  \n", None])
def test_rotate_audit_writes_a_blank_shard_normally_and_does_not_call_it_damaged(monkeypatch, blank):
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}]
    set_calls = {}
    _install(
        monkeypatch,
        {
            "getList": lambda args: [{"Type": 1, "Contents": json.dumps(rows)}] if args["listName"] == "guardian_audit"
            else [{"Type": 1, "Contents": blank}],
            "setList": _capturing_set_list(set_calls),
        },
    )

    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)

    assert result["ok"] is True and "damaged_shards" not in result
    assert result["shards_touched"] == ["guardian_audit_shard_2026-05-01"]
    shard = [c for c in set_calls["calls"] if c["listName"] == "guardian_audit_shard_2026-05-01"]
    assert [r["action"] for r in json.loads(shard[0]["listData"])] == ["old1"]


def test_the_report_has_no_damaged_line_for_a_blank_shard(monkeypatch):
    hk.RESULTS.clear()
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}]
    _install(
        monkeypatch,
        {
            "GetTime": _get_time_handler(),
            "getList": _get_list_router({
                "guardian_audit": json.dumps(rows), "guardian_audit_shard_2026-05-01": "",
                "guardian_approvals_ledger": "[]", "guardian_memory": "[]", "guardian_settings": "{}"}),
            "setList": lambda args: [{"Type": 1, "Contents": "Done"}],
            "demisto-api-post": lambda args: [{"Type": 1, "Contents": {"response": {"data": []}}}],
            "GuardianAuditWrite": lambda args: [{"Type": 1, "Contents": "Guardian audit row written"}],
        },
    )

    hk.main()

    assert "DAMAGED" not in hk.RESULTS[0].readable_output


def test_rotate_audit_appends_to_the_fresh_shard_of_an_earlier_sweep(monkeypatch):
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old-new"}]
    earlier = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old-earlier"}]
    set_calls = {}
    _install(
        monkeypatch,
        {
            "getList": _get_list_router({
                "guardian_audit": json.dumps(rows),
                "guardian_audit_shard_2026-05-01": "{not json",
                "guardian_audit_shard_2026-05-01_r1": json.dumps(earlier),
            }),
            "setList": _capturing_set_list(set_calls),
        },
    )

    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)

    assert result["ok"] is True and result["shards_touched"] == ["guardian_audit_shard_2026-05-01_r1"]
    merged = [c for c in set_calls["calls"] if c["listName"] == "guardian_audit_shard_2026-05-01_r1"]
    assert [r["action"] for r in json.loads(merged[0]["listData"])] == ["old-earlier", "old-new"]


def test_rotate_audit_keeps_the_rows_when_every_shard_name_is_damaged(monkeypatch):
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}]
    lists = {"guardian_audit": json.dumps(rows)}
    for suffix in ("",) + hk.GUARDIAN_HK_SHARD_FALLBACK_SUFFIXES:
        lists["guardian_audit_shard_2026-05-01" + suffix] = "{not json"
    set_calls, create_calls = {}, {}
    _install(
        monkeypatch,
        {"getList": _get_list_router(lists), "setList": _capturing_set_list(set_calls), "createList": _capturing_create_list(create_calls)},
    )

    result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)

    assert result["ok"] is False and result["rotated_count"] == 0
    assert "damaged" in result["shard_errors"][0]["error"]
    assert create_calls == {} and [c for c in set_calls.get("calls", []) if c["listName"].startswith("guardian_audit_shard")] == []


def test_rotate_audit_with_a_healthy_or_missing_shard_reports_no_damage(monkeypatch):
    for shard in (json.dumps([]), None):
        _rotation_world(monkeypatch, shard)
        result = hk.guardian_hk_rotate_audit("2026-07-06T12:00:00.000Z", 30)
        assert result["ok"] is True and "damaged_shards" not in result
        assert result["shards_touched"] == ["guardian_audit_shard_2026-05-01"]


def test_the_report_names_a_damaged_shard(monkeypatch):
    hk.RESULTS.clear()
    rows = [{"ts": "2026-05-01T00:00:00.000Z", "action": "old1"}]
    _install(
        monkeypatch,
        {
            "GetTime": _get_time_handler(),
            "getList": _get_list_router({
                "guardian_audit": json.dumps(rows), "guardian_audit_shard_2026-05-01": "{not json",
                "guardian_approvals_ledger": "[]", "guardian_memory": "[]", "guardian_settings": "{}"}),
            "setList": lambda args: [{"Type": 1, "Contents": "Done"}],
            "createList": lambda args: [{"Type": 1, "Contents": "Done"}],
            "demisto-api-post": lambda args: [{"Type": 1, "Contents": {"response": {"data": []}}}],
            "GuardianAuditWrite": lambda args: [{"Type": 1, "Contents": "Guardian audit row written"}],
        },
    )

    hk.main()

    text = hk.RESULTS[0].readable_output
    assert "DAMAGED shard guardian_audit_shard_2026-05-01 left untouched" in text
    assert "guardian_audit_shard_2026-05-01_r1" in text


# --- guardian_hk_consolidate_ledgers -----------------------------------------------


def test_consolidate_ledgers_recovers_missing_buffered_row(monkeypatch):
    shared_rows = [{"ts": "t1", "action": "a", "run_id": "100", "tick_id": 1}]
    buffer_100 = [
        {"ts": "t1", "action": "a", "run_id": "100", "tick_id": 1},  # already present -- skip
        {"ts": "t2", "action": "b", "run_id": "100", "tick_id": 2},  # missing -- recover
    ]
    set_calls = {}

    _install(
        monkeypatch,
        {
            "getList": _get_list_router({"guardian_audit": json.dumps(shared_rows)}),
            "setList": _capturing_set_list(set_calls),
            "demisto-api-post": _entry_execute_sync_router({"100": buffer_100}),
        },
    )
    result = hk.guardian_hk_consolidate_ledgers([{"id": "100", "investigation_id": "100"}])
    assert result["ok"] is True
    assert result["recovered_count"] == 1
    saved = json.loads(set_calls["calls"][0]["listData"])
    assert len(saved) == 2
    assert any(r["action"] == "b" for r in saved)


def test_consolidate_ledgers_no_op_when_all_present(monkeypatch):
    shared_rows = [{"ts": "t1", "action": "a", "run_id": "100"}]
    buffer_100 = [{"ts": "t1", "action": "a", "run_id": "100"}]

    def boom_set_list(args):
        raise AssertionError("must not write when nothing new")

    _install(
        monkeypatch,
        {
            "getList": _get_list_router({"guardian_audit": json.dumps(shared_rows)}),
            "setList": boom_set_list,
            "demisto-api-post": _entry_execute_sync_router({"100": buffer_100}),
        },
    )
    result = hk.guardian_hk_consolidate_ledgers([{"id": "100", "investigation_id": "100"}])
    assert result["ok"] is True
    assert result["recovered_count"] == 0


def test_consolidate_ledgers_records_read_error_without_crashing(monkeypatch):
    _install(
        monkeypatch,
        {"getList": _get_list_router({"guardian_audit": "[]"}), "demisto-api-post": _entry_execute_sync_router({"999": _PROBE_ERROR})},
    )
    result = hk.guardian_hk_consolidate_ledgers([{"id": "999", "investigation_id": "999"}])
    assert result["ok"] is True
    assert result["recovered_count"] == 0
    assert result["read_errors"][0]["incident_id"] == "999"


def test_consolidate_ledgers_skips_uninvestigated_incident(monkeypatch):
    # An un-investigated incident (empty investigation_id) has no buffer to
    # consolidate and is skipped silently (never probed, not an error).
    def boom(args):
        raise AssertionError("must not probe an un-investigated incident")

    _install(monkeypatch, {"getList": _get_list_router({"guardian_audit": "[]"}), "demisto-api-post": boom})
    result = hk.guardian_hk_consolidate_ledgers([{"id": "50", "investigation_id": ""}])
    assert result["ok"] is True
    assert result["recovered_count"] == 0
    assert result["read_errors"] == []


# --- guardian_hk_probe_context / guardian_hk_read_incident_context (the real,
# non-${...}, remote-context-read mechanism) --------------------------------------


def test_probe_context_reads_own_context(monkeypatch):
    monkeypatch.setattr(hk.demisto, "context", lambda: {"Guardian": {"Loop": {"status": "running"}}})
    assert hk.guardian_hk_probe_context("Loop") == {"status": "running"}


def test_probe_context_missing_key_returns_none(monkeypatch):
    monkeypatch.setattr(hk.demisto, "context", lambda: {})
    assert hk.guardian_hk_probe_context("Loop") is None


def test_read_incident_context_success(monkeypatch):
    calls = []

    def api_post(args):
        calls.append(args)
        return _entry_execute_sync_router({"55": {"status": "running"}})(args)

    _install(monkeypatch, {"demisto-api-post": api_post})
    result = hk.guardian_hk_read_incident_context("55", "Loop")
    assert result["ok"] is True
    assert result["data"] == {"status": "running"}
    body = json.loads(calls[0]["body"])
    assert body["investigationId"] == "55"
    assert body["data"] == "!GuardianHousekeeping probe_key=Loop"


def test_read_incident_context_remote_error(monkeypatch):
    _install(monkeypatch, {"demisto-api-post": _entry_execute_sync_router({"56": _PROBE_ERROR})})
    result = hk.guardian_hk_read_incident_context("56", "Loop")
    assert result["ok"] is False
    assert "failed" in result["error"]


def test_read_incident_context_no_loop_state_yet(monkeypatch):
    """A brand-new incident whose tick 0 hasn't run yet has no Guardian.Loop
    key at all -- guardian_ctx_read's own default (None) round-trips
    through json.dumps/json.loads as a clean `null`, not an error."""
    _install(monkeypatch, {"demisto-api-post": _entry_execute_sync_router({"57": None})})
    result = hk.guardian_hk_read_incident_context("57", "Loop")
    assert result["ok"] is True
    assert result["data"] is None


# --- the incidents of the Guardian Agent Run type ---------------------------------------------------------------


def test_search_active_runs_excludes_pending_and_sorts_newest_first(monkeypatch):
    """The watchdog reads ONE 200-row page. Pending incidents must be left out
    by the query itself, or a fetch integration filing alerts as this type
    fills the page and hides the real runs (seen live: 18 of 24 missed)."""
    bodies = []

    def api_post(args):
        assert args["uri"] == "/incidents/search"
        bodies.append(json.loads(args["body"]))
        return [{"Type": 1, "Contents": {"response": {"data": [
            {"id": "7", "name": "run", "modified": "2026-07-06T11:00:00Z", "status": 1, "investigationId": "7"},
        ]}}}]

    _install(monkeypatch, {"demisto-api-post": api_post})
    result = hk.guardian_hk_search_active_agent_run_incidents()

    assert result["ok"] is True
    assert [inc["id"] for inc in result["data"]] == ["7"]
    flt = bodies[0]["filter"]
    assert flt["query"] == 'type:"Guardian Agent Run" and -status:closed and -status:Pending'
    assert flt["sort"] == [{"field": "modified", "asc": False}]
    assert flt["size"] == 200 and flt["page"] == 0




# --- the watchdog's fake tenant ------------------------------------------------------------------------------------------

NOW_TS = "2026-07-06T12:00:00.000Z"
NOW_EPOCH = 1783339200  # NOW_TS in seconds since the epoch
SETTINGS = {"stalled_run_minutes": 15, "approval_sla_minutes": 60, "awaiting_minutes": 30}


def ago(minutes):
    """The ISO time `minutes` before NOW_TS."""
    import datetime

    when = datetime.datetime(2026, 7, 6, 12, 0, 0, tzinfo=datetime.timezone.utc) - datetime.timedelta(minutes=minutes)
    return when.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class Tenant:
    """What the sweep talks to: incidents (searched by field query, or by id), their custom fields, the Lists, `taskComplete`, remote
    entries (`probe_key=` reads, `Set`, audit notes), `/lists/names` and `/lists/delete`. Everything it was asked is kept for assertions."""

    def __init__(self, monkeypatch, lists=None, probes=None, task_reply=None, names=None, closed=(), list_names_command="demisto-api-get"):
        self.incidents = {}
        self.lists = dict(lists or {})
        self.probes = dict(probes or {})
        self.inboxes = {}       # investigationId -> the value of Guardian.Inbox a `probe_key=Inbox` read answers
        self.task_reply = task_reply
        self.tasks = []
        self.searches = []      # the filter of every /incidents/search
        self.remote = []        # (investigationId, data) of every /entry/execute/sync that is not a probe
        self.probed = []
        self.deleted = []
        self.names = list(names or [])
        self.closed = set(closed)
        self.calls = []
        self.list_names_command = list_names_command
        handlers = {
            "GetTime": _get_time_handler(NOW_TS),
            "getList": self.get_list,
            "setList": self.set_list,
            "createList": self.set_list,
            "demisto-api-post": self.api_post,
            "demisto-api-get": self.api_get,
            "core-api-get": self.api_get,
            "taskComplete": self.task_complete,
        }
        monkeypatch.setattr(hk.demisto, "executeCommand", self.execute_with(handlers))
        monkeypatch.setattr(hk.demisto, "error", lambda msg: None)
        monkeypatch.setattr(hk.demisto, "debug", lambda msg: None)
        monkeypatch.setattr(hk.demisto, "incident", lambda: {"id": "999"})

    def execute_with(self, handlers):
        def execute(command, args):
            self.calls.append(command)
            if command not in handlers:
                raise AssertionError("unexpected command: {} {}".format(command, args))
            return handlers[command](args)

        return execute

    def add_run(self, incident_id, run_status, heartbeat_minutes_ago=None, modified_minutes_ago=0, status=1, name="run"):
        custom = {"guardianrunstatus": run_status}
        if heartbeat_minutes_ago is not None:
            custom["guardianheartbeat"] = ago(heartbeat_minutes_ago)
        self.incidents[str(incident_id)] = {"id": str(incident_id), "name": name, "version": 1, "status": status,
                                            "modified": ago(modified_minutes_ago), "CustomFields": custom}

    def add_loop_list(self, incident_id, state, heartbeat_minutes_ago=None, token="tok-1", **header):
        stamped = dict(state, heartbeat=ago(heartbeat_minutes_ago)) if heartbeat_minutes_ago is not None else state
        self.lists["guardian_loopstate_{}".format(incident_id)] = hk.guardian_loopstate_pack(
            stamped, dict({"token": token, "driver": "loop", "begun_at": ago(300), "passes": 3}, **header))

    def get_list(self, args):
        name = args["listName"]
        if name not in self.lists:
            return [{"Type": 4, "Contents": "Item not found (8) on list [{}]".format(name)}]
        value = self.lists[name]
        return [{"Type": 1, "Contents": value if isinstance(value, str) else json.dumps(value)}]

    def set_list(self, args):
        self.lists[args["listName"]] = args["listData"]
        return [{"Type": 1, "Contents": "Done"}]

    def task_complete(self, args):
        self.tasks.append(dict(args))
        return self.task_reply if self.task_reply is not None else [{"Type": 1, "Contents": '{"id":["7"]}'}]

    def api_get(self, args):
        assert args["uri"] == "/lists/names"
        return [{"Type": 1, "Contents": {"response": list(self.names)}}]

    def watch_results(self):
        live = [inc for inc in self.incidents.values() if inc["CustomFields"].get("guardianrunstatus") in hk.GUARDIAN_HK_LIVE_STATUSES and inc["status"] != 2]
        return sorted(live, key=lambda inc: inc["modified"])

    def api_post(self, args):
        uri, body = args["uri"], json.loads(args["body"])
        if uri == "/incidents/search":
            flt = body["filter"]
            self.searches.append(flt)
            if "query" in flt:
                results = self.watch_results()
                size, page = flt["size"], flt["page"]
                return [{"Type": 1, "Contents": {"response": {"total": len(results), "data": results[page * size:(page + 1) * size]}}}]
            found = [dict(self.incidents[i]) for i in flt["id"] if i in self.incidents]
            found += [{"id": i, "status": 2} for i in flt["id"] if i in self.closed and i not in self.incidents]
            return [{"Type": 1, "Contents": {"response": {"total": len(found), "data": found}}}]
        if uri == "/incident":
            self.incidents[body["id"]] = body
            return [{"Type": 1, "Contents": {"response": body}}]
        if uri == "/lists/delete":
            self.deleted.append(body["id"])
            self.lists.pop(body["id"], None)
            return [{"Type": 1, "Contents": {"response": "{}"}}]
        if uri == "/entry/execute/sync":
            inv, data = body["investigationId"], body["data"]
            if "probe_key=" in data:
                self.probed.append(inv)
                value = self.inboxes.get(inv) if "probe_key=Inbox" in data else self.probes.get(inv)
                if value is _PROBE_ERROR:
                    return [{"Type": 1, "Contents": {"response": [{"type": 4, "contents": "boom"}]}}]
                return [{"Type": 1, "Contents": {"response": [{"type": 1, "contents": json.dumps(value)}]}}]
            self.remote.append((inv, data))
            return [{"Type": 1, "Contents": {"response": [{"type": 1, "contents": "ok"}]}}]
        raise AssertionError("unrouted uri {}".format(uri))

    def status_of(self, incident_id):
        return self.incidents[str(incident_id)]["CustomFields"].get("guardianrunstatus")

    def sweep(self, settings=None):
        found = hk.guardian_hk_search_watchdog_runs()
        return hk.guardian_hk_run_watchdog(found["runs"], NOW_TS, dict(SETTINGS, **(settings or {})))


# --- the search of the sessions that are still going -------------------------------------------------------------------------------


def test_the_search_asks_for_the_live_statuses_oldest_first_100_per_page(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(1, "running", 0)
    found = hk.guardian_hk_search_watchdog_runs()
    assert found["error"] is None and [run["id"] for run in found["runs"]] == ["1"]
    flt = tenant.searches[0]
    assert flt["query"] == "guardianrunstatus:(queued running waiting_approval waiting_analyst) and -status:closed"
    assert flt["sort"] == [{"field": "modified", "asc": True}] and flt["size"] == 100 and flt["page"] == 0
    assert found["runs"][0]["run_status"] == "running" and found["runs"][0]["heartbeat"]


def test_the_search_pages_one_call_at_a_time_and_stops_at_five_pages(monkeypatch):
    tenant = Tenant(monkeypatch)
    for number in range(620):
        tenant.add_run(number, "running", 0, modified_minutes_ago=1000 - number)
    found = hk.guardian_hk_search_watchdog_runs()
    assert len(found["runs"]) == 500 and [flt["page"] for flt in tenant.searches] == [0, 1, 2, 3, 4]
    assert found["runs"][0]["id"] == "0"  # the oldest first


def test_the_search_stops_at_a_short_page(monkeypatch):
    tenant = Tenant(monkeypatch)
    for number in range(130):
        tenant.add_run(number, "running", 0)
    found = hk.guardian_hk_search_watchdog_runs()
    assert len(found["runs"]) == 130 and [flt["page"] for flt in tenant.searches] == [0, 1]


def test_a_page_that_fails_ends_the_search_with_what_was_found(monkeypatch):
    tenant = Tenant(monkeypatch)
    for number in range(150):
        tenant.add_run(number, "running", 0)
    original = tenant.api_post

    def failing(args):
        if json.loads(args["body"]).get("filter", {}).get("page") == 1:
            return [{"Type": 4, "Contents": "the server is busy"}]
        return original(args)

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({"demisto-api-post": failing}))
    found = hk.guardian_hk_search_watchdog_runs()
    assert len(found["runs"]) == 100 and "busy" in found["error"]


# --- the watchdog ------------------------------------------------------------------------------------------------------------------


def test_a_run_that_works_is_not_read_at_all(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(1, "running", 3)
    tenant.add_run(2, "queued", 14)
    out = tenant.sweep()
    assert out["ok"] is True and out["stalled"] == [] and out["woken"] == [] and out["skipped"] == [] and out["errors"] == []
    assert tenant.probed == [] and tenant.remote == [] and tenant.tasks == [] and "getList" not in tenant.calls
    assert set(out) == {"ok", "stalled", "woken", "skipped", "errors", "corrected", "capped"}


def test_a_run_with_no_heartbeat_uses_the_incident_modified_time(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(1, "running", None, modified_minutes_ago=5)
    tenant.add_run(2, "running", None, modified_minutes_ago=40)
    tenant.probes["2"] = {"status": "running"}
    out = tenant.sweep()
    assert [item["incident_id"] for item in out["stalled"]] == ["2"]


def test_a_run_whose_age_cannot_be_read_is_left_alone(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(1, "running", None)
    tenant.incidents["1"]["modified"] = "garbage"
    out = tenant.sweep()
    assert out["stalled"] == [] and [item["incident_id"] for item in out["skipped"]] == ["1"] and tenant.remote == []


def test_a_stalled_running_run_is_stopped_in_its_context_marked_stalled_and_its_approval_released(monkeypatch):
    ledger = [{"approval_id": "a9", "status": "pending"}]
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps(ledger)},
                    probes={"2": {"status": "running", "pending": {"approval_id": "a9"}}})
    tenant.add_run(2, "running", 47)
    out = tenant.sweep()
    assert out["ok"] is True and len(out["stalled"]) == 1
    item = out["stalled"][0]
    assert (item["incident_id"], item["minutes_stale"], item["driver"], item["approval_released"]) == ("2", 47, "scheduled", True)
    closes = [data for inv, data in tenant.remote if inv == "2" and data.startswith("!GuardianHousekeeping")]
    assert closes == ['!GuardianHousekeeping close_reason="stalled: no heartbeat for 47 minutes"']
    assert any(data.startswith("!GuardianAuditWrite") for _inv, data in tenant.remote)
    assert tenant.status_of(2) == "stalled"
    assert json.loads(tenant.lists["guardian_approvals_ledger"])[0]["status"] == "expired"


def test_a_run_whose_session_has_ended_is_not_stalled_its_status_is_corrected(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"3": {"status": "done"}})
    tenant.add_run(3, "running", 90)
    out = tenant.sweep()
    assert out["stalled"] == [] and out["corrected"] == [{"incident_id": "3", "from": "running", "to": "done"}]
    assert tenant.remote == [] and tenant.status_of(3) == "done"
    assert tenant.sweep()["corrected"] == []  # it left the search


def test_a_run_with_no_loop_state_anywhere_only_gets_its_status_changed(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"4": None})
    tenant.add_run(4, "queued", 90)
    out = tenant.sweep()
    assert [item["incident_id"] for item in out["stalled"]] == ["4"] and tenant.remote == [] and tenant.status_of(4) == "stalled"


@pytest.mark.parametrize("status,minutes,stalled", [
    ("waiting_approval", 134, False), ("waiting_approval", 136, True),   # 60 + 15 + 60 = 135 minutes
    ("waiting_analyst", 104, False), ("waiting_analyst", 106, True),     # 30 + 15 + 60 = 105 minutes
])
def test_a_waiting_scheduled_run_is_given_its_wait_plus_the_stall_limit_plus_an_hour(monkeypatch, status, minutes, stalled):
    tenant = Tenant(monkeypatch, probes={"5": {"status": "running"}})
    tenant.add_run(5, status, minutes)
    out = tenant.sweep()
    assert bool(out["stalled"]) is stalled and tenant.tasks == []  # a scheduled session polls for itself: never woken


def test_the_limits_follow_the_settings(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"5": {"status": "running"}})
    tenant.add_run(5, "waiting_approval", 100)
    assert tenant.sweep(dict(approval_sla_minutes=10))["stalled"][0]["incident_id"] == "5"  # 10 + 15 + 60 = 85 < 100
    tenant = Tenant(monkeypatch, probes={"6": {"status": "running"}})
    tenant.add_run(6, "running", 20)
    assert tenant.sweep(dict(stalled_run_minutes=30))["stalled"] == []


def test_one_sweep_acts_on_at_most_fifty_runs_and_says_so(monkeypatch):
    tenant = Tenant(monkeypatch)
    for number in range(60):
        tenant.add_run(number, "running", 90, modified_minutes_ago=500 - number)
        tenant.probes[str(number)] = {"status": "running"}
    out = tenant.sweep()
    assert len(out["stalled"]) == 50 and out["capped"] is True
    assert [item["incident_id"] for item in out["stalled"]] == [str(number) for number in range(50)]  # the oldest first
    assert tenant.status_of(55) == "running"


def test_a_failure_on_one_run_does_not_stop_the_others(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"1": _PROBE_ERROR, "2": {"status": "running"}})
    tenant.add_run(1, "running", 90, modified_minutes_ago=100)
    tenant.add_run(2, "running", 90, modified_minutes_ago=50)
    out = tenant.sweep()
    assert out["ok"] is False and out["errors"][0]["incident_id"] == "1" and out["errors"][0]["stage"] == "context_read"
    assert [item["incident_id"] for item in out["stalled"]] == ["2"]
    assert tenant.status_of(1) == "running"  # nothing was changed on the run that could not be read


def test_a_run_whose_state_was_closed_but_whose_status_write_failed_is_corrected_by_the_next_sweep(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"7": {"status": "stopped", "stall_reason": "stalled: no heartbeat for 20 minutes"}})
    tenant.add_run(7, "running", 90)
    assert tenant.sweep()["corrected"][0]["to"] == "stopped"


def test_the_watchdog_never_posts_a_tick_and_the_policy_is_gone():
    assert not hasattr(hk, "guardian_hk_rearm_incident") and not hasattr(hk, "guardian_hk_classify_stall")
    assert not hasattr(hk, "GUARDIAN_HK_DEFAULT_WATCHDOG_POLICY") and "watchdog_policy" not in hk.guardian_hk_load_settings.__doc__


def test_the_watchdog_reports_an_unreadable_clock_as_an_error(monkeypatch):
    out = hk.guardian_hk_run_watchdog([{"id": "1"}], "garbage", SETTINGS)
    assert out["ok"] is False and out["errors"][0]["stage"] == "clock"


# --- the watchdog, sessions driven by the playbook loop (XSOAR pack) -------------------------------------------------------------------


def waiting_state(approval=True, deadline_in=3000, since_ago=600, **extra):
    waiting = {"since_epoch": NOW_EPOCH - since_ago, "deadline_epoch": NOW_EPOCH + deadline_in}
    if approval:
        return dict({"status": "running", "session_id": "s1", "tick": 4, "pending": dict(waiting, approval_id="a-1", kind="tool")}, **extra)
    return dict({"status": "running", "session_id": "s1", "tick": 4, "awaiting_analyst": waiting}, **extra)


def test_a_stalled_loop_session_is_closed_in_its_state_list_behind_its_token_and_in_the_context_copy(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])},
                    probes={"11": {"status": "running", "heartbeat": ago(50)}})
    tenant.add_run(11, "running", 50)
    tenant.add_loop_list(11, {"status": "running", "session_id": "s1", "tick": 4, "messages": [{"role": "user", "content": "x"}]}, heartbeat_minutes_ago=50,
                         passes=7, pass_limit=45, inflight={"turn": 4, "attempt": 1})
    out = tenant.sweep()
    assert out["ok"] is True and out["stalled"][0]["driver"] == "loop"
    header = json.loads(tenant.lists["guardian_loopstate_11"])
    state = hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_11"])
    assert header["token"] == "tok-1" and header["status"] == "stopped" and header["passes"] == 7 and "inflight" not in header
    assert state["status"] == "stopped" and state["stall_reason"] == "stalled: no heartbeat for 50 minutes" and state["messages"]
    assert ("11", '!GuardianHousekeeping close_reason="stalled: no heartbeat for 50 minutes"') in tenant.remote
    assert tenant.status_of(11) == "stalled" and tenant.probed == ["11", "11"]  # the context copy, then the inbox


def test_a_stalled_loop_session_that_waits_has_its_approval_released_from_its_record(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
    tenant.add_run(12, "waiting_approval", 300)
    tenant.add_loop_list(12, waiting_state(deadline_in=3000), heartbeat_minutes_ago=300)  # past the deadline, the wake finds nothing
    tenant.task_reply = [{"Type": 1, "Contents": '{"id":null}'}]
    out = tenant.sweep()
    assert out["stalled"][0]["approval_released"] is True and json.loads(tenant.lists["guardian_approvals_ledger"])[0]["status"] == "expired"
    assert hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_12"])["pending"] is None


def test_a_loop_session_whose_record_says_it_has_ended_is_not_stalled_its_status_is_corrected(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"13": {"status": "done", "driver": "loop"}})
    tenant.add_run(13, "running", 90)
    tenant.add_loop_list(13, {"status": "done", "session_id": "s1", "tick": 9}, heartbeat_minutes_ago=90)
    out = tenant.sweep()
    assert out["stalled"] == [] and out["corrected"] == [{"incident_id": "13", "from": "running", "to": "done"}]
    assert tenant.remote == [] and hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_13"])["status"] == "done"


def test_an_ended_record_is_not_believed_on_its_own_a_scheduled_session_may_have_followed_it(monkeypatch):
    # the List is the leftover of an earlier loop session; the session that runs now is the scheduled driver's, waiting inside its wait
    tenant = Tenant(monkeypatch, probes={"17": {"status": "running", "driver": "scheduled"}})
    tenant.add_run(17, "waiting_approval", 30)
    tenant.add_loop_list(17, {"status": "stopped", "session_id": "s0", "tick": 9}, heartbeat_minutes_ago=300)
    out = tenant.sweep()
    assert out["corrected"] == [] and out["stalled"] == [] and out["woken"] == [] and tenant.status_of(17) == "waiting_approval"
    # the same leftover under a scheduled run that really is dead: the scheduled path stalls it, from the context
    tenant = Tenant(monkeypatch, probes={"18": {"status": "running", "driver": "scheduled"}})
    tenant.add_run(18, "running", 90)
    tenant.add_loop_list(18, {"status": "stopped", "session_id": "s0", "tick": 9}, heartbeat_minutes_ago=300)
    out = tenant.sweep()
    assert [(item["incident_id"], item["driver"]) for item in out["stalled"]] == [("18", "scheduled")] and out["corrected"] == []


def test_the_newest_of_the_field_and_the_record_is_the_heartbeat(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(14, "running", 50)  # the incident field is old, the pass has just saved
    tenant.add_loop_list(14, {"status": "running", "session_id": "s1", "tick": 4}, heartbeat_minutes_ago=2)
    assert tenant.sweep()["stalled"] == []
    tenant = Tenant(monkeypatch)
    tenant.add_run(15, "running", 2)  # the record is old, the cost write is fresh
    tenant.add_loop_list(15, {"status": "running", "session_id": "s1", "tick": 4}, heartbeat_minutes_ago=50)
    assert tenant.sweep()["stalled"] == []


def test_a_stub_of_an_earlier_loop_session_does_not_hide_a_scheduled_session_or_end_it(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"16": {"status": "running", "driver": "scheduled"}})
    tenant.add_run(16, "running", 90)
    tenant.lists["guardian_loopstate_16"] = hk.guardian_loopstate_stub({"status": "done", "session_id": "s0", "tick": 9}, {"token": "old", "driver": "loop"})
    out = tenant.sweep()
    assert out["stalled"][0]["driver"] == "scheduled" and out["corrected"] == []


@pytest.mark.parametrize("ledger_status", ["approved", "denied", "expired"])
def test_a_parked_session_whose_approval_is_resolved_gets_its_wait_task_completed(monkeypatch, ledger_status):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": ledger_status}])})
    tenant.add_run(21, "waiting_approval", 20)
    tenant.add_loop_list(21, waiting_state(), heartbeat_minutes_ago=20)
    out = tenant.sweep()
    assert [(item["incident_id"], item["kind"]) for item in out["woken"]] == [("21", "approval")] and out["stalled"] == []
    assert tenant.tasks == [{"id": "guardian-wait", "incidentId": "21"}]  # one attempt, for the incident of the run, not the Job's own


def test_a_parked_session_whose_approval_is_still_pending_and_not_due_is_left_alone(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
    tenant.add_run(22, "waiting_approval", 20)
    tenant.add_loop_list(22, waiting_state(), heartbeat_minutes_ago=20)
    out = tenant.sweep()
    assert out["woken"] == [] and out["stalled"] == [] and out["skipped"] == [] and tenant.tasks == []


def test_a_parked_session_whose_deadline_has_passed_is_woken_for_both_kinds_of_wait(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
    tenant.add_run(23, "waiting_approval", 70)
    tenant.add_loop_list(23, waiting_state(deadline_in=-60), heartbeat_minutes_ago=70)
    tenant.add_run(24, "waiting_analyst", 40)
    tenant.add_loop_list(24, waiting_state(approval=False, deadline_in=-60), heartbeat_minutes_ago=40)
    out = tenant.sweep()
    assert sorted((item["incident_id"], item["kind"]) for item in out["woken"]) == [("23", "approval"), ("24", "analyst")]


def test_a_wake_that_finds_no_active_wait_task_is_reported_and_the_session_is_stalled_only_after_the_long_limit(monkeypatch):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    ledger = {"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "approved"}])}
    tenant = Tenant(monkeypatch, lists=ledger, task_reply=nothing)
    tenant.add_run(25, "waiting_approval", 20)
    tenant.add_loop_list(25, waiting_state(since_ago=600, deadline_in=3000), heartbeat_minutes_ago=20)
    out = tenant.sweep()
    assert out["woken"] == [] and out["stalled"] == [] and "wait task is not active" in out["skipped"][0]["reason"] and len(tenant.tasks) == 1
    tenant = Tenant(monkeypatch, lists=ledger, task_reply=nothing)
    tenant.add_run(26, "waiting_approval", 200)  # the wait was 60 minutes: 60 + 15 + 60 < 200
    tenant.add_loop_list(26, waiting_state(since_ago=3000, deadline_in=600), heartbeat_minutes_ago=200)
    out = tenant.sweep()
    assert out["woken"] == [] and out["stalled"][0]["incident_id"] == "26"


def test_the_waking_and_the_stalling_count_together_towards_the_cap(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "approved"}])})
    for number in range(30):
        tenant.add_run(number, "waiting_approval", 20, modified_minutes_ago=900 - number)
        tenant.add_loop_list(number, waiting_state(), heartbeat_minutes_ago=20)
    for number in range(100, 130):
        tenant.add_run(number, "running", 90, modified_minutes_ago=400 - number)
        tenant.probes[str(number)] = {"status": "running"}
    out = tenant.sweep()
    assert len(out["woken"]) + len(out["stalled"]) == 50 and out["capped"] is True and len(out["woken"]) == 30


def test_a_session_that_was_begun_again_between_the_read_and_the_write_is_not_overwritten(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(31, "running", 90)
    tenant.add_loop_list(31, {"status": "running", "session_id": "s1", "tick": 4}, heartbeat_minutes_ago=90)
    reads = []
    original = tenant.get_list

    def swap(args):
        reply = original(args)
        if args["listName"] == "guardian_loopstate_31":
            reads.append(1)
            if len(reads) == 1:
                tenant.add_loop_list(31, {"status": "running", "session_id": "s2", "tick": 0}, heartbeat_minutes_ago=0, token="tok-2")
        return reply

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({
        "getList": swap, "setList": tenant.set_list, "createList": tenant.set_list, "demisto-api-post": tenant.api_post, "GetTime": _get_time_handler(NOW_TS)}))
    out = tenant.sweep()
    assert out["stalled"] == [] and "newer run" in out["skipped"][0]["reason"]
    assert json.loads(tenant.lists["guardian_loopstate_31"])["token"] == "tok-2" and tenant.status_of(31) == "running" and tenant.remote == []


def test_a_state_list_that_cannot_be_read_is_an_error_and_changes_nothing(monkeypatch):
    tenant = Tenant(monkeypatch)
    tenant.add_run(32, "running", 90)
    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({
        "getList": lambda args: [{"Type": 4, "Contents": "the server is busy"}], "demisto-api-post": tenant.api_post, "GetTime": _get_time_handler(NOW_TS)}))
    out = tenant.sweep()
    assert out["stalled"] == [] and out["errors"][0]["stage"] == "state_read" and tenant.status_of(32) == "running" and tenant.remote == []


# --- a session that is alive is never closed: the newest of three heartbeats ---------------------------------------------------------


def test_a_run_whose_field_is_old_but_whose_state_saved_seconds_ago_is_left_alone(monkeypatch):
    # field writes were switched off: the field never moves again, while every save of the session writes its heartbeat to the context
    ledger = {"guardian_approvals_ledger": json.dumps([{"approval_id": "a9", "status": "pending"}])}
    tenant = Tenant(monkeypatch, lists=ledger, probes={"2": {"status": "running", "pending": {"approval_id": "a9"}, "heartbeat": ago(0.5)}})
    tenant.add_run(2, "running", 40)
    out = tenant.sweep()
    assert out["stalled"] == [] and out["corrected"] == [] and out["errors"] == [] and tenant.remote == []
    assert tenant.status_of(2) == "running" and json.loads(tenant.lists["guardian_approvals_ledger"])[0]["status"] == "pending"


def test_a_waiting_run_with_an_old_field_and_a_fresh_state_heartbeat_is_left_alone(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"3": {"status": "running", "driver": "scheduled", "heartbeat": ago(1)}})
    tenant.add_run(3, "waiting_analyst", 400)
    out = tenant.sweep()
    assert out["stalled"] == [] and tenant.status_of(3) == "waiting_analyst" and tenant.remote == []


def test_a_run_with_no_field_at_all_and_a_fresh_state_heartbeat_is_left_alone(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"4": {"status": "running", "heartbeat": ago(2)}})
    tenant.add_run(4, "running", None, modified_minutes_ago=300)
    assert tenant.sweep()["stalled"] == [] and tenant.remote == []


def test_a_run_is_stalled_only_when_all_three_heartbeats_are_old(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"5": {"status": "running", "heartbeat": ago(40)}})
    tenant.add_run(5, "running", 40)
    out = tenant.sweep()
    assert [item["incident_id"] for item in out["stalled"]] == ["5"] and out["stalled"][0]["minutes_stale"] == 40


def test_the_minutes_in_the_stall_reason_come_from_the_newest_of_the_three(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"6": {"status": "running", "heartbeat": ago(20)}})
    tenant.add_run(6, "running", 90)
    out = tenant.sweep()
    assert out["stalled"][0]["minutes_stale"] == 20
    assert ("6", '!GuardianHousekeeping close_reason="stalled: no heartbeat for 20 minutes"') in tenant.remote


def test_a_run_whose_context_cannot_be_read_is_skipped_as_an_error_and_never_stalled(monkeypatch):
    ledger = {"guardian_approvals_ledger": json.dumps([{"approval_id": "a9", "status": "pending"}])}
    tenant = Tenant(monkeypatch, lists=ledger, probes={"7": _PROBE_ERROR})
    tenant.add_run(7, "running", 90)
    out = tenant.sweep()
    assert out["stalled"] == [] and [(e["incident_id"], e["stage"]) for e in out["errors"]] == [("7", "context_read")]
    assert tenant.remote == [] and tenant.status_of(7) == "running" and json.loads(tenant.lists["guardian_approvals_ledger"])[0]["status"] == "pending"


# --- an approval that a person gave and that will never run is not left approved -------------------------------------------------------


def _stall_with_approval(monkeypatch, row):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([row])},
                    probes={"8": {"status": "running", "pending": {"approval_id": "a-1"}, "heartbeat": ago(90)}})
    tenant.add_run(8, "running", 90)
    return tenant, tenant.sweep()


def test_a_stalled_run_marks_an_approved_action_that_never_ran_and_names_the_approval_and_the_approver(monkeypatch):
    tenant, out = _stall_with_approval(monkeypatch, {"approval_id": "a-1", "status": "approved", "resolved_by": "alice", "consumed": False})
    row = json.loads(tenant.lists["guardian_approvals_ledger"])[0]
    assert row["status"] == "expired" and row["resolved_by"] == "alice" and row["reason"].startswith("approved but not run")
    assert out["stalled"][0]["approval_not_run_by"] == "alice" and out["stalled"][0]["approval_released"] is False
    assert any("close_reason=\"stalled: no heartbeat for 90 minutes; approval a-1 (approved by alice) was not run\"" in data for _inv, data in tenant.remote)


@pytest.mark.parametrize("row", [
    {"approval_id": "a-1", "status": "approved", "resolved_by": "alice", "consumed": True},
    {"approval_id": "a-1", "status": "approved", "kind": "plan", "steps": [{"consumed": False}, {"consumed": True}]},
    {"approval_id": "a-1", "status": "denied"},
])
def test_a_consumed_or_otherwise_resolved_approval_is_never_touched_by_a_stalled_run(monkeypatch, row):
    tenant, out = _stall_with_approval(monkeypatch, row)
    assert json.loads(tenant.lists["guardian_approvals_ledger"])[0] == row and out["stalled"][0]["approval_not_run_by"] is None


def test_a_pending_approval_of_a_stalled_run_is_still_released(monkeypatch):
    tenant, out = _stall_with_approval(monkeypatch, {"approval_id": "a-1", "status": "pending"})
    assert json.loads(tenant.lists["guardian_approvals_ledger"])[0]["status"] == "expired" and out["stalled"][0]["approval_released"] is True


def test_release_approval_marks_an_approved_unconsumed_row_as_not_run_and_never_a_consumed_one(monkeypatch):
    saved = {}
    ledger = [{"approval_id": "a1", "status": "approved", "resolved_by": "alice", "consumed": False}, {"approval_id": "a2", "status": "approved", "consumed": True}]
    _install(monkeypatch, {"getList": _get_list_router({"guardian_approvals_ledger": json.dumps(ledger)}), "setList": _capturing_set_list(saved)})
    assert hk.guardian_hk_release_approval("a1", NOW_TS) == {"ok": True, "released": False, "unrun_by": "alice"}
    rows = json.loads(saved["calls"][0]["listData"])
    assert rows[0]["status"] == "expired" and rows[0]["expired_by"] == "system" and rows[0]["resolved_by"] == "alice" and rows[1]["status"] == "approved"
    saved.clear()
    assert hk.guardian_hk_release_approval("a2", NOW_TS) == {"ok": True, "released": False} and saved == {}


# --- closing a session from outside closes its inbox too -----------------------------------------------------------------------------


def _chat(event_id, minutes_ago=5, text="please look again"):
    return {"id": event_id, "time": ago(minutes_ago), "kind": "chat", "text": text, "by": "alice", "args": {}}


def _unapplied_chats(state, inbox):
    """The chat events of `inbox` that the session `state` has not applied: what the tick's own reopen rule and `resume` look at."""
    seen = set(state.get("inbox_seen") or [])
    return [event["id"] for event in hk.guardian_inbox_events(inbox) if event["kind"] == "chat" and event["text"].strip() and event["id"] not in seen]


def test_the_context_close_marks_every_event_in_the_inbox_as_applied_and_a_later_chat_is_not(monkeypatch):
    inbox = [_chat("c1", 30), _chat("c2", 20, "answer"), {"id": "w1", "time": ago(10), "kind": "wake", "text": "", "by": "", "args": {}}]
    loop = {"status": "running", "tick": 3, "messages": [{"role": "user", "content": "x"}], "inbox_seen": ["c0"], "pending": {"approval_id": "a-1"},
            "awaiting_analyst": {"question": "q"}}
    written = {}
    monkeypatch.setattr(hk.demisto, "context", lambda: {"Guardian": {"Loop": loop, "Inbox": inbox}})
    monkeypatch.setattr(hk.demisto, "setContext", lambda path, value: written.update({path: json.loads(json.dumps(value))}) or {"status": True})
    assert hk.guardian_hk_close_context("stalled: no heartbeat for 40 minutes") == {"closed": True, "why": ""}
    state = written["Guardian.Loop"]
    assert state["status"] == "stopped" and state["stall_reason"] == "stalled: no heartbeat for 40 minutes" and state["tick"] == 3 and state["messages"]
    assert state["pending"] is None and state["awaiting_analyst"] is None and state["inbox_seen"] == ["c0", "c1", "c2", "w1"]
    assert _unapplied_chats(state, inbox) == [] and _unapplied_chats(state, inbox + [_chat("c3", 0)]) == ["c3"]


def test_the_context_close_leaves_an_ended_session_and_an_empty_context_alone(monkeypatch):
    written = {}
    monkeypatch.setattr(hk.demisto, "setContext", lambda path, value: written.update({path: value}) or {"status": True})
    for loop, why in (({"status": "done", "messages": ["m"]}, "the session has ended already"), (None, "the incident has no session state"), ({}, "the incident has no session state")):
        monkeypatch.setattr(hk.demisto, "context", lambda loop=loop: {"Guardian": {"Loop": loop, "Inbox": [_chat("c1")]}} if loop is not None else {})
        assert hk.guardian_hk_close_context("x") == {"closed": False, "why": why}
    assert written == {}


def test_main_in_close_mode_closes_the_session_state_and_never_runs_the_sweep(monkeypatch):
    hk.RESULTS.clear()
    written = {}
    monkeypatch.setattr(hk.demisto, "args", lambda: {"close_reason": "stalled: no heartbeat for 30 minutes"})
    monkeypatch.setattr(hk.demisto, "context", lambda: {"Guardian": {"Loop": {"status": "running", "messages": ["m"]}, "Inbox": [_chat("c1")]}})
    monkeypatch.setattr(hk.demisto, "setContext", lambda path, value: written.update({path: value}) or {"status": True})
    monkeypatch.setattr(hk, "guardian_housekeeping_run", lambda: (_ for _ in ()).throw(AssertionError("the sweep must not run")))
    hk.main()
    assert json.loads(hk.RESULTS[0].readable_output) == {"closed": True, "why": ""} and written["Guardian.Loop"]["inbox_seen"] == ["c1"]
    assert hk.RESULTS[0].to_context()["IgnoreAutoExtract"] is True


def test_a_stalled_scheduled_run_is_closed_by_a_remote_run_in_its_own_incident_and_a_failure_of_it_is_an_error(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"9": {"status": "running", "heartbeat": ago(90), "inbox_seen": []}})
    tenant.add_run(9, "running", 90)
    original = tenant.api_post

    def refusing(args):
        body = json.loads(args["body"]) if args.get("body") else {}
        if args["uri"] == "/entry/execute/sync" and "close_reason" in body.get("data", ""):
            return [{"Type": 1, "Contents": {"response": [{"type": 4, "contents": "script failed"}]}}]
        return original(args)

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({
        "getList": tenant.get_list, "setList": tenant.set_list, "demisto-api-post": refusing, "GetTime": _get_time_handler(NOW_TS)}))
    out = tenant.sweep()
    assert out["stalled"] == [] and [(e["incident_id"], e["stage"]) for e in out["errors"]] == [("9", "reap")] and tenant.status_of(9) == "running"


def test_a_stalled_loop_session_is_closed_with_its_whole_inbox_marked_as_applied_and_a_message_sent_after_is_not(monkeypatch):
    inbox = [_chat("c1", 60), _chat("c2", 50)]
    tenant = Tenant(monkeypatch, probes={"51": {"status": "running", "heartbeat": ago(90)}})
    tenant.add_run(51, "running", 90)
    tenant.add_loop_list(51, {"status": "running", "session_id": "s1", "tick": 4, "messages": [{"role": "user", "content": "x"}], "inbox_seen": ["c0"]},
                         heartbeat_minutes_ago=90)
    tenant.inboxes["51"] = inbox
    out = tenant.sweep()
    assert [item["incident_id"] for item in out["stalled"]] == ["51"]
    state = hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_51"])
    assert state["status"] == "stopped" and state["inbox_seen"] == ["c0", "c1", "c2"]
    assert _unapplied_chats(state, inbox) == [] and _unapplied_chats(state, inbox + [_chat("c3", 0)]) == ["c3"]


def test_an_inbox_that_cannot_be_read_stops_the_watchdog_from_closing_a_loop_session(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"52": {"status": "running", "heartbeat": ago(90)}})
    tenant.add_run(52, "running", 90)
    tenant.add_loop_list(52, {"status": "running", "session_id": "s1", "tick": 4, "messages": ["m"]}, heartbeat_minutes_ago=90)
    tenant.inboxes["52"] = _PROBE_ERROR
    out = tenant.sweep()
    assert out["stalled"] == [] and [(e["incident_id"], e["stage"]) for e in out["errors"]] == [("52", "inbox_read")]
    assert hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_52"])["status"] == "running" and tenant.remote == []


# --- a session that was parked when the watchdog closed it is released from its wait task ----------------------------------------------


def test_a_parked_session_that_the_watchdog_closes_has_its_wait_task_completed_once_more(monkeypatch):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])},
                    probes={"61": {"status": "running", "heartbeat": ago(500)}}, task_reply=nothing)
    tenant.add_run(61, "waiting_approval", 500)
    tenant.add_loop_list(61, waiting_state(since_ago=600, deadline_in=3000), heartbeat_minutes_ago=500)
    out = tenant.sweep()
    assert [item["incident_id"] for item in out["stalled"]] == ["61"] and out["stalled"][0]["wait_released"] is False
    # no wake before the close (the wait is not over); one, after it, for the incident of the run, with no header checks
    assert tenant.tasks == [{"id": "guardian-wait", "incidentId": "61"}]
    assert hk.guardian_loopstate_unpack(tenant.lists["guardian_loopstate_61"])["status"] == "stopped"


def test_the_wait_release_says_so_when_the_task_was_completed(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"62": {"status": "running", "heartbeat": ago(500)}})
    tenant.add_run(62, "waiting_analyst", 500)
    tenant.add_loop_list(62, waiting_state(approval=False, since_ago=600, deadline_in=3000), heartbeat_minutes_ago=500)
    out = tenant.sweep()
    assert out["stalled"][0]["wait_released"] is True and len(tenant.tasks) == 1


def test_a_session_that_was_not_parked_gets_no_wait_release(monkeypatch):
    tenant = Tenant(monkeypatch, probes={"63": {"status": "running", "heartbeat": ago(90)}})
    tenant.add_run(63, "running", 90)
    tenant.add_loop_list(63, {"status": "running", "session_id": "s1", "tick": 4, "messages": ["m"]}, heartbeat_minutes_ago=90)
    out = tenant.sweep()
    assert out["stalled"][0]["wait_released"] is False and tenant.tasks == []
    # nor does a scheduled session: it has no wait task
    scheduled = Tenant(monkeypatch, probes={"64": {"status": "running", "driver": "scheduled", "heartbeat": ago(500)}})
    scheduled.add_run(64, "waiting_approval", 500)
    assert scheduled.sweep()["stalled"][0]["wait_released"] is False and scheduled.tasks == []


# --- the sweep wakes a parked session for an event that has not landed in time -------------------------------------------------------


def _parked(tenant, incident_id, kind="approval", seen=(), inbox=()):
    tenant.add_run(incident_id, "waiting_approval" if kind == "approval" else "waiting_analyst", 20)
    tenant.add_loop_list(incident_id, waiting_state(approval=kind == "approval", inbox_seen=list(seen)), heartbeat_minutes_ago=20)
    tenant.inboxes[str(incident_id)] = list(inbox)


def _event(event_id, kind, text=""):
    return {"id": event_id, "time": ago(1), "kind": kind, "text": text, "by": "alice", "args": {}}


def test_a_stop_event_the_session_has_not_applied_wakes_a_parked_session(monkeypatch):
    for kind in ("approval", "analyst"):
        tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
        _parked(tenant, 41, kind, inbox=[_event("s1", "stop", "enough")])
        out = tenant.sweep()
        assert [(w["incident_id"], w["reason"]) for w in out["woken"]] == [("41", "a stop is waiting that the session has not applied")]
        assert tenant.tasks == [{"id": "guardian-wait", "incidentId": "41"}]


def test_a_chat_event_the_session_has_not_applied_wakes_a_session_that_waits_for_an_analyst_only(monkeypatch):
    tenant = Tenant(monkeypatch)
    _parked(tenant, 42, "analyst", inbox=[_event("c1", "chat", "yes, contain it")])
    out = tenant.sweep()
    assert [(w["incident_id"], w["kind"]) for w in out["woken"]] == [("42", "analyst")] and "answer is waiting" in out["woken"][0]["reason"]
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
    _parked(tenant, 43, "approval", inbox=[_event("c1", "chat", "a thought")])  # an approval is not answered by a message
    assert tenant.sweep()["woken"] == [] and tenant.tasks == []


def test_an_event_the_session_has_applied_or_one_that_is_empty_or_of_another_kind_wakes_nothing(monkeypatch):
    for kind, inbox, seen in (("analyst", [_event("c1", "chat", "answered")], ["c1"]), ("approval", [_event("s1", "stop")], ["s1"]),
                              ("analyst", [_event("c1", "chat", "   ")], []), ("analyst", [_event("k1", "compact"), _event("w1", "wake")], [])):
        tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
        _parked(tenant, 44, kind, seen=seen, inbox=inbox)
        out = tenant.sweep()
        assert out["woken"] == [] and tenant.tasks == [] and out["errors"] == []


def test_an_inbox_that_cannot_be_read_is_an_error_and_wakes_nothing(monkeypatch):
    tenant = Tenant(monkeypatch, lists={"guardian_approvals_ledger": json.dumps([{"approval_id": "a-1", "status": "pending"}])})
    _parked(tenant, 45, "approval")
    tenant.inboxes["45"] = _PROBE_ERROR
    out = tenant.sweep()
    assert out["woken"] == [] and [(e["incident_id"], e["stage"]) for e in out["errors"]] == [("45", "inbox_read")] and tenant.tasks == []


# --- deleting the state Lists of closed incidents (XSOAR pack) ---------------------------------------------------------------------


def state_list_names(count, start=1000):
    return ["guardian_loopstate_{}".format(start + number) for number in range(count)]


def test_the_lists_of_closed_incidents_are_deleted_and_the_others_kept(monkeypatch):
    names = state_list_names(4) + ["guardian_settings", "guardian_loopstate_", "other_loopstate_1"]
    tenant = Tenant(monkeypatch, names=names, closed={"1000", "1002"})
    tenant.add_run(1001, "running", 0)  # open
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["ok"] is True and out["state_lists"] == 4 and out["deleted"] == 2 and out["kept"] == 2
    assert tenant.deleted == ["guardian_loopstate_1000", "guardian_loopstate_1002"]  # 1003 was not returned at all: it keeps its List


def test_an_incident_that_the_search_does_not_return_keeps_its_list(monkeypatch):
    tenant = Tenant(monkeypatch, names=state_list_names(3), closed=set())
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["deleted"] == 0 and out["kept"] == 3 and tenant.deleted == []


def test_the_search_is_one_call_per_hundred_ids_and_asks_for_that_many(monkeypatch):
    tenant = Tenant(monkeypatch, names=state_list_names(250), closed=set())
    hk.guardian_hk_cleanup_state_lists()
    assert [len(flt["id"]) for flt in tenant.searches] == [100, 100, 50] and [flt["size"] for flt in tenant.searches] == [100, 100, 50]
    assert all(flt["page"] == 0 for flt in tenant.searches)


def test_at_most_two_hundred_lists_are_deleted_per_sweep(monkeypatch):
    names = state_list_names(300)
    tenant = Tenant(monkeypatch, names=names, closed={name[len("guardian_loopstate_"):] for name in names})
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["deleted"] == 200 and out["capped"] is True and len(tenant.deleted) == 200 and out["kept"] == 0
    assert len(tenant.searches) == 2  # the third chunk is not even searched


def test_a_failed_search_keeps_the_lists_of_its_chunk_and_the_sweep_goes_on(monkeypatch):
    names = state_list_names(150)
    tenant = Tenant(monkeypatch, names=names, closed={"1120"})
    original = tenant.api_post
    calls = []

    def flaky(args):
        body = json.loads(args["body"])
        if args["uri"] == "/incidents/search":
            calls.append(1)
            if len(calls) == 1:
                return [{"Type": 4, "Contents": "the server is busy"}]
        return original(args)

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({"demisto-api-get": tenant.api_get, "demisto-api-post": flaky}))
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["ok"] is False and out["errors"][0]["stage"] == "incident_search" and out["deleted"] == 1 and tenant.deleted == ["guardian_loopstate_1120"]


def test_a_failed_delete_is_an_error_and_the_list_is_kept(monkeypatch):
    tenant = Tenant(monkeypatch, names=state_list_names(2), closed={"1000", "1001"})
    original = tenant.api_post

    def refusing(args):
        if args["uri"] == "/lists/delete":
            return [{"Type": 4, "Contents": "Item not found (8)"}]
        return original(args)

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({"demisto-api-get": tenant.api_get, "demisto-api-post": refusing}))
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["deleted"] == 0 and len(out["errors"]) == 2 and out["kept"] == 2


def test_the_names_come_from_the_core_rest_api_get_command_with_a_fallback(monkeypatch):
    tenant = Tenant(monkeypatch, names=state_list_names(1), closed={"1000"})
    calls = []

    def missing(args):
        calls.append("demisto-api-get")
        return [{"Type": 4, "Contents": "Command demisto-api-get not found in module Core REST API: Unsupported Command"}]

    def fallback(args):
        calls.append("core-api-get")
        return tenant.api_get(args)

    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({"demisto-api-get": missing, "core-api-get": fallback, "demisto-api-post": tenant.api_post}))
    out = hk.guardian_hk_cleanup_state_lists()
    assert calls == ["demisto-api-get", "core-api-get"] and out["deleted"] == 1


def test_names_that_cannot_be_listed_are_an_error_and_delete_nothing(monkeypatch):
    tenant = Tenant(monkeypatch, names=state_list_names(2), closed={"1000"})
    monkeypatch.setattr(hk.demisto, "executeCommand", tenant.execute_with({
        "demisto-api-get": lambda args: [{"Type": 4, "Contents": "boom"}], "demisto-api-post": tenant.api_post}))
    out = hk.guardian_hk_cleanup_state_lists()
    assert out["ok"] is False and out["errors"][0]["stage"] == "list_names" and tenant.deleted == []


# --- guardian_housekeeping_run / main() (full orchestration smoke) ----------------


def test_housekeeping_run_skips_entirely_when_clock_unavailable(monkeypatch):
    def get_time_fail(args):
        return [{"Type": 4, "Contents": "GetTime disabled"}]

    _install(monkeypatch, {"GetTime": get_time_fail})
    summary = hk.guardian_housekeeping_run()
    assert summary["skipped_entirely"] is True
    assert summary["ts"] is None


def test_housekeeping_run_full_sweep_with_everything_mocked(monkeypatch):
    audit_rows = []
    approvals = []
    memory = []

    def api_post(args):
        uri = args["uri"]
        if uri == "/incidents/search":
            return [{"Type": 1, "Contents": {"response": {"data": []}}}]
        raise AssertionError(uri)

    handlers = {
        "GetTime": _get_time_handler(),
        "getList": _get_list_router(
            {
                "guardian_audit": json.dumps(audit_rows),
                "guardian_approvals_ledger": json.dumps(approvals),
                "guardian_memory": json.dumps(memory),
                "guardian_settings": "{}",
            }
        ),
        "demisto-api-post": api_post,
        "GuardianAuditWrite": lambda args: [{"Type": 1, "Contents": "Guardian audit row written"}],
    }
    _install(monkeypatch, handlers)
    summary = hk.guardian_housekeeping_run()
    assert summary["skipped_entirely"] is False
    ops = summary["ops"]
    assert ops["consolidate_ledgers"]["ok"] is True
    assert ops["rotate_audit"]["ok"] is True
    assert ops["reap_approvals"]["ok"] is True
    assert ops["reap_memory"]["ok"] is True
    assert ops["watchdog"]["ok"] is True
    assert ops["cleanup_state_lists"]["supported"] is True


def test_main_smoke(monkeypatch):
    hk.RESULTS.clear()

    def api_post(args):
        return [{"Type": 1, "Contents": {"response": {"data": []}}}]

    _install(
        monkeypatch,
        {
            "GetTime": _get_time_handler(),
            "getList": _get_list_router({"guardian_audit": "[]", "guardian_approvals_ledger": "[]", "guardian_memory": "[]", "guardian_settings": "{}"}),
            "demisto-api-post": api_post,
            "GuardianAuditWrite": lambda args: [{"Type": 1, "Contents": "Guardian audit row written"}],
        },
    )
    hk.main()
    assert len(hk.RESULTS) == 1
    cr = hk.RESULTS[0]
    assert "GuardianHousekeeping sweep" in cr.readable_output
    assert "- watchdog: stalled=0 woken=0 skipped=0 errors=0" in cr.readable_output


def test_main_probe_mode_returns_raw_json_and_skips_sweep(monkeypatch):
    hk.RESULTS.clear()
    monkeypatch.setattr(hk.demisto, "args", lambda: {"probe_key": "Loop"})
    monkeypatch.setattr(hk.demisto, "context", lambda: {"Guardian": {"Loop": {"status": "running", "tick": 3}}})

    def boom_get_time(args):
        raise AssertionError("probe mode must never run the sweep (no GetTime call)")

    _install(monkeypatch, {"GetTime": boom_get_time})
    hk.main()
    assert len(hk.RESULTS) == 1
    assert json.loads(hk.RESULTS[0].readable_output) == {"status": "running", "tick": 3}


def test_main_unexpected_exception_return_error(monkeypatch):
    hk.RESULTS.clear()

    def boom():
        raise RuntimeError("kaboom")

    monkeypatch.setattr(hk, "guardian_housekeeping_run", boom)
    import pytest

    with pytest.raises(SystemExit) as exc_info:
        hk.main()
    assert "unexpectedly" in str(exc_info.value)


def test_main_probe_mode_entry_is_posted_with_ignore_auto_extract(monkeypatch):
    hk.RESULTS.clear()
    monkeypatch.setattr(hk.demisto, "args", lambda: {"probe_key": "AuditBuffer"})
    monkeypatch.setattr(
        hk.demisto, "context", lambda: {"Guardian": {"AuditBuffer": [{"action": "ip", "target": "198.51.100.7"}]}}
    )

    hk.main()

    assert len(hk.RESULTS) == 1
    assert hk.RESULTS[0].to_context()["IgnoreAutoExtract"] is True


@pytest.mark.parametrize("stored, used", [(5, 12), (1, 12), (11, 12), (12, 12), (15, 15), (45, 45), (0, 15), ("soon", 15), (None, 15)])
def test_a_stalled_run_limit_under_twelve_minutes_is_raised_to_twelve(monkeypatch, stored, used):
    # one turn may run for ten minutes and no heartbeat moves during it: a smaller limit would close a session that is working
    data = {} if stored is None else {"stalled_run_minutes": stored}
    _install(monkeypatch, {"getList": _get_list_router({"guardian_settings": json.dumps(data)})})
    assert hk.guardian_hk_load_settings()["stalled_run_minutes"] == used


def test_a_stalled_session_closed_here_keeps_its_history_buffer_in_its_own_state(monkeypatch):
    # Housekeeping runs in its Job's incident: a file posted here would land in that incident, not the session's. The buffer
    # stays in the session's state, where a hand-run reader and a resumed session answer from it.
    posted, written = [], []
    monkeypatch.setattr(hk, "fileResult", lambda name, data: posted.append((name, data)) or {"Type": 3, "File": name, "FileID": "fid-h"})
    monkeypatch.setattr(hk.demisto, "results", lambda entry: posted.append(entry))
    monkeypatch.setattr(hk, "guardian_loopstate_write_fenced", lambda incident_id, value, token: written.append(value) or True)
    buffer = {"id": "H1", "messages": [{"role": "tool", "content": "cleared"}]}
    index = [{"id": "H1", "file": "guardian-evidence-history-77-1.json", "file_id": "", "kind": "history", "pending": True}]
    state = {"status": "running", "tick": 4, "run_id": "77", "evidence_index": index, "history_buffer": buffer}
    assert hk.guardian_hk_close_loop_state("77", {"token": "t"}, state, "stalled") is True
    final = hk.guardian_loopstate_unpack(written[0])
    assert final["status"] == "stopped" and final["history_buffer"] == buffer and posted == []
    assert final["evidence_index"][0]["pending"] is True
    # a later read of H1 (a person running the reader in the session's incident) is answered from that state
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "reader_after_housekeeping", pathlib.Path(__file__).resolve().parents[1] / "GuardianEvidenceRead" / "GuardianEvidenceRead.py")
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    calls = []
    monkeypatch.setattr(reader.demisto, "incident", lambda: {"id": "77"})
    monkeypatch.setattr(reader.demisto, "context", lambda: {"Guardian": {"Loop": final}})
    monkeypatch.setattr(reader.demisto, "executeCommand", lambda command, args: calls.append(command) or [
        {"Type": 4, "Contents": "Item not found (8)"}])
    answer = reader.guardian_evidence_read({"evidence": "H1", "mode": "search", "pattern": "cleared"})
    assert answer["found"] and "getEntries" not in calls
