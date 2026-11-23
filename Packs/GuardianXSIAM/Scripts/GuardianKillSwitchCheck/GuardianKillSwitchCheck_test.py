import json

import sys
from pathlib import Path

import GuardianKillSwitchCheck as ksc

# The parity tests below import the loop's own implementation to compare answers.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "GuardianReasoningTick"))


def _list_handler(payload=None, error=None, raw=None):
    def handler(command, args):
        assert command == "getList" and args == {"listName": "guardian_kill_switch"}
        if error:
            return [{"Type": 4, "Contents": error}]
        return [{"Type": 1, "Contents": raw if raw is not None else json.dumps(payload)}]

    return handler


def _run(monkeypatch, handler):
    monkeypatch.setattr(ksc.demisto, "executeCommand", handler)
    monkeypatch.setattr(ksc.demisto, "error", lambda msg: None)
    return ksc.guardian_killswitchcheck_run()


def test_switch_off_proceeds(monkeypatch):
    r = _run(monkeypatch, _list_handler({"enabled": False}))
    assert r == {"halted": False, "proceed": "true", "reason": "kill switch is off"}


def test_switch_on_halts_and_carries_the_operator_reason(monkeypatch):
    r = _run(monkeypatch, _list_handler({"enabled": True, "reason": "incident freeze"}))
    assert r["halted"] is True and r["proceed"] == "false"
    assert "incident freeze" in r["reason"]


def test_switch_on_without_a_reason_still_halts(monkeypatch):
    r = _run(monkeypatch, _list_handler({"enabled": True}))
    assert r["proceed"] == "false" and r["reason"] == "kill switch is ON"


def test_only_a_real_true_halts(monkeypatch):
    """'enabled' as a string or number is not the operator's boolean: same strictness as the loop."""
    for value in ("true", "yes", 1):
        assert _run(monkeypatch, _list_handler({"enabled": value}))["proceed"] == "true"


def test_unreadable_switch_is_fail_open(monkeypatch):
    r = _run(monkeypatch, _list_handler(error="connection refused"))
    assert r["proceed"] == "true" and r["halted"] is False and "fail-open" in r["reason"]


def test_malformed_switch_is_fail_open(monkeypatch):
    assert _run(monkeypatch, _list_handler(raw="{not json"))["proceed"] == "true"
    assert _run(monkeypatch, _list_handler(raw=json.dumps(["not", "a", "dict"])))["proceed"] == "true"


def test_main_writes_the_result_to_the_preflight_context_path_and_reports_it(monkeypatch):
    store, captured = {}, {}
    monkeypatch.setattr(ksc.demisto, "setContext", lambda path, value: store.__setitem__(path, value))
    monkeypatch.setattr(ksc.demisto, "executeCommand", _list_handler({"enabled": True, "reason": "freeze"}))
    monkeypatch.setattr(ksc, "return_results", lambda res: captured.update(res=res))
    ksc.main()
    assert store["Guardian.Preflight.KillSwitch"]["proceed"] == "false" and store["Guardian.Preflight.KillSwitch"]["halted"] is True
    assert "HALTED" in captured["res"].readable_output and "freeze" in captured["res"].readable_output
    assert captured["res"].ignore_auto_extract is True      # the reason text can hold operator text


def test_a_second_run_replaces_the_result_and_leaves_one_object_not_a_list(monkeypatch):
    store, results = {}, []
    monkeypatch.setattr(ksc.demisto, "setContext", lambda path, value: store.__setitem__(path, value))
    monkeypatch.setattr(ksc, "return_results", lambda res: results.append(res))
    monkeypatch.setattr(ksc.demisto, "executeCommand", _list_handler({"enabled": True, "reason": "freeze"}))
    ksc.main()
    monkeypatch.setattr(ksc.demisto, "executeCommand", _list_handler({"enabled": False}))
    ksc.main()
    assert store == {"Guardian.Preflight.KillSwitch": {"halted": False, "proceed": "true", "reason": "kill switch is off"}}
    # an outputs prefix without a key field would add to the context key and turn the value into a list
    assert all(r.outputs is None and r.outputs_prefix is None for r in results)


def test_a_check_that_dies_half_way_leaves_proceed_false_not_an_earlier_true(monkeypatch):
    store, errors = {"Guardian.Preflight.KillSwitch": {"proceed": "true", "halted": False, "reason": "kill switch is off"}}, []
    monkeypatch.setattr(ksc.demisto, "setContext", lambda path, value: store.__setitem__(path, value))
    monkeypatch.setattr(ksc, "guardian_killswitchcheck_run", lambda: (_ for _ in ()).throw(RuntimeError("timed out")))
    monkeypatch.setattr(ksc, "return_error", lambda msg: errors.append(msg))
    ksc.main()
    assert store["Guardian.Preflight.KillSwitch"] == {"proceed": "false", "halted": True, "reason": "the check did not finish"}
    assert len(errors) == 1 and "timed out" in errors[0]


def test_a_normal_run_writes_the_unfinished_marker_first_and_ends_with_the_real_result_only(monkeypatch):
    store, writes = {}, []
    monkeypatch.setattr(ksc.demisto, "setContext", lambda path, value: (writes.append(dict(value)), store.__setitem__(path, value)))
    monkeypatch.setattr(ksc, "return_results", lambda res: None)
    monkeypatch.setattr(ksc.demisto, "executeCommand", _list_handler({"enabled": False}))
    ksc.main()
    assert writes[0]["proceed"] == "false" and writes[0]["reason"] == "the check did not finish" and len(writes) == 2
    assert store == {"Guardian.Preflight.KillSwitch": {"halted": False, "proceed": "true", "reason": "kill switch is off"}}


def test_a_failed_context_write_is_an_error_not_a_silent_pass(monkeypatch):
    errors = []
    monkeypatch.setattr(ksc.demisto, "executeCommand", _list_handler({"enabled": False}))
    monkeypatch.setattr(ksc.demisto, "setContext", lambda path, value: (_ for _ in ()).throw(RuntimeError("no context")))
    monkeypatch.setattr(ksc, "return_error", lambda msg: errors.append(msg))
    monkeypatch.setattr(ksc, "return_results", lambda res: errors.append("results"))
    ksc.main()
    assert len(errors) == 1 and "failed unexpectedly" in errors[0]


def test_agrees_with_the_loops_own_check(monkeypatch):
    """The playbook task and the loop's per-tick check must answer the same for every List shape."""
    import GuardianReasoningTick as tick

    shapes = [{"enabled": False}, {"enabled": True}, {"enabled": "true"}, {}, {"enabled": None}]
    for shape in shapes:
        monkeypatch.setattr(tick.demisto, "executeCommand", _list_handler(shape))
        monkeypatch.setattr(tick.demisto, "error", lambda msg: None)
        loop_halted = tick.guardian_tick_check_kill_switch()["halted"]
        assert (_run(monkeypatch, _list_handler(shape))["halted"]) is loop_halted, shape
