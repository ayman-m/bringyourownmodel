import json

import GuardianApprovals as ga

FAKE_KEY = "sk-FAKEFAKEFAKEFAKEFAKE0123456789"


def _row(approval_id, incident="7", created="2026-11-24T10:00:00Z", **extra):
    row = {"approval_id": approval_id, "kind": "tool", "incident_id": incident, "run_id": incident, "tool_name": "core-update-issue",
           "tool_args": {"id": incident, "severity": 4}, "tool_args_redacted": {"id": incident, "severity": 4}, "risk_tier": "soft",
           "status": "pending", "created_ts": created, "requested_by": "agent"}
    row.update(extra)
    return row


def _install(monkeypatch, ledger=None, settings=None, ledger_error=None, incident="7"):
    lists = {"guardian_approvals_ledger": ledger, "guardian_settings": settings}
    calls = []

    def execute(command, args, using=None):
        calls.append((command, dict(args)))
        name = args["listName"]
        if name == "guardian_approvals_ledger" and ledger_error:
            return {"ok": False, "data": None, "error": ledger_error, "retryable": False}
        if lists.get(name) is None:
            return {"ok": False, "data": None, "error": "Item not found (8) on list [{}]".format(name), "retryable": False}
        return {"ok": True, "data": [{"Type": 1, "Contents": json.dumps(lists[name])}], "error": None}

    monkeypatch.setattr(ga, "guardian_execute", execute)
    monkeypatch.setattr(ga.demisto, "incident", lambda: {"id": incident} if incident else {})
    results, errors = [], []
    monkeypatch.setattr(ga, "return_results", results.append)
    monkeypatch.setattr(ga, "return_error", lambda message, *a, **k: errors.append(message))
    return calls, results, errors


def _run(monkeypatch, args=None, **kwargs):
    calls, results, errors = _install(monkeypatch, **kwargs)
    monkeypatch.setattr(ga.demisto, "args", lambda: args or {})
    ga.main()
    return calls, (results[0].readable_output if results else None), errors


def test_this_incidents_pending_approvals_are_a_table_with_the_id_the_resolve_commands_need(monkeypatch):
    ledger = [_row("a" * 32), _row("b" * 32, incident="8"), _row("c" * 32, status="approved"), _row("d" * 32, status="denied")]
    _calls, text, errors = _run(monkeypatch, ledger=ledger)
    assert errors == [] and "### Pending approvals (1)" in text
    assert "`{}`".format("a" * 32) in text and "b" * 32 not in text and "c" * 32 not in text and "d" * 32 not in text
    row = [line for line in text.splitlines() if line.startswith("| `" + "a" * 32)][0]
    cells = [cell.strip() for cell in row.strip("|").split("|")]
    assert cells[1:] == ["7", "core-update-issue", '{"id": "7", "severity": 4}'.replace('"', '"'), "soft", "2026-11-24 10:00:00", "2026-11-24 11:00:00", "agent"]
    assert "!guardian-approve approval_id=<id>" in text and "!guardian-deny approval_id=<id>" in text


def test_waits_until_follows_approval_sla_minutes_of_the_settings(monkeypatch):
    _calls, text, _errors = _run(monkeypatch, ledger=[_row("a" * 32)], settings={"approval_sla_minutes": 15})
    assert "2026-11-24 10:15:00" in text
    for bad in ("x", 0, -5, True, None):
        _calls, text, _errors = _run(monkeypatch, ledger=[_row("a" * 32)], settings={"approval_sla_minutes": bad})
        assert "2026-11-24 11:00:00" in text, bad
    _calls, text, _errors = _run(monkeypatch, ledger=[_row("a" * 32)], settings=None)
    assert "2026-11-24 11:00:00" in text


def test_all_true_lists_every_incident_oldest_first_and_only_pending_rows(monkeypatch):
    ledger = [_row("3" * 32, incident="9", created="2026-11-24T12:00:00Z"), _row("1" * 32, incident="8", created="2026-11-24T09:00:00Z"),
              _row("2" * 32, incident="7", created="2026-11-24T10:00:00Z"), _row("4" * 32, status="consumed")]
    _calls, text, _errors = _run(monkeypatch, {"all": "true"}, ledger=ledger)
    assert "### Pending approvals (3)" in text
    assert [text.index(c * 32) for c in "123"] == sorted(text.index(c * 32) for c in "123") and "4" * 32 not in text


def test_all_true_shows_at_most_fifty_rows_and_says_how_many_are_not_shown(monkeypatch):
    ledger = [_row("{:032x}".format(i), incident=str(i), created="2026-11-24T10:{:02d}:00Z".format(i % 60)) for i in range(53)]
    _calls, text, _errors = _run(monkeypatch, {"all": True}, ledger=ledger)
    assert text.count("\n| `") == 50 and "3 more pending approvals are not shown (the oldest 50 are listed)." in text
    _calls, text, _errors = _run(monkeypatch, {"all": "true"}, ledger=ledger[:51])
    assert "1 more pending approval is not shown" in text


def test_no_pending_row_is_one_line_that_says_so(monkeypatch):
    _calls, text, errors = _run(monkeypatch, ledger=[_row("a" * 32, status="approved")])
    assert text == "No approval is pending on this issue." and errors == []
    _calls, text, _errors = _run(monkeypatch, {"all": "true"}, ledger=[])
    assert text == "No approval is pending on any issue."
    _calls, text, _errors = _run(monkeypatch, ledger=None)  # the ledger does not exist yet
    assert text == "No approval is pending on this issue."


def test_secrets_in_the_arguments_are_scrubbed_and_the_cell_cannot_break_the_table(monkeypatch):
    row = _row("a" * 32, tool_args_redacted={"note": "api_key=" + FAKE_KEY + " | [x](http://example.org) <b>bold</b>\nnext line", "long": "y" * 400})
    _calls, text, _errors = _run(monkeypatch, ledger=[row])
    line = [line for line in text.splitlines() if line.startswith("| `" + "a" * 32)][0]
    assert FAKE_KEY not in text and "\n" not in line and len(line.replace("\\|", "")) > 0
    assert line.replace("\\|", "").count("|") == 9  # eight cells, nothing in an argument ended one
    for char in "[]<>":
        assert char not in line.replace("\\" + char, "")


def test_the_unredacted_arguments_of_the_ledger_are_never_printed(monkeypatch):
    row = _row("a" * 32, tool_args={"token": FAKE_KEY}, tool_args_redacted={"token": "***"})
    _calls, text, _errors = _run(monkeypatch, ledger=[row])
    assert FAKE_KEY not in text
    row = _row("b" * 32, tool_args={"password": FAKE_KEY}, tool_args_redacted=None)  # an older row without the redacted copy
    _calls, text, _errors = _run(monkeypatch, ledger=[row])
    assert FAKE_KEY not in text and "b" * 32 in text


def test_a_plan_row_shows_its_step_count_and_its_summary(monkeypatch):
    row = _row("a" * 32, kind="plan", tool_name=None, summary="isolate the host and disable the user", risk_tier="destructive",
               steps=[{"tool_name": "core-isolate-endpoint", "tool_args": {}}, {"tool_name": "ad-disable-account", "tool_args": {}}])
    _calls, text, _errors = _run(monkeypatch, ledger=[row])
    assert "plan, 2 steps" in text and "isolate the host and disable the user (core-isolate-endpoint, ad-disable-account)" in text and "destructive" in text


def test_a_ledger_that_cannot_be_read_is_an_error_and_the_playground_needs_all(monkeypatch):
    _calls, text, errors = _run(monkeypatch, ledger=[], ledger_error="boom api_key=" + FAKE_KEY)
    assert text is None and errors[0].startswith("GuardianApprovals: could not read the List guardian_approvals_ledger") and FAKE_KEY not in errors[0]
    _calls, text, errors = _run(monkeypatch, ledger=[_row("a" * 32)], incident=None)
    assert text is None and "all=true" in errors[0]
    _calls, text, errors = _run(monkeypatch, {"all": "true"}, ledger=[_row("a" * 32)], incident=None)
    assert errors == [] and "a" * 32 in text


def test_a_row_of_an_unknown_kind_or_with_no_id_is_left_out(monkeypatch):
    ledger = [_row("a" * 32, kind="other"), _row("", ), "not a row", _row("b" * 32, kind=None)]
    _calls, text, _errors = _run(monkeypatch, ledger=ledger)
    assert "### Pending approvals (1)" in text and "b" * 32 in text and "a" * 32 not in text


def test_the_script_only_reads_and_the_yml_declares_the_argument():
    import pathlib
    import yaml
    path = pathlib.Path(ga.__file__)
    source = path.read_text().split("# </GUARDIAN_COMMON_INJECT>")[1]
    for word in ("setList", "createList", "addToList", "setContext", "core-update-issue", "addEntries", "demisto.executeCommand"):
        assert word not in source, word
    doc = yaml.safe_load(path.with_suffix(".yml").read_text())
    assert [a["name"] for a in doc["args"]] == ["all"] and doc["name"] == "guardian-approvals" == doc["commonfields"]["id"]


def test_a_real_approval_id_is_shown_whole_although_the_scrubber_takes_32_hex_characters_for_a_token(monkeypatch):
    approval_id = "2fa3d6a66c7040a9a61c2705975ef7c4"
    assert ga.guardian_scrub_secrets(approval_id) != approval_id
    _calls, text, _errors = _run(monkeypatch, ledger=[_row(approval_id)])
    assert "`{}`".format(approval_id) in text and "***" not in text
