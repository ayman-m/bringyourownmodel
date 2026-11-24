import GuardianHelpCommand as help_cmd


# --- guardian_help_text ----------------------------------------------------------


def test_mentions_every_documented_command():
    text = help_cmd.guardian_help_text()
    assert "!guardian-chat" in text
    assert "!GuardianAskAnalyst" in text
    assert "!guardian-cost" in text
    assert "!guardian-tools" in text
    assert "!guardian-plan" in text
    assert "!guardian-compact" in text
    assert "!guardian-model" in text
    assert "!guardian-help" in text


def test_mentions_direct_native_dispatch():
    text = help_cmd.guardian_help_text()
    assert "native XSOAR command" in text
    assert "!ip ip=1.2.3.4" in text


def test_notes_operator_only_scope():
    text = help_cmd.guardian_help_text()
    assert "guardian_tool_allowlist" in text
    assert "operator-only" in text


def test_is_deterministic():
    assert help_cmd.guardian_help_text() == help_cmd.guardian_help_text()


def test_no_demisto_calls_required(monkeypatch):
    # Assert this really is a zero-dependency command -- any executeCommand call at all is a
    # bug for this specific script.
    def unexpected_execute(command, args):
        raise AssertionError("GuardianHelpCommand must never call executeCommand ({})".format(command))

    monkeypatch.setattr(help_cmd.demisto, "executeCommand", unexpected_execute)
    help_cmd.guardian_help_text()


# --- main() smoke test -----------------------------------------------------------


def test_main_returns_command_results(monkeypatch):
    import CommonServerPython as csp

    csp.RESULTS.clear()
    help_cmd.main()

    assert len(csp.RESULTS) == 1
    result = csp.RESULTS[0]
    assert "!guardian-help" in result.outputs["text"]
    assert result.readable_output == result.outputs["text"]


def test_documents_the_stop_command_and_the_inbox_based_chat_and_compact():
    text = help_cmd.guardian_help_text()
    assert "!guardian-stop" in text and "Stops the Guardian session on this incident" in text
    assert "session's inbox" in text and "re-open a concluded run" not in text
    assert "billable call. Needs a running session" in text


def test_documents_the_approvals_ledger_and_trace_commands_for_a_server_without_layouts():
    text = help_cmd.guardian_help_text()
    assert "!guardian-approvals [all=true]" in text and "approval id that `!guardian-approve` and `!guardian-deny` need" in text
    assert "!guardian-ledger" in text and "!guardian-trace" in text and "held to 30,000 bytes" in text


def test_documents_the_wake_command_as_one_the_script_schedules_and_the_operator_does_not_run():
    text = help_cmd.guardian_help_text()
    assert "!guardian-wake wait=<wait id> deadline=<epoch> minute=<M>" in text and "You do not run this one" in text and "backstop" in text
