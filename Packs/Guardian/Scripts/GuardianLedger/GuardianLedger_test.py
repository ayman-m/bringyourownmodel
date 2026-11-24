import GuardianLedger as cmd


def _entry(text):
    return {"Type": 1, "ContentsFormat": "markdown", "Contents": text, "HumanReadable": text}


def _install(monkeypatch, reply):
    calls = []

    def execute(command, args, using=None):
        calls.append((command, args))
        return reply

    monkeypatch.setattr(cmd, "guardian_execute", execute)
    results, errors = [], []
    monkeypatch.setattr(cmd, "return_results", results.append)
    monkeypatch.setattr(cmd, "return_error", lambda message, *a, **k: errors.append(message))
    return calls, results, errors


def test_the_command_asks_the_layout_script_for_its_markdown_and_returns_it(monkeypatch):
    calls, results, errors = _install(monkeypatch, {"ok": True, "data": [_entry("### SECTION\n\n| a | b |")], "error": None})
    cmd.main()
    assert calls == [("GuardianLayoutToolLedger", {"format": "markdown"})] and errors == []
    assert results[0].readable_output == "### SECTION\n\n| a | b |"


def test_the_last_entry_that_holds_text_is_used(monkeypatch):
    _calls, results, _errors = _install(monkeypatch, {"ok": True, "data": [_entry("old"), {"Type": 1}, _entry("new")], "error": None})
    cmd.main()
    assert results[0].readable_output == "new"


def test_an_entry_with_only_contents_text_is_used(monkeypatch):
    _calls, results, _errors = _install(monkeypatch, {"ok": True, "data": [{"Type": 1, "Contents": "only contents"}], "error": None})
    cmd.main()
    assert results[0].readable_output == "only contents"


def test_a_failed_section_is_an_error_with_its_secrets_scrubbed(monkeypatch):
    _calls, results, errors = _install(monkeypatch, {"ok": False, "data": None, "error": "boom api_key=sk-FAKEFAKEFAKEFAKEFAKE0123456789", "retryable": False})
    cmd.main()
    assert results == [] and errors and errors[0].startswith("GuardianLedger: boom") and "FAKEFAKE" not in errors[0]


def test_an_answer_with_no_text_is_an_error_not_an_empty_result(monkeypatch):
    _calls, results, errors = _install(monkeypatch, {"ok": True, "data": [{"Type": 1}], "error": None})
    cmd.main()
    assert results == [] and "returned no text" in errors[0]


def test_the_script_writes_nothing_and_runs_only_the_section():
    import pathlib
    source = pathlib.Path(cmd.__file__).read_text().split("# </GUARDIAN_COMMON_INJECT>")[1]
    for word in ("setContext", "setList", "createList", "addToList", "setIncident", "demisto.executeCommand"):
        assert word not in source, word
