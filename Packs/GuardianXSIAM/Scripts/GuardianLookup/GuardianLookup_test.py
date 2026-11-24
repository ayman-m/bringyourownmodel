import json

import pytest

import GuardianLookup as gl

ISSUE_ENTRY = {"Type": 1, "ContentsFormat": "json", "Contents": {"reply": {"data": [{"internal_id": "1001"}]}},
               "HumanReadable": "issue table",
               "EntryContext": {"Core.Issue(val.internal_id && val.internal_id == obj.internal_id)": [
                   {"internal_id": "1001", "issue_name": "Test issue", "severity": "high"}]}}
ISSUE_ENTRY_B = {"Type": 1, "Contents": {}, "EntryContext": {
    "Core.Issue(val.internal_id && val.internal_id == obj.internal_id)": [{"internal_id": "1002", "issue_name": "Other issue"}]}}
NO_MODULES = {"Type": 4, "ContentsFormat": "text",
              "Contents": "Couldnt find any modules to run for command `!core-get-endpoints` - stopping playbook"}

#: The arguments each command takes, with one fake value per argument, and the key the command leaves its result under.
CASES = {
    "core-search-assets": ({"asset_ids": "a1,a2", "asset_names": "vm-one", "page_size": "5"}, "Core.Asset"),
    "core-get-issues": ({"asset_ids": "a1", "rule_id": "rule-1", "status": "New,In Progress", "page_size": "10",
                         "output_keys": "internal_id,issue_name"}, "Core.Issue"),
    "asm-list-asset-internet-exposure": ({"name": "vm-one", "ip_address": "203.0.113.50"}, "ASM.AssetInternetExposure"),
    "core-get-IP-analytics-prevalence": ({"ip_address": "203.0.113.50"}, "Core.AnalyticsPrevalence.Ip"),
    "core-get-hash-analytics-prevalence": ({"sha256": "0" * 64}, "Core.AnalyticsPrevalence.Hash"),
    "core-get-appsec-issues": ({"issue_name": "Test finding", "status": "New", "limit": "10"}, "Core.AppsecIssue"),
    "core-get-endpoints": ({"hostname": "WS-0142", "limit": "5"}, "Core.Endpoint"),
    "core-get-contributing-event": ({"alert_ids": "77", "limit": "20"}, "Core.ContributingEvent"),
    "core-get-vulnerabilities": ({"issue_id": "88", "cve_id": "CVE-2026-0001", "limit": "5"}, "Core.VulnerabilityIssue"),
    "core-list-risky-hosts": ({"host_id": "WS-0142"}, "Core.RiskyHost"),
    "core-list-risky-users": ({"user_id": "jdoe"}, "Core.RiskyUser"),
}
ISSUE_KEY = "Core.Issue(val.internal_id && val.internal_id == obj.internal_id)"


class Tenant(object):
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc, self.calls, self.results = reply, exc, [], []

    def install(self, monkeypatch):
        monkeypatch.setattr(gl.demisto, "executeCommand", self.execute)
        monkeypatch.setattr(gl.demisto, "results", self.results.append)
        monkeypatch.setattr(gl.demisto, "error", lambda *_: None)
        return self

    def execute(self, command, args):
        self.calls.append((command, dict(args)))
        if self.exc:
            raise self.exc
        return self.reply


def _run(monkeypatch, command, args, reply=None, exc=None):
    tenant = Tenant(reply, exc).install(monkeypatch)
    monkeypatch.setattr(gl.demisto, "args", lambda: dict(args, command=command))
    gl.main()
    assert len(tenant.results) == 1
    return tenant, tenant.results[0]


def test_a_successful_generic_command_re_emits_its_context(monkeypatch):
    tenant, entry = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, reply=[ISSUE_ENTRY])
    assert tenant.calls == [("core-get-issues", {"asset_ids": "a1"})]
    assert entry["Type"] == 1 and entry["Type"] != 4
    context = entry["EntryContext"]
    assert context[ISSUE_KEY] == [{"internal_id": "1001", "issue_name": "Test issue", "severity": "high"}]
    record = context["Guardian.Lookup.core-get-issues"]
    assert record["ok"] is True and record["error"] == "" and isinstance(record["seconds"], float)
    assert entry["Contents"].startswith("GuardianLookup core-get-issues: ok") and "\n" not in entry["Contents"]


def test_the_context_of_several_integrations_is_merged_under_the_same_keys(monkeypatch):
    _tenant, entry = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, reply=[ISSUE_ENTRY, ISSUE_ENTRY_B])
    assert [i["internal_id"] for i in entry["EntryContext"][ISSUE_KEY]] == ["1001", "1002"]


@pytest.mark.parametrize("text", [
    "Couldnt find any modules to run for command `!core-get-endpoints` - stopping playbook",
    "Command is not supported by any enabled integration", "unsupported command", "Item not found (601)"])
def test_no_modules_and_unsupported_error_entries_are_recorded_not_raised(monkeypatch, text):
    _tenant, entry = _run(monkeypatch, "core-get-endpoints", {"hostname": "WS-0142"}, reply=[{"Type": 4, "Contents": text}])
    record = entry["EntryContext"]["Guardian.Lookup.core-get-endpoints"]
    assert record["ok"] is False and text[:40] in record["error"]
    assert set(entry["EntryContext"]) == {"Guardian.Lookup.core-get-endpoints"}
    assert "nothing came back" in entry["Contents"] and "The playbook goes on" in entry["Contents"] and entry["Type"] == 1


def test_a_mix_of_success_and_error_entries_keeps_the_success(monkeypatch):
    _tenant, entry = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, reply=[
        {"Type": 4, "Contents": "InstanceA: 401 unauthorized api_key=abcdef0123456789abcdef"}, ISSUE_ENTRY,
        {"Type": 4, "Contents": {"error": "InstanceB timed out"}}])
    record = entry["EntryContext"]["Guardian.Lookup.core-get-issues"]
    assert record["ok"] is True and "InstanceA: 401 unauthorized" in record["error"] and "InstanceB timed out" in record["error"]
    assert "abcdef0123456789abcdef" not in record["error"]
    assert ISSUE_KEY in entry["EntryContext"]
    assert "ok (2 errors from other integrations)" in entry["Contents"]


def test_execute_command_raising_is_recorded_and_nothing_escapes(monkeypatch):
    tenant, entry = _run(monkeypatch, "core-list-risky-users", {"user_id": "jdoe"}, exc=RuntimeError("server went away"))
    record = entry["EntryContext"]["Guardian.Lookup.core-list-risky-users"]
    assert record["ok"] is False and "server went away" in record["error"] and len(tenant.calls) == 1


def test_an_unexpected_failure_still_returns_a_note(monkeypatch):
    tenant = Tenant([ISSUE_ENTRY]).install(monkeypatch)
    monkeypatch.setattr(gl.demisto, "args", lambda: (_ for _ in ()).throw(RuntimeError("args broke")))
    gl.main()
    assert tenant.calls == [] and "failed" in tenant.results[0]["Contents"] and "The playbook goes on" in tenant.results[0]["Contents"]


@pytest.mark.parametrize("command", ["setIssue", "core-update-issue", "demisto-api-post", "GuardianToolBridge", "core-get-issues ",
                                     "CORE-GET-ISSUES", "", "!core-get-issues", "core-api-get", "ip", "endpoint", "GetUserData", None])
def test_a_command_outside_the_fixed_set_is_refused_and_never_run(monkeypatch, command):
    tenant = Tenant([ISSUE_ENTRY]).install(monkeypatch)
    monkeypatch.setattr(gl.demisto, "args", lambda: {"command": command, "asset_ids": "a1"})
    gl.main()
    entry = tenant.results[0]
    if command == "core-get-issues ":  # trimmed to a command of the set
        assert tenant.calls == [("core-get-issues", {"asset_ids": "a1"})]
        return
    assert tenant.calls == []
    record = entry["EntryContext"]["Guardian.Lookup.refused"]
    assert record["ok"] is False and "is not a lookup this script runs" in record["error"]
    assert set(entry["EntryContext"]) == {"Guardian.Lookup.refused"}


def test_the_fixed_set_is_exactly_the_eleven_lookups_with_the_arguments_the_playbooks_use():
    assert gl.GUARDIAN_LOOKUP_COMMANDS == {
        "core-search-assets": ("asset_ids", "asset_names", "page_size"),
        "core-get-issues": ("asset_ids", "rule_id", "status", "page_size", "output_keys"),
        "asm-list-asset-internet-exposure": ("name", "ip_address"),
        "core-get-IP-analytics-prevalence": ("ip_address",),
        "core-get-hash-analytics-prevalence": ("sha256",),
        "core-get-appsec-issues": ("issue_name", "status", "limit"),
        "core-get-endpoints": ("hostname", "limit"),
        "core-get-contributing-event": ("alert_ids", "limit"),
        "core-get-vulnerabilities": ("issue_id", "cve_id", "limit"),
        "core-list-risky-hosts": ("host_id",),
        "core-list-risky-users": ("user_id",)}
    assert set(CASES) == set(gl.GUARDIAN_LOOKUP_COMMANDS)


def test_no_lookup_can_change_anything():
    for command in gl.GUARDIAN_LOOKUP_COMMANDS:
        assert command.startswith(("core-get-", "core-list-", "core-search-", "asm-list-")), command
        assert not any(word in command for word in ("update", "-set-", "delete", "isolate", "remediation", "-api-")), command


def test_empty_arguments_are_dropped_and_nothing_is_run_when_none_is_left(monkeypatch):
    tenant, entry = _run(monkeypatch, "core-get-endpoints", {"hostname": "  ", "limit": ""}, reply=[ISSUE_ENTRY])
    record = entry["EntryContext"]["Guardian.Lookup.core-get-endpoints"]
    assert tenant.calls == [] and record["ok"] is False and "no argument was given" in record["error"]
    tenant, _entry = _run(monkeypatch, "core-get-endpoints", {"hostname": "WS-0142", "limit": ""}, reply=[ISSUE_ENTRY])
    assert tenant.calls == [("core-get-endpoints", {"hostname": "WS-0142"})]
    tenant, _entry = _run(monkeypatch, "core-get-endpoints", {"hostname": "", "limit": " 5 "}, reply=[ISSUE_ENTRY])
    assert tenant.calls == [("core-get-endpoints", {"limit": "5"})]


def test_only_the_arguments_of_the_command_are_forwarded(monkeypatch):
    tenant, _entry = _run(monkeypatch, "core-list-risky-hosts",
                          {"host_id": "WS-0142", "user_id": "jdoe", "limit": "5", "using": "InstanceA", "extra": "x"},
                          reply=[ISSUE_ENTRY])
    assert tenant.calls == [("core-list-risky-hosts", {"host_id": "WS-0142"})]


@pytest.mark.parametrize("command", sorted(CASES))
def test_each_command_forwards_exactly_its_declared_arguments_and_ignores_the_rest(monkeypatch, command):
    values, _path = CASES[command]
    assert tuple(values) == gl.GUARDIAN_LOOKUP_COMMANDS[command]
    noise = {name: "noise-" + name for case, _p in CASES.values() for name in case if name not in values}
    tenant, _entry = _run(monkeypatch, command, dict(noise, **values), reply=[ISSUE_ENTRY])
    assert tenant.calls == [(command, values)]


@pytest.mark.parametrize("command", sorted(CASES))
def test_each_command_re_emits_the_context_it_returns_under_its_own_key(monkeypatch, command):
    values, path = CASES[command]
    reply = [{"Type": 1, "Contents": {}, "EntryContext": {path + "(val.id && val.id == obj.id)": [{"id": "x1"}]}}]
    tenant, entry = _run(monkeypatch, command, values, reply=reply)
    assert entry["EntryContext"][path + "(val.id && val.id == obj.id)"] == [{"id": "x1"}]
    assert entry["EntryContext"]["Guardian.Lookup." + command]["ok"] is True and len(tenant.calls) == 1


def test_entries_that_are_not_errors_but_carry_no_context_still_count_as_an_answer(monkeypatch):
    _tenant, entry = _run(monkeypatch, "core-get-vulnerabilities", {"cve_id": "CVE-2026-0001"},
                          reply=[{"Type": 1, "Contents": "nothing known"}])
    assert entry["EntryContext"]["Guardian.Lookup.core-get-vulnerabilities"]["ok"] is True
    assert set(entry["EntryContext"]) == {"Guardian.Lookup.core-get-vulnerabilities"}


@pytest.mark.parametrize("reply", [[], None, [{"Type": 4, "Contents": "Script not found"}]])
def test_a_lookup_with_no_usable_answer_ends_in_a_note_not_a_stop(monkeypatch, reply):
    tenant, entry = _run(monkeypatch, "core-get-appsec-issues", {"issue_name": "Test finding"}, reply=reply)
    record = entry["EntryContext"]["Guardian.Lookup.core-get-appsec-issues"]
    assert record["ok"] is False and record["error"] and entry["Type"] == 1 and len(tenant.calls) == 1


def test_the_context_merge_joins_lists_and_keeps_a_clash_of_anything_else_as_a_list():
    merged = gl.guardian_lookup_merge_context([{"A": [1], "B": {"x": 1}, "C": "one"}, {"A": [2], "B": {"y": 2}, "C": "two"}, {}])
    assert merged == {"A": [1, 2], "B": [{"x": 1}, {"y": 2}], "C": ["one", "two"]}


def test_two_answers_that_hold_a_dict_under_one_key_are_both_kept_and_never_merged_field_by_field(monkeypatch):
    first = {"Type": 1, "Contents": {}, "EntryContext": {ISSUE_KEY: {"internal_id": "1001", "severity": "high"}}}
    second = {"Type": 1, "Contents": {}, "EntryContext": {ISSUE_KEY: {"internal_id": "1001", "severity": "low"}}}
    _tenant, entry = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, reply=[first, second])
    assert [row["severity"] for row in entry["EntryContext"][ISSUE_KEY]] == ["high", "low"]
    assert gl.guardian_lookup_merge_context([{"K": [{"a": 1}]}, {"K": {"a": 2}}, {"K": {"a": 3}}]) == {"K": [{"a": 1}, {"a": 2}, {"a": 3}]}
    assert gl.guardian_lookup_merge_context([{"K": {"a": 1}}, {"K": [{"a": 2}, {"a": 3}]}]) == {"K": [{"a": 1}, {"a": 2}, {"a": 3}]}


def test_an_overlong_value_is_cut():
    assert len(gl.guardian_lookup_args("core-get-appsec-issues", {"issue_name": "u" * 5000})["issue_name"]) == gl.GUARDIAN_LOOKUP_VALUE_MAX_CHARS
    assert gl.guardian_lookup_args("core-get-appsec-issues", {"issue_name": {"a": 1}}) == {}
    assert gl.guardian_lookup_args("core-get-appsec-issues", None) == {}


def test_the_script_is_well_formed():
    import pathlib

    import yaml

    folder = pathlib.Path(gl.__file__).parent
    doc = yaml.safe_load((folder / "GuardianLookup.yml").read_text())
    assert doc["commonfields"]["id"] == doc["name"] == "GuardianLookup" and doc["marketplaces"] == ["marketplacev2"]
    arguments = {a["name"]: a for a in doc["args"]}
    assert arguments["command"]["required"] is True and set(arguments["command"]["predefined"]) == set(gl.GUARDIAN_LOOKUP_COMMANDS)
    declared = {name for names in gl.GUARDIAN_LOOKUP_COMMANDS.values() for name in names}
    assert set(arguments) == {"command"} | declared  # the platform drops an argument the script does not declare
    assert all(a["required"] is False for n, a in arguments.items() if n != "command")
    assert all(a["description"] for a in arguments.values())
    assert (folder / "README.md").exists()
    source = (folder / "GuardianLookup.py").read_text()
    assert source.count("# <GUARDIAN_COMMON_INJECT>") == 1 and source.count("# </GUARDIAN_COMMON>") == 1


def test_an_error_note_names_the_brand_and_instance_that_failed():
    entry = {"Type": 4, "Brand": "ExampleBrand", "ModuleName": "example_stale", "Contents": "Login failed: 401"}
    assert gl.guardian_lookup_error_text(entry) == "[ExampleBrand/example_stale] Login failed: 401"
    assert gl.guardian_lookup_error_text({"Type": 4, "Contents": "plain failure"}) == "plain failure"


def test_the_success_entry_keeps_auto_extraction_so_the_indicators_of_a_lookup_are_still_extracted(monkeypatch):
    _tenant, entry = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, reply=[ISSUE_ENTRY])
    assert "IgnoreAutoExtract" not in entry


def test_the_failure_entry_is_posted_with_ignore_auto_extract_because_its_error_text_can_hold_host_names(monkeypatch):
    _tenant, failed = _run(monkeypatch, "core-get-issues", {"asset_ids": "a1"}, exc=RuntimeError("down"))
    assert failed["Type"] == 1 and failed["IgnoreAutoExtract"] is True
