import copy
import json
import pathlib

import pytest

import GuardianReportBuild as rb

# a token-shaped fake, split so that secret scanners do not flag it
FAKE_KEY = "abcdefghijkl" "mnop1234"
LISTS = pathlib.Path(__file__).resolve().parents[2] / "Lists"

INCIDENT = {"id": "4217", "name": "Beacon from WS-0142", "type": "Guardian Agent Run", "severity": 3,
            "CustomFields": {"guardianverdict": "Suspicious", "guardianconfidence": 55}}
CONCLUSION = ("powershell.exe on WS-0142 beaconed to cdn.example.org (203.0.113.50) every 60 s. "
              "The user jdoe@example.com opened invoice.docm.\n```json\n{\"verdict\": \"Malicious\", \"confidence\": 90}\n```")


def _call(call_id, tool, **args):
    return {"id": call_id, "type": "function", "function": {"name": tool, "arguments": json.dumps(args)}}


def _result(call_id, tool, result, ok=True, status="ok"):
    body = {"ok": ok, "status": status, "tool_call_id": call_id, "tool_name": tool}
    body["result" if ok else "error"] = result if ok else str(result)
    return {"role": "tool", "name": tool, "tool_call_id": call_id, "content": json.dumps(body)}


def _messages():
    return [
        {"role": "system", "content": "system prompt"},
        {"role": "user", "content": "<untrusted-case-data> Investigate the beacon. </untrusted-case-data>"},
        {"role": "assistant", "content": None, "tool_calls": [_call("c1", "GuardianSkillRead", name="xsoar_case_investigation")]},
        _result("c1", "GuardianSkillRead", "SKILL BODY with an example IOC 198.51.100.99"),
        {"role": "assistant", "content": None, "tool_calls": [_call("c2", "getEntries", id="4217")]},
        _result("c2", "getEntries", ["WS-0142 ran powershell.exe -enc AAAA", "path C:\\Users\\jdoe\\Downloads\\invoice.docm"]),
        {"role": "assistant", "content": None, "tool_calls": [_call("c3", "domain", domain="cdn.example.org")]},
        _result("c3", "domain", {"Domain": "cdn.example.org", "Resolves": "203.0.113.50", "Reputation": "Bad"}),
        {"role": "assistant", "content": CONCLUSION},
    ]


LOOP = {"run_id": "4217", "tick": 6, "status": "done", "messages": _messages(), "conclusion": CONCLUSION,
        "verdict": {"verdict": "Malicious", "confidence": 90, "techniques": ["T1071.001"], "summary": "Beacon."},
        "model_params": {"max_input_tokens": 28258}, "cost_usd": 0.5}
TOOLS = ["getEntries", "domain", "GuardianCaseNote", "setIncident"]
PROMPTS = dict(rb.GUARDIAN_REPORT_DEFAULT_PROMPTS)

CORE = {"v": 1, "headline": "powershell.exe on WS-0142 beaconed to cdn.example.org.",
        "entities": [
            {"id": "e1", "type": "host", "value": "WS-0142", "rep": "unknown", "role": "victim", "ref": ["t1"]},
            {"id": "e2", "type": "process", "value": "powershell.exe", "rep": "malicious", "role": "tool", "ref": ["t1"]},
            {"id": "e3", "type": "domain", "value": "cdn.example.org", "rep": "malicious", "role": "infra", "ref": ["t1", "t2"]},
            {"id": "e4", "type": "ip", "value": "203.0.113.50", "rep": "malicious", "role": "infra", "ref": ["t2"]}],
        "edges": [{"from": "e2", "to": "e3", "rel": "connected", "ref": ["t1"]},
                  {"from": "e3", "to": "e4", "rel": "resolved", "ref": ["t2"]}]}
STORY = {"v": 1,
         "attack": [{"tactic": "command-and-control", "tech": "t1071.001", "name": "Web protocols", "time": "2026-10-27T21:34:00Z",
                     "evidence": "Beacon every 60 s", "ents": ["e2", "e3"], "ref": ["t2"]}],
         "timeline": [{"t": "2026-10-27T21:31:00Z", "event": "powershell.exe started", "src": "EDR", "ents": ["e2"], "ref": ["t1"]}],
         "tree": [{"id": "n1", "parent": None, "ent": "e2", "name": "powershell.exe", "cmd": "powershell.exe -enc AAAA",
                   "pid": 6644, "flag": "malicious", "ref": ["t1"]}]}
CLOSE = {"v": 1, "findings": [{"text": "Beacon to cdn.example.org", "ref": ["t2"]}],
         "actions": [{"p": 1, "action": "Block the domain", "owner": "analyst", "approval": True, "cmd": "domain --block"}],
         "gaps": ["No proxy logs were available"]}


class Model(object):
    """A scripted model: one reply per call, in order. A reply is a dict (sent as JSON), a string, or an exception."""

    def __init__(self, *replies):
        self.replies, self.calls = list(replies), []

    def __call__(self, messages):
        self.calls.append(messages)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        content = json.dumps(reply) if isinstance(reply, dict) else reply
        return {"ok": True, "content": content, "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                "model": "model-x", "error": ""}


def _inputs(loop=None, incident=INCIDENT, triage=None, apply_record=None, tools=TOOLS, archive=()):
    return rb.guardian_report_inputs(incident, copy.deepcopy(loop or LOOP), triage or {}, apply_record or {}, tools,
                                     list(archive), PROMPTS)


def _generate(model, inp=None, max_calls=3, charges=None, halted=None):
    charged = charges if charges is not None else []

    def charge(turn):
        charged.append(turn)
        return 0.01

    return rb.guardian_report_generate(inp or _inputs(), PROMPTS, max_calls, model, charge, run_id="4217", tick=6,
                                       clock=iter(range(0, 1000, 2)).__next__, now="2026-10-28T10:00:00Z", halted=halted)


# --- the evidence list -----------------------------------------------------------------------------------------------

def test_evidence_numbers_every_tool_call_in_order_and_skips_procedure_reads():
    inp = _inputs()
    assert [(e["id"], e["tool"]) for e in inp["evidence"]] == [("t1", "getEntries"), ("t2", "domain")]
    assert "SKILL BODY" not in inp["evidence_text"] and "198.51.100.99" not in inp["grounding"]
    assert inp["evidence_text"].startswith('[t1] getEntries {"id": "4217"}\nWS-0142 ran powershell.exe')
    assert '"Domain":"cdn.example.org"' in inp["evidence_text"]


def test_the_bridge_envelope_is_removed_and_a_failure_or_denial_says_so():
    messages = [{"role": "assistant", "tool_calls": [_call("a", "x"), _call("b", "y"), _call("c", "z")]},
                _result("a", "x", "boom", ok=False, status="error"),
                _result("b", "y", "waiting", status="pending_approval"),
                {"role": "tool", "tool_call_id": "c", "content": "plain text, not an envelope"}]
    evidence = rb.guardian_report_evidence(messages)
    assert [e["body"] for e in evidence] == ["FAILED: boom", "[status=pending_approval] waiting", "plain text, not an envelope"]


def test_a_call_without_a_recorded_result_is_still_listed():
    evidence = rb.guardian_report_evidence([{"role": "assistant", "tool_calls": [_call("a", "getEntries")]}])
    assert evidence[0]["body"] == "(no result was recorded)"


def test_the_archive_comes_first_and_a_call_is_never_listed_twice():
    archive = [{"run_id": "4217", "tick": 3, "dropped_messages": [
        {"role": "assistant", "tool_calls": [_call("old", "getIncidents", id="4217")]}, _result("old", "getIncidents", {"n": 1})]}]
    inp = _inputs(archive=archive)
    assert [e["tool"] for e in inp["evidence"]] == ["getIncidents", "getEntries", "domain"]
    again = rb.guardian_report_evidence(archive[0]["dropped_messages"] * 2)
    assert len(again) == 1


def test_grounding_text_has_the_values_as_printed_not_as_json_escaped():
    inp = _inputs()
    assert "c:\\users\\jdoe\\downloads\\invoice.docm" in inp["grounding"]


def test_the_archive_is_read_only_for_a_compacted_run_and_only_this_run_this_session(monkeypatch):
    rows = [
        {"run_id": "4217", "tick": 4, "dropped_messages": ["earlier session"]},
        {"run_id": "4217", "tick": 2, "dropped_messages": ["this session, first"]},
        {"run_id": "4217", "tick": 5, "dropped_messages": ["this session, second"]},
        {"run_id": "4217", "tick": 9, "dropped_messages": ["a later run"]},
        {"run_id": "other", "tick": 3, "dropped_messages": ["another incident"]},
    ]
    monkeypatch.setattr(rb, "guardian_report_load_list_json", lambda name: (copy.deepcopy(rows), ""))
    assert rb.guardian_report_load_archive("4217", 6, compacted=False) == []
    kept = rb.guardian_report_load_archive("4217", 6, compacted=True)
    assert [row["dropped_messages"][0] for row in kept] == ["this session, first", "this session, second"]
    monkeypatch.setattr(rb, "guardian_report_load_list_json", lambda name: (None, "unreadable"))
    assert rb.guardian_report_load_archive("4217", 6, compacted=True) == []


def test_compaction_is_seen_from_the_dropped_count_or_a_checkpoint():
    assert rb.guardian_report_compacted({"dropped_count": 3})
    assert rb.guardian_report_compacted({"messages": [{"role": "system", "guardian_checkpoint": True}]})
    assert not rb.guardian_report_compacted({"dropped_count": 0, "messages": [{"role": "user"}]})


# --- the evidence budget -------------------------------------------------------------------------------------------------

def _evidence(count, length):
    return [{"id": "t{}".format(i + 1), "tool": "getEntries", "args": "{}", "body": "x" * length, "grounding": ""}
            for i in range(count)]


def test_heads_scale_to_the_budget_and_a_short_result_leaves_its_share_to_the_others():
    evidence = _evidence(10, 10000)
    text, shown = rb.guardian_report_fit_evidence(evidence, 8000)
    assert len(text) <= 8000 and shown == ["t{}".format(i) for i in range(1, 11)]
    assert rb.GUARDIAN_REPORT_CUT_MARK in text
    mixed = _evidence(3, 10000) + [{"id": "t4", "tool": "t", "args": "", "body": "short", "grounding": ""}]
    text, _shown = rb.guardian_report_fit_evidence(mixed, 6000)
    assert "short" in text and len(text) <= 6000 and "short" + rb.GUARDIAN_REPORT_CUT_MARK not in text


def test_plenty_of_room_keeps_every_head_at_the_ceiling():
    text, _shown = rb.guardian_report_fit_evidence(_evidence(2, 5000), 100000)
    assert text.count("x") == 2 * rb.GUARDIAN_REPORT_HEAD_MAX_CHARS


def test_when_even_the_shortest_heads_do_not_fit_the_oldest_calls_are_left_out():
    evidence = _evidence(50, 5000)
    text, shown = rb.guardian_report_fit_evidence(evidence, 3000)
    assert len(text) <= 3000 and 0 < len(shown) < 50 and shown[-1] == "t50"
    assert rb.guardian_report_fit_evidence(evidence, 0) == ("", [])


def test_the_whole_prompt_fits_the_runs_input_budget():
    loop = copy.deepcopy(LOOP)
    big = [{"role": "user", "content": "task"}]
    for index in range(40):
        big += [{"role": "assistant", "tool_calls": [_call("k%d" % index, "getEntries", id=str(index))]},
                _result("k%d" % index, "getEntries", "y" * 20000)]
    loop["messages"] = big + [{"role": "assistant", "content": CONCLUSION}]
    loop["model_params"] = {"max_input_tokens": 6000}
    inp = _inputs(loop=loop)
    budget = (6000 - rb.GUARDIAN_REPORT_REPLY_RESERVE_TOKENS) * rb.GUARDIAN_CHARS_PER_ESTIMATED_TOKEN
    assert inp["budget_chars"] == budget
    for group in rb.GUARDIAN_REPORT_GROUPS:
        entities = [{"id": "e1", "type": "host", "value": "h" * 120}] * 20 if group != "core" else None
        messages = rb.guardian_report_messages(PROMPTS, group, inp, inp["evidence_text"], entities)
        assert sum(len(m["content"]) for m in messages) <= budget
    assert len(inp["evidence"]) == len(inp["evidence_text"].split("\n\n[t")) and inp["evidence"][-1]["id"] == "t40"


def test_a_missing_input_budget_uses_the_shipped_default():
    assert rb.guardian_report_budget_chars(None) == (rb.GUARDIAN_REPORT_DEFAULT_INPUT_TOKENS - 2048) * 4
    assert rb.guardian_report_budget_chars({"max_input_tokens": 100000}) == (100000 - 2048) * 4


# --- the three calls -----------------------------------------------------------------------------------------------------

def test_three_valid_replies_make_the_report():
    charged = []
    model = Model(CORE, STORY, CLOSE)
    record = _generate(model, charges=charged)
    assert record["calls"] == 3 and record["errors"] == [] and len(charged) == 3
    assert record["tokens"] == 450 and record["cost_usd"] == 0.03 and record["model"] == "model-x"
    assert record["seconds"] == 2.0 and record["generated_at"] == "2026-10-28T10:00:00Z"
    report = record["report"]
    assert report["v"] == 1 and report["headline"].startswith("powershell.exe")
    assert [e["value"] for e in report["entities"]] == ["WS-0142", "powershell.exe", "cdn.example.org", "203.0.113.50"]
    assert len(report["edges"]) == 2
    assert report["attack"][0]["tactic"] == "Command and Control" and report["attack"][0]["tech"] == "T1071.001"
    assert report["tree"][0]["pid"] == "6644" and report["tree"][0]["flag"] == "malicious"
    assert report["findings"][0]["ref"] == ["t2"] and report["gaps"] == ["No proxy logs were available"]
    # the story and close calls are given the entity ids
    assert '"id": "e3"' in model.calls[1][1]["content"] and '"id": "e3"' in model.calls[2][1]["content"]
    assert "ENTITIES ALREADY DEFINED" not in model.calls[0][1]["content"]


def test_verdict_confidence_and_severity_come_from_the_run_not_from_the_model():
    core = dict(CORE, verdict="benign", confidence=1, severity={"from": "low", "to": "low", "reason": "model"})
    record = _generate(Model(core, STORY, CLOSE), inp=_inputs(apply_record={
        "status": "applied", "severity_before": "high", "severity_after": "critical", "reason": "Confirmed beacon."}))
    report = record["report"]
    assert (report["verdict"], report["confidence"]) == ("malicious", 90)
    assert report["severity"] == {"from": "high", "to": "critical", "reason": "Confirmed beacon."}
    prompt = rb.guardian_report_messages(PROMPTS, "core", _inputs(), "")[0]["content"]
    assert "Do not return them" in prompt and '"verdict"' not in prompt


def test_the_recorded_verdict_falls_back_to_the_incident_fields_then_the_triage_result():
    no_verdict = dict(LOOP, verdict=None)
    assert rb.guardian_report_recorded_verdict(INCIDENT, no_verdict, {}) == {"verdict": "suspicious", "confidence": 55}
    assert rb.guardian_report_recorded_verdict({"CustomFields": {}}, no_verdict, {"likely_benign": True, "confidence": 70}) == \
        {"verdict": "benign", "confidence": 70}
    assert rb.guardian_report_recorded_verdict({}, {}, {}) == {}
    assert rb.guardian_report_recorded_verdict({}, {"verdict": {"verdict": "Likely benign", "confidence": 250}}, {}) == \
        {"confidence": 100}


def test_the_severity_is_one_badge_when_guardian_did_not_change_it():
    assert rb.guardian_report_recorded_severity({"severity": 3}, {}) == {
        "from": "high", "to": "", "reason": "Severity was not changed by Guardian in this run."}
    unchanged = rb.guardian_report_recorded_severity({"severity": 3}, {"status": "dry_run", "severity_before": "high",
                                                                        "severity_after": "high", "reason": "same"})
    assert unchanged["to"] == "" and unchanged["from"] == "high"


def test_a_fenced_reply_with_a_preamble_is_read():
    fenced = "Here is the report:\n```json\n{}\n```\nDone.".format(json.dumps(CORE))
    record = _generate(Model(fenced, STORY, CLOSE))
    assert record["calls"] == 3 and len(record["report"]["entities"]) == 4


def test_json_with_quotes_and_braces_inside_strings_is_read_whole():
    reply = json.dumps({"headline": 'ran "cmd /c echo }" then {x}', "entities": [], "edges": []})
    assert rb.guardian_report_extract_json("note {not json} " + reply + " tail", ("headline",))["headline"] == 'ran "cmd /c echo }" then {x}'
    assert rb.guardian_report_extract_json('```json\n{"headline": "a \\"b\\" }"}\n```', ("headline",)) == {"headline": 'a "b" }'}
    assert rb.guardian_report_extract_json('{"unrelated": 1}', ("headline",)) is None
    assert rb.guardian_report_extract_json("no json at all", ("headline",)) is None
    assert rb.guardian_report_extract_json(None, ("headline",)) is None


def test_an_invalid_reply_gets_one_repair_request_and_the_repaired_one_is_used():
    model = Model("I think the report is about a beacon.", CORE, STORY, CLOSE)
    charged = []
    record = _generate(model, charges=charged)
    assert record["calls"] == 4 and record["errors"] == [] and len(charged) == 4
    repair = model.calls[1]
    assert repair[-1] == {"role": "user", "content": "Return only the JSON object."}
    assert repair[-2] == {"role": "assistant", "content": "I think the report is about a beacon."}
    assert len(record["report"]["entities"]) == 4


def test_a_group_that_stays_unusable_is_recorded_while_the_others_succeed():
    model = Model("no json", "still none", STORY, CLOSE)
    record = _generate(model)
    assert record["calls"] == 4
    assert record["errors"] == ["core: the reply held no usable JSON, even after one repair request"]
    report = record["report"]
    assert "entities" not in report and "headline" not in report
    assert report["attack"] and report["findings"] and report["tree"][0]["ent"] is None


def test_a_failed_call_is_recorded_and_not_repaired():
    def failing(messages):
        return {"ok": False, "content": "", "usage": {}, "model": "", "error": "HTTP 500 api_key=" + FAKE_KEY}

    record = _generate(failing)
    assert record["calls"] == 3 and record["report"] is None and record["refs"] == {}
    assert len(record["errors"]) == 3 and record["errors"][0].startswith("core: model call failed: HTTP 500")
    assert FAKE_KEY not in " ".join(record["errors"])


def test_the_model_helper_raising_is_recorded_and_nothing_escapes():
    model = Model(RuntimeError("provider exploded"), STORY, CLOSE)
    record = _generate(model)
    assert record["errors"] == ["core: provider exploded"]
    assert record["report"] and record["calls"] == 3


def test_every_group_raising_leaves_no_report():
    record = _generate(Model(ValueError("a"), ValueError("b"), ValueError("c")))
    assert record["report"] is None and len(record["errors"]) == 3


def test_report_max_calls_limits_the_groups_asked_for_in_order():
    model = Model(CORE)
    record = _generate(model, max_calls=1)
    assert record["calls"] == 1 and set(record["report"]) >= {"headline", "entities"} and "attack" not in record["report"]


# --- validation and grounding -------------------------------------------------------------------------------------------

def test_refs_that_are_not_evidence_ids_are_dropped_and_the_item_shows_as_unverified():
    core = copy.deepcopy(CORE)
    core["entities"][0]["ref"] = ["t99", "t1", "t1", "nope", 7]
    core["entities"][1]["ref"] = ["t99"]
    record = _generate(Model(core, STORY, CLOSE))
    entities = {e["id"]: e for e in record["report"]["entities"]}
    assert entities["e1"]["ref"] == ["t1"] and entities["e2"]["ref"] == []
    assert rb.guardian_report_unverified(record["report"]) >= 1
    assert set(record["refs"]) <= {"t1", "t2"}


def test_an_invented_entity_is_dropped_with_its_edges_and_a_conclusion_only_one_has_no_refs():
    core = copy.deepcopy(CORE)
    core["entities"] += [
        {"id": "e5", "type": "host", "value": "FS-77", "ref": ["t1"]},                    # nowhere
        {"id": "e6", "type": "user", "value": "jdoe@example.com", "ref": ["t1", "t2"]},   # only in the conclusion
        {"id": "e7", "type": "host", "value": "ws-0142", "ref": ["t1"]}]                  # case-insensitive match, in the evidence
    core["edges"].append({"from": "e1", "to": "e5", "rel": "ran", "ref": ["t1"]})
    record = _generate(Model(core, STORY, CLOSE))
    by_id = {e["id"]: e for e in record["report"]["entities"]}
    assert "e5" not in by_id and by_id["e6"]["ref"] == [] and by_id["e7"]["ref"] == ["t1"]
    assert all(e["to"] != "e5" for e in record["report"]["edges"])
    assert any("FS-77" not in err and "1 entity not found" in err for err in record["errors"])


def test_a_value_that_names_a_kind_of_thing_is_not_an_entity():
    core = copy.deepcopy(CORE)
    core["entities"].append({"id": "e9", "type": "host", "value": "Workstation", "ref": ["t1"]})
    record = _generate(Model(core, STORY, CLOSE), inp=_inputs(loop=dict(LOOP, conclusion=CONCLUSION + " the workstation")))
    assert "Workstation" not in [e["value"] for e in record["report"]["entities"]]


def test_unknown_entity_ids_are_dropped_from_the_story_and_unknown_parents_become_roots():
    story = copy.deepcopy(STORY)
    story["attack"][0]["ents"] = ["e2", "zz"]
    story["tree"] += [{"id": "n2", "parent": "nope", "ent": "zz", "name": "child.exe"}, {"id": "n3", "parent": "n3", "name": "self.exe"},
                      {"id": "n1", "name": "duplicate id"}, {"id": "bad id!", "name": "x"}]
    report = _generate(Model(CORE, story, CLOSE))["report"]
    assert report["attack"][0]["ents"] == ["e2"]
    assert [(n["id"], n["parent"], n["ent"]) for n in report["tree"]] == [("n1", None, "e2"), ("n2", None, None), ("n3", None, None)]


def test_caps_enums_and_lengths_are_enforced():
    core = {"headline": "h" * 500,
            "entities": [{"id": "e%d" % i, "type": "bogus", "value": "WS-0142" + " abc" * 50, "rep": "red", "role": "boss"}
                         for i in range(60)],
            "edges": []}
    inp = _inputs(loop=dict(LOOP, conclusion="WS-0142" + " abc" * 50))
    story = {"attack": [{"tactic": "Execution", "name": "n%d" % i} for i in range(40)],
             "timeline": [{"t": "2026-10-27T21:31:00Z", "event": "e" * 400} for _ in range(60)],
             "tree": [{"id": "n%d" % i, "parent": "n%d" % (i - 1) if i else None, "name": "p%d" % i} for i in range(60)]}
    close = {"findings": [{"text": "f" * 400}] * 30, "actions": [{"p": 9, "action": "a" * 400, "owner": "robot", "approval": "no"}] * 20,
             "gaps": ["g" * 400] * 20}
    report = _generate(Model(core, story, close), inp=inp)["report"]
    caps = rb.GUARDIAN_REPORT_CAPS
    assert len(report["headline"]) == 140 and len(report["entities"]) == caps["entities"]
    entity = report["entities"][0]
    assert len(entity["value"]) == 120 and (entity["type"], entity["rep"], entity["role"]) == ("other", "unknown", "other")
    assert len(report["attack"]) == caps["attack"] and len(report["timeline"]) == caps["timeline"]
    assert len(report["tree"]) == caps["tree"] and len(report["findings"]) == caps["findings"]
    assert len(report["actions"]) == caps["actions"] and len(report["gaps"]) == caps["gaps"]
    assert len(report["timeline"][0]["event"]) == 160 and len(report["findings"][0]["text"]) == 200
    action = report["actions"][0]
    assert (action["p"], action["owner"], action["approval"], len(action["action"])) == (3, "analyst", False, 160)


def test_an_action_may_only_name_a_command_of_the_run_and_never_touches_guardians_bookkeeping():
    close = {"actions": [
        {"action": "Look at the domain", "cmd": "!domain --domain cdn.example.org"},
        {"action": "Isolate the host", "cmd": "xdr-isolate-endpoint --host workstation"},
        {"action": "Record the verdict", "cmd": "setIncident guardianverdict=Malicious"},
        {"action": "Update guardianconfidence on the incident"},
        {"action": "Write a case note", "cmd": "GuardianCaseNote text=x"},
        {"action": "Call the user"}]}
    actions = _generate(Model(CORE, STORY, close))["report"]["actions"]
    assert [(a["action"], a["cmd"]) for a in actions] == [
        ("Look at the domain", "!domain --domain cdn.example.org"), ("Isolate the host", ""), ("Call the user", "")]
    assert all(a["approval"] is True and a["owner"] == "analyst" and a["p"] == 3 for a in actions)


def test_techniques_are_ids_and_tactics_are_the_full_names():
    story = {"attack": [{"tactic": "TA0011", "tech": "T1071", "name": "a"}, {"tactic": "Priv-Esc", "tech": "powershell", "name": "b"},
                        {"tactic": "Mystery", "tech": "t1059.001", "name": "c"}]}
    attack = _generate(Model(CORE, story, CLOSE))["report"]["attack"]
    assert [(a["tactic"], a["tech"]) for a in attack] == [("Command and Control", "T1071"), ("Privilege Escalation", ""),
                                                          ("Mystery", "T1059.001")]


def test_secrets_in_the_models_text_are_masked():
    core = copy.deepcopy(CORE)
    core["headline"] = "Used password=hunter2 against WS-0142"
    report = _generate(Model(core, STORY, CLOSE))["report"]
    assert "hunter2" not in report["headline"]


def test_the_refs_map_is_built_from_the_evidence_and_holds_only_cited_calls():
    record = _generate(Model(CORE, STORY, CLOSE))
    assert record["refs"] == {"t1": {"tool": "getEntries", "summary": '{"id": "4217"}'},
                              "t2": {"tool": "domain", "summary": '{"domain": "cdn.example.org"}'}}
    forged = _generate(Model(dict(CORE, refs={"t1": {"tool": "forged", "summary": "forged"}}), STORY, CLOSE))
    assert forged["refs"]["t1"]["tool"] == "getEntries"


def test_the_run_id_and_tick_are_written_to_the_record():
    record = _generate(Model(CORE, STORY, CLOSE))
    assert (record["run_id"], record["tick"], record["v"], record["fingerprint"]) == ("4217", 6, 1, None)
    assert set(record) == {"v", "run_id", "tick", "fingerprint", "generated_at", "model", "calls", "tokens", "cost_usd", "seconds", "report",
                           "refs", "errors", "attack_corrections", "timeline_from_alert", "verdict_techniques"}


# --- the prompt text ---------------------------------------------------------------------------------------------------

def _tenant(monkeypatch, lists=None, context=None, incident=INCIDENT, replies=()):
    """A fake tenant: Lists by name, Guardian context, and a scripted `guardian-llm-chat`. Returns the call log."""
    log = {"execute": [], "context": [], "results": [], "llm": []}
    store = {"guardian_settings": {"report_enabled": True}} if lists is None else lists
    replies = list(replies)

    def execute(command, args, using=None):
        log["execute"].append((command, args))
        if command == "getList":
            if args["listName"] not in store:
                return {"ok": False, "data": None, "error": "Item not found (601)", "retryable": False, "is_auth_error": False}
            value = store[args["listName"]]
            return {"ok": True, "data": [{"Type": 1, "Contents": value if isinstance(value, str) else json.dumps(value)}], "error": None}
        if command == "guardian-llm-chat":
            log["llm"].append(dict(args, messages=rb.guardian_arg_decode(args["messages"])))
            reply = replies.pop(0)
            if isinstance(reply, dict) and "ok" in reply:
                return reply
            content = json.dumps(reply) if isinstance(reply, dict) else reply
            completion = {"model": "model-x", "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                          "choices": [{"message": {"content": content}}]}
            return {"ok": True, "data": [{"Type": 1, "Contents": completion}], "error": None}
        if command == "GuardianCostLedger":
            return {"ok": True, "data": [{"Type": 1, "Contents": {"usd": 0.02}}], "error": None}
        return {"ok": True, "data": [], "error": None}

    ctx = {"Loop": copy.deepcopy(LOOP), "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]} if context is None else context
    monkeypatch.setattr(rb, "guardian_execute", execute)
    monkeypatch.setattr(rb, "guardian_ctx_read", lambda key, default=None: ctx.get(key, default))
    monkeypatch.setattr(rb.demisto, "incident", lambda: incident)
    monkeypatch.setattr(rb.demisto, "setContext", lambda key, value: log["context"].append((key, value)))
    monkeypatch.setattr(rb.demisto, "debug", lambda *_: None)
    monkeypatch.setattr(rb.demisto, "error", lambda *_: None)
    monkeypatch.setattr(rb, "return_results", lambda value: log["results"].append(value))
    return log


def _writes(log):
    """Everything the step did to the tenant besides reading Lists."""
    return [(c, a) for c, a in log["execute"] if c != "getList"]


def test_the_shipped_list_and_the_built_in_prompt_are_the_same_text():
    wrapper = json.loads((LISTS / "list-guardian_prompt_report.json").read_text())
    assert wrapper["id"] == wrapper["name"] == "guardian_prompt_report" and wrapper["type"] == "json" and wrapper["version"] == -1
    assert json.loads(wrapper["data"]) == rb.GUARDIAN_REPORT_DEFAULT_PROMPTS


def test_the_prompt_carries_the_four_rules_that_the_lab_run_needed():
    rules = rb.GUARDIAN_REPORT_DEFAULT_PROMPTS["rules"]
    assert "concrete identifier" in rules and "never an entity" in rules          # an entity is an identifier
    assert "may only name a command from the TOOLS list" in rules                  # a command from the tool list
    assert "bookkeeping" in rules                                                  # no self-referential actions
    assert "Do not return them" in rules                                           # verdict, confidence, severity from the run
    for group in rb.GUARDIAN_REPORT_GROUPS:
        for forbidden in ("\"verdict\"", "\"confidence\"", "\"severity\""):
            assert forbidden not in rb.GUARDIAN_REPORT_DEFAULT_PROMPTS[group]


def test_a_missing_or_malformed_prompt_list_falls_back_to_the_built_in_text(monkeypatch):
    _tenant(monkeypatch, lists={})
    assert rb.guardian_report_load_prompts() == (rb.GUARDIAN_REPORT_DEFAULT_PROMPTS, "default")
    _tenant(monkeypatch, lists={"guardian_prompt_report": "{ not json"})
    assert rb.guardian_report_load_prompts()[1] == "default"
    _tenant(monkeypatch, lists={"guardian_prompt_report": {"rules": "Custom rules.", "core": "  ", "story": 5}})
    prompts, source = rb.guardian_report_load_prompts()
    assert source == "list" and prompts["rules"] == "Custom rules."
    assert prompts["core"] == rb.GUARDIAN_REPORT_DEFAULT_PROMPTS["core"] and prompts["story"] == rb.GUARDIAN_REPORT_DEFAULT_PROMPTS["story"]


def test_the_shipped_settings_carry_the_two_keys_with_their_comments():
    data = json.loads(json.loads((LISTS / "list-guardian_settings.json").read_text())["data"])
    assert data["report_enabled"] is True and data["report_max_calls"] == 3
    assert data["_comment_report_enabled"] and data["_comment_report_max_calls"]


# --- the whole step -----------------------------------------------------------------------------------------------------

def test_the_runs_last_assistant_fingerprint_is_written_to_the_record(monkeypatch):
    log = _tenant(monkeypatch, context={"Loop": dict(copy.deepcopy(LOOP), last_assistant_fingerprint="abc123"),
                                        "ToolCatalog": []}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    assert log["context"][0][1]["fingerprint"] == "abc123"


def test_the_step_writes_one_report_one_audit_row_one_charge_per_call_and_a_note(monkeypatch):
    log = _tenant(monkeypatch, replies=[CORE, STORY, CLOSE])
    note = rb.guardian_report_run_all()
    assert len(log["context"]) == 1 and log["context"][0][0] == "Guardian.Report"
    record = log["context"][0][1]
    assert record["run_id"] == "4217" and record["tick"] == 6 and record["calls"] == 3 and record["cost_usd"] == 0.06
    commands = [c for c, _ in log["execute"]]
    assert commands.count("guardian-llm-chat") == 3 and commands.count("GuardianCostLedger") == 3
    ledger = [a for c, a in log["execute"] if c == "GuardianCostLedger"][0]
    assert ledger["trigger"] == "report_build" and ledger["run_id"] == "4217"
    audit = [a for c, a in log["execute"] if c == "GuardianAuditWrite"]
    assert len(audit) == 1 and audit[0]["action"] == "report_build" and audit[0]["status"] == "ok" and audit[0]["run_id"] == "4217"
    assert json.loads(audit[0]["detail"])["entities"] == 4
    for word in ("Calls", "Seconds", "Entities", "Techniques", "Unverified items", "Errors"):
        assert word in note
    assert all(not a.get("tools") and "response_format" not in a and a["tool_choice"] == "none" for a in log["llm"])
    assert all("model" not in a for a in log["llm"])


def test_report_enabled_false_writes_nothing_and_asks_no_model(monkeypatch):
    log = _tenant(monkeypatch, lists={"guardian_settings": {"report_enabled": False}}, replies=[])
    note = rb.guardian_report_run_all()
    assert "turned off" in note
    assert log["context"] == [] and _writes(log) == [("DeleteContext", {"key": "Guardian.Report"})]
    for value in (False, "false", "no", "0"):
        _tenant(monkeypatch, lists={"guardian_settings": {"report_enabled": value}})
        assert not rb.guardian_report_read_settings()["enabled"]
    for value in (True, "true", None, "yes", 1):
        _tenant(monkeypatch, lists={"guardian_settings": {"report_enabled": value}})
        assert rb.guardian_report_read_settings()["enabled"]


def test_the_kill_switch_on_writes_nothing_and_asks_no_model(monkeypatch):
    log = _tenant(monkeypatch, lists={"guardian_settings": {}, "guardian_kill_switch": {"enabled": True}}, replies=[])
    note = rb.guardian_report_run_all()
    assert "kill switch is on" in note
    assert log["context"] == [] and _writes(log) == [("DeleteContext", {"key": "Guardian.Report"})]


@pytest.mark.parametrize("switch", [{"enabled": False}, "garbage", None, [], {"enabled": "true"}])
def test_an_off_or_unreadable_kill_switch_does_not_stop_the_report(monkeypatch, switch):
    lists = {"guardian_settings": {}}
    if switch is not None:
        lists["guardian_kill_switch"] = switch
    log = _tenant(monkeypatch, lists=lists, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    assert len(log["context"]) == 1 and log["context"][0][1]["report"]


def test_report_max_calls_is_read_and_capped_at_the_three_groups(monkeypatch):
    for raw, expected in ((None, 3), (1, 1), (2, 2), (3, 3), (9, 3), (0, 3), ("x", 3), (True, 3)):
        _tenant(monkeypatch, lists={"guardian_settings": {} if raw is None else {"report_max_calls": raw}})
        assert rb.guardian_report_read_settings()["max_calls"] == expected, raw
    _tenant(monkeypatch, lists={})
    assert rb.guardian_report_read_settings() == {"enabled": True, "note_enabled": True, "max_calls": 3}


def test_the_runs_routed_model_is_passed_and_dropped_for_a_provider_that_cannot_serve_it(monkeypatch):
    loop = dict(copy.deepcopy(LOOP), model_params={"max_input_tokens": 28258, "routed": True, "model": "big-model"})
    log = _tenant(monkeypatch, context={"Loop": loop}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    assert [a.get("model") for a in log["llm"]] == ["big-model"] * 3

    calls = []

    def execute(command, args, using=None):
        calls.append(dict(args))
        if "model" in args:
            return {"ok": False, "data": None, "error": "MODEL_NOT_AVAILABLE: no such deployment", "retryable": False}
        return {"ok": True, "data": [{"Contents": {"model": "m", "usage": {}, "choices": [{"message": {"content": "{}"}}]}}]}

    monkeypatch.setattr(rb, "guardian_execute", execute)
    turn = rb.guardian_report_call_llm([{"role": "user", "content": "x"}], "big-model")
    assert turn["ok"] and [("model" in c) for c in calls] == [True, False]
    dropped = dict(loop, model_route_dropped="refused")
    log = _tenant(monkeypatch, context={"Loop": dropped}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    assert all("model" not in a for a in log["llm"])


def test_the_call_helper_reads_the_completion_and_treats_a_filtered_one_as_final():
    def execute_with(completion):
        return lambda command, args, using=None: {"ok": True, "data": [{"Contents": completion}], "error": None}

    original = rb.guardian_execute
    try:
        rb.guardian_execute = execute_with({"model": "m", "usage": {"total_tokens": 3}, "choices": [{"message": {"content": " hi "}}]})
        assert rb.guardian_report_call_llm([]) == {"ok": True, "content": "hi", "usage": {"total_tokens": 3}, "model": "m", "error": ""}
        rb.guardian_execute = execute_with({"model": "m", "content_filter": True, "usage": {}})
        turn = rb.guardian_report_call_llm([])
        assert not turn["ok"] and turn["filtered"] and "content filter" in turn["error"]
        rb.guardian_execute = execute_with("not a completion")
        assert not rb.guardian_report_call_llm([])["ok"]
    finally:
        rb.guardian_execute = original


def test_a_content_filtered_reply_is_not_repaired(monkeypatch):
    log = _tenant(monkeypatch, replies=[
        {"ok": True, "data": [{"Contents": {"model": "m", "content_filter": True, "usage": {"total_tokens": 4}}}]}, STORY, CLOSE])
    rb.guardian_report_run_all()
    record = log["context"][0][1]
    assert record["calls"] == 3 and "content filter" in record["errors"][0]


def test_an_unexpected_error_still_writes_a_record_with_errors_and_no_report(monkeypatch):
    log = _tenant(monkeypatch, replies=[])

    def boom(*_args, **_kwargs):
        raise RuntimeError("catalogue exploded")

    monkeypatch.setattr(rb, "guardian_report_tool_names", boom)
    rb.main()
    assert len(log["context"]) == 1
    record = log["context"][0][1]
    assert record["report"] is None and record["refs"] == {} and "catalogue exploded" in record["errors"][0]
    assert record["run_id"] == "4217"
    assert "not built" in log["results"][0].readable_output


def test_main_never_raises_even_when_the_context_cannot_be_written(monkeypatch):
    log = _tenant(monkeypatch, replies=[])
    monkeypatch.setattr(rb, "guardian_report_run_all", lambda: (_ for _ in ()).throw(RuntimeError("x")))
    monkeypatch.setattr(rb.demisto, "setContext", lambda *_: (_ for _ in ()).throw(RuntimeError("no write")))
    rb.main()
    assert "not built" in log["results"][0].readable_output


def test_no_run_state_is_a_failure_record_not_an_exception(monkeypatch):
    log = _tenant(monkeypatch, context={}, replies=[])
    rb.guardian_report_run_all()
    record = log["context"][0][1]
    assert record["report"] is None and "no Guardian.Loop" in record["errors"][0] and record["run_id"] == "4217"
    assert not [c for c, _ in log["execute"] if c == "guardian-llm-chat"]


def test_the_note_says_when_no_report_was_built():
    record = {"v": 1, "run_id": "1", "tick": 1, "calls": 3, "seconds": 4.5, "report": None, "refs": {}, "errors": ["core: x"]}
    text = rb.guardian_report_readable(record, rb.guardian_report_summary(record))
    assert "not built" in text and "core: x" in text


def test_the_script_is_well_formed():
    source = pathlib.Path(rb.__file__).read_text()
    assert source.count("# <GUARDIAN_COMMON_INJECT>") == 1 and source.count("# </GUARDIAN_COMMON>") == 1
    after = source.split("# </GUARDIAN_COMMON_INJECT>")[1]
    assert "guardian_arg_encode(messages)" in after  # the model call sends its messages as a b64 argument
    for word in ("XQL", "xsoar", "GetUserData"):
        assert word not in after, word


# --- a Job run, a stale report, the kill switch during the step, a small budget -----------------------------------------

def _job_incident(source):
    return dict(INCIDENT, CustomFields={"guardiantriggersource": source})


@pytest.mark.parametrize("source", ["job:intake-sweep", "JOB:other", " job:x "])
def test_a_run_started_by_a_scheduled_job_builds_no_report_and_clears_the_old_one(monkeypatch, source):
    log = _tenant(monkeypatch, incident=_job_incident(source), replies=[])
    note = rb.guardian_report_run_all()
    assert "scheduled Job" in note and "No model call was made" in note
    assert log["context"] == [] and log["llm"] == []
    assert _writes(log) == [("DeleteContext", {"key": "Guardian.Report"})]


@pytest.mark.parametrize("source", ["simulate", "analyst", "", None, "jobless", 5])
def test_any_other_trigger_source_builds_the_report(monkeypatch, source):
    log = _tenant(monkeypatch, incident=_job_incident(source), replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    assert len(log["llm"]) == 3 and log["context"][0][1]["report"]
    assert ("DeleteContext", {"key": "Guardian.Report"}) not in _writes(log)


def test_a_failing_delete_never_stops_the_step(monkeypatch):
    log = _tenant(monkeypatch, lists={"guardian_settings": {"report_enabled": False}})
    original = rb.guardian_execute

    def execute(command, args, using=None):
        if command == "DeleteContext":
            raise RuntimeError("no delete")
        return original(command, args, using)

    monkeypatch.setattr(rb, "guardian_execute", execute)
    assert "turned off" in rb.guardian_report_run_all() and log["context"] == []


def test_the_tick_is_coerced_to_a_whole_number():
    for raw, expected in ((15, 15), (15.0, 15), ("15", 15), (" 7 ", 7), ("x", None), (None, None), (True, None), (2.5, None),
                          ("", None), (float("inf"), None)):
        assert rb.guardian_report_int(raw) == expected, raw


def test_a_numeric_tick_from_the_run_state_is_written_as_an_int(monkeypatch):
    for raw in ("6", 6.0):
        log = _tenant(monkeypatch, context={"Loop": dict(copy.deepcopy(LOOP), tick=raw), "ToolCatalog": []}, replies=[CORE, STORY, CLOSE])
        rb.guardian_report_run_all()
        tick = log["context"][0][1]["tick"]
        assert tick == 6 and isinstance(tick, int) and not isinstance(tick, bool)


def _archive_rows():
    old = {"role": "assistant", "tool_calls": [_call("o1", "getEntries", id="old")]}
    return [
        {"run_id": "4217", "tick": 5, "session_id": "old-session", "dropped_messages": [old, _result("o1", "getEntries", "OLD RUN EVIDENCE")]},
        {"run_id": "4217", "tick": 12, "session_id": "new-session", "dropped_messages": [
            {"role": "assistant", "tool_calls": [_call("n1", "domain", domain="new.example")]}, _result("n1", "domain", "NEW RUN EVIDENCE")]},
        {"run_id": "4217", "tick": 13, "dropped_messages": ["written before the session id existed"]},
        {"run_id": "other", "tick": 12, "session_id": "new-session", "dropped_messages": ["another incident"]},
    ]


def test_a_rerun_keeps_only_the_archive_rows_of_its_own_session(monkeypatch):
    """The reviewer's case: rows at tick 5 from the old run and tick 12 from the new one, read at tick 15."""
    monkeypatch.setattr(rb, "guardian_report_load_list_json", lambda name: (copy.deepcopy(_archive_rows()), ""))
    kept = rb.guardian_report_load_archive("4217", 15, True, "new-session")
    assert [row["tick"] for row in kept] == [12]
    inp = _inputs(loop=dict(LOOP, tick=15), archive=kept)
    assert "NEW RUN EVIDENCE" in inp["evidence_text"] and "OLD RUN EVIDENCE" not in inp["evidence_text"]
    assert rb.guardian_report_load_archive("4217", 15, True, "unknown-session") == []
    # a run state saved before the session id existed falls back to the tick rule
    assert [row["tick"] for row in rb.guardian_report_load_archive("4217", 15, True, None)] == [5, 12, 13]


def test_the_step_reads_the_session_id_of_the_run_state(monkeypatch):
    rows = _archive_rows()
    loop = dict(copy.deepcopy(LOOP), tick=15, dropped_count=3, session_id="new-session")
    log = _tenant(monkeypatch, lists={"guardian_settings": {}, "guardian_dropped_transcript_archive": rows},
                  context={"Loop": loop, "ToolCatalog": []}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    sent = log["llm"][0]["messages"][1]["content"]
    assert "NEW RUN EVIDENCE" in sent and "OLD RUN EVIDENCE" not in sent


def test_the_kill_switch_is_read_again_before_every_later_call():
    reads = []

    def halted():
        reads.append(1)
        return len(reads) >= 2          # off before the second call, on before the third

    model = Model(CORE, STORY, CLOSE)
    record = _generate(model, halted=halted)
    assert len(model.calls) == 2 and record["calls"] == 2
    assert record["errors"] == ["close: the kill switch is on, so the remaining calls were not made"]
    assert "entities" in record["report"] and "attack" in record["report"] and "findings" not in record["report"]


def test_a_kill_switch_thrown_before_a_repair_request_stops_it():
    model = Model("no json", CORE)
    record = _generate(model, halted=lambda: True)
    assert len(model.calls) == 1 and record["report"] is None
    assert record["errors"] == ["core: the kill switch is on, so the remaining calls were not made"]


def test_the_first_call_does_not_read_the_kill_switch_again():
    reads = []
    _generate(Model(CORE, STORY, CLOSE), halted=lambda: reads.append(1) or False)
    assert len(reads) == 2


def test_a_budget_the_fixed_text_does_not_fit_makes_no_call_and_says_so(monkeypatch):
    loop = dict(copy.deepcopy(LOOP), model_params={"max_input_tokens": 4096}, conclusion="The host beaconed. " * 300)
    loop["messages"][1] = {"role": "user", "content": "Investigate the beacon in detail. " * 60}
    tools = ["GuardianTool%03d" % i for i in range(150)]
    inp = _inputs(loop=loop, tools=tools)
    assert inp["fits"] is False and inp["fixed_chars"] > inp["budget_chars"] == (4096 - 2048) * 4
    model = Model()
    record = _generate(model, inp=inp)
    assert record["calls"] == 0 and model.calls == [] and record["report"] is None and record["refs"] == {}
    assert len(record["errors"]) == 1 and "does not fit the run's input budget" in record["errors"][0]
    assert "no model call was made" in record["errors"][0]
    log = _tenant(monkeypatch, context={"Loop": loop, "ToolCatalog": [{"function": {"name": n}} for n in tools]}, replies=[])
    rb.guardian_report_run_all()
    assert log["llm"] == [] and log["context"][0][1]["report"] is None and "input budget" in log["context"][0][1]["errors"][0]
    audit = [a for c, a in log["execute"] if c == "GuardianAuditWrite"]
    assert len(audit) == 1 and audit[0]["status"] == "error"


def test_the_shipped_budget_fits_the_fixed_text():
    assert _inputs()["fits"] is True


# --- ATT&CK validation -------------------------------------------------------------------------------------------------

def _step(tech, name="", tactic="Execution", **extra):
    return dict({"tactic": tactic, "tech": tech, "name": name, "time": "", "evidence": "", "ents": [], "ref": ["t1"]}, **extra)


def _fix(report):
    corrections = rb.guardian_report_validate_attack(report)
    return report, corrections


def test_the_table_comes_from_mitre_and_is_consistent():
    assert rb.GUARDIAN_ATTACK_VERSION and len(rb.GUARDIAN_ATTACK_TECHNIQUES) > 600
    assert rb.GUARDIAN_ATTACK_TECHNIQUES["T1059.001"] == "PowerShell"
    assert rb.GUARDIAN_ATTACK_TECHNIQUES["T1566.002"] == "Spearphishing Link"
    assert rb.GUARDIAN_ATTACK_TECHNIQUES["T1567.002"] == "Exfiltration to Cloud Storage"
    assert rb.GUARDIAN_ATTACK_RETIRED["T1086"] == ("T1059.001", "PowerShell")
    assert rb.GUARDIAN_ATTACK_RETIRED["T1064"][0] == ""  # deprecated, nothing replaced it
    assert not set(rb.GUARDIAN_ATTACK_TECHNIQUES) & set(rb.GUARDIAN_ATTACK_RETIRED)
    assert all(not replacement or replacement in rb.GUARDIAN_ATTACK_TECHNIQUES for replacement, _ in rb.GUARDIAN_ATTACK_RETIRED.values())
    assert all(rb.re.match(rb.GUARDIAN_TECHNIQUE_PATTERN_STR, attack_id) for attack_id in list(rb.GUARDIAN_ATTACK_TECHNIQUES) + list(rb.GUARDIAN_ATTACK_RETIRED))


def test_a_valid_id_with_a_matching_name_is_kept_with_the_official_name():
    report, corrections = _fix({"attack": [_step("T1110", "brute force", "Credential Access"), _step("T1071.001", "Web protocols"),
                                           _step("T1078", "VALID ACCOUNTS")]})
    assert [(s["tech"], s["name"]) for s in report["attack"]] == [("T1110", "Brute Force"), ("T1071.001", "Web Protocols"),
                                                                   ("T1078", "Valid Accounts")]
    assert corrections == []


def test_the_long_form_of_a_sub_technique_name_matches():
    report, corrections = _fix({"attack": [_step("T1059.001", "Command and Scripting Interpreter: PowerShell")]})
    assert (report["attack"][0]["tech"], report["attack"][0]["name"], corrections) == ("T1059.001", "PowerShell", [])


def test_a_revoked_id_is_replaced_by_its_replacement():
    report, corrections = _fix({"attack": [_step("T1086", "PowerShell")]})
    assert (report["attack"][0]["tech"], report["attack"][0]["name"]) == ("T1059.001", "PowerShell")
    assert corrections == [{"given": "T1086", "used": "T1059.001", "reason": "revoked"}]


def test_a_revoked_id_with_the_old_name_gets_the_name_of_its_replacement():
    old_tech = next(i for i, (new, name) in rb.GUARDIAN_ATTACK_RETIRED.items()
                    if new and name != rb.GUARDIAN_ATTACK_TECHNIQUES[new] and rb.guardian_attack_name_key(name) not in rb.GUARDIAN_ATTACK_NAME_INDEX)
    new_tech, old_name = rb.GUARDIAN_ATTACK_RETIRED[old_tech]
    report, corrections = _fix({"attack": [_step(old_tech, old_name)]})
    assert (report["attack"][0]["tech"], report["attack"][0]["name"]) == (new_tech, rb.GUARDIAN_ATTACK_TECHNIQUES[new_tech])
    assert corrections == [{"given": old_tech, "used": new_tech, "reason": "revoked"}]


def test_when_the_id_and_the_name_disagree_the_name_wins():
    report, corrections = _fix({"attack": [_step("T1566.001", "Spearphishing Link", "Initial Access")]})
    assert (report["attack"][0]["tech"], report["attack"][0]["name"]) == ("T1566.002", "Spearphishing Link")
    assert corrections == [{"given": "T1566.001", "used": "T1566.002", "reason": "name_overrides_id"}]


def test_the_name_wins_over_a_parent_technique_id_too():
    report, corrections = _fix({"attack": [_step("T1059", "PowerShell")]})
    assert report["attack"][0]["tech"] == "T1059.001" and corrections[0]["reason"] == "name_overrides_id"


def test_a_sub_technique_under_the_technique_the_name_gives_is_left_alone():
    report, corrections = _fix({"attack": [_step("T1059.001", "Command and Scripting Interpreter")]})
    assert (report["attack"][0]["tech"], report["attack"][0]["name"], corrections) == ("T1059.001", "Command and Scripting Interpreter", [])


def test_a_name_several_techniques_carry_is_told_apart_by_the_parent_then_the_tactic():
    assert set(rb.GUARDIAN_ATTACK_NAME_INDEX["spearphishing link"]) == {"T1566.002", "T1598.003"}
    by_tactic, _ = _fix({"attack": [_step("T1190", "Spearphishing Link", "Initial Access")]})
    assert by_tactic["attack"][0]["tech"] == "T1566.002"
    by_reconnaissance, _ = _fix({"attack": [_step("T1190", "Spearphishing Link", "Reconnaissance")]})
    assert by_reconnaissance["attack"][0]["tech"] == "T1598.003"
    ambiguous, corrections = _fix({"attack": [_step("T1190", "Spearphishing Link", "Collection")]})
    assert ambiguous["attack"][0]["tech"] == "T1190" and corrections == []


def test_an_id_with_a_name_that_matches_nothing_is_left_alone():
    report, corrections = _fix({"attack": [_step("T1020", "Automated Exfiltration", "Exfiltration"),
                                           _step("T1110", "Password guessing against the VPN", "Credential Access")]})
    assert [(s["tech"], s["name"]) for s in report["attack"]] == [("T1020", "Automated Exfiltration"),
                                                                   ("T1110", "Password guessing against the VPN")]
    assert corrections == []


def test_an_unknown_id_takes_the_id_of_a_matching_name_or_loses_the_id_and_keeps_the_text():
    report, corrections = _fix({"attack": [_step("T9999", "Brute Force"), _step("T9999.001", "Something the model made up", evidence="kept")]})
    assert [(s["tech"], s["name"]) for s in report["attack"]] == [("T1110", "Brute Force"), ("", "Something the model made up")]
    assert report["attack"][1]["evidence"] == "kept"
    assert corrections == [{"given": "T9999", "used": "T1110", "reason": "unknown_id_name_match"},
                           {"given": "T9999.001", "used": "", "reason": "unknown_id_removed"}]


def test_a_retired_id_with_no_replacement_is_treated_like_an_unknown_one():
    report, corrections = _fix({"attack": [_step("T1064", "Scripting"), _step("T1064", "PowerShell")]})
    assert [(s["tech"], s["name"]) for s in report["attack"]] == [("", "Scripting"), ("T1059.001", "PowerShell")]
    assert corrections == [{"given": "T1064", "used": "", "reason": "retired_id_removed"},
                           {"given": "T1064", "used": "T1059.001", "reason": "retired_id_name_match"}]


def test_a_step_left_with_nothing_is_dropped():
    report, corrections = _fix({"attack": [_step("T9999", "")]})
    assert report["attack"] == [] and corrections == [{"given": "T9999", "used": "", "reason": "unknown_id_removed"}]


def test_the_timeline_and_the_tree_follow_the_attack_chain_then_the_table():
    report, corrections = _fix({
        "attack": [_step("T1566.001", "Spearphishing Link", "Initial Access"), _step("T1086", "PowerShell")],
        "timeline": [{"t": "", "event": "link clicked", "tech": "T1566.001"}, {"t": "", "event": "ran", "tech": "T1086"},
                     {"t": "", "event": "other", "tech": "T9999"}, {"t": "", "event": "fine", "tech": "T1110"}],
        "tree": [{"id": "n1", "name": "powershell.exe", "tech": "T1086"}, {"id": "n2", "name": "x", "tech": "T1064"}]})
    assert [e["tech"] for e in report["timeline"]] == ["T1566.002", "T1059.001", "", "T1110"]
    assert [n["tech"] for n in report["tree"]] == ["T1059.001", ""]
    assert {"given": "T9999", "used": "", "reason": "unknown_id_removed"} in corrections
    assert corrections.count({"given": "T1086", "used": "T1059.001", "reason": "revoked"}) == 1  # each change once


def test_an_id_the_attack_chain_keeps_is_not_remapped_elsewhere():
    report, _ = _fix({"attack": [_step("T1566.001", "Spearphishing Attachment", "Initial Access"),
                                 _step("T1566.001", "Spearphishing Link", "Initial Access")],
                      "timeline": [{"t": "", "event": "mail opened", "tech": "T1566.001"}]})
    assert [s["tech"] for s in report["attack"]] == ["T1566.001", "T1566.002"]
    assert report["timeline"][0]["tech"] == "T1566.001"


def test_text_gets_a_replaced_id_in_place_and_nothing_else_changes():
    report, corrections = _fix({
        "headline": "T1086 seen",
        "attack": [_step("T1566.001", "Spearphishing Link", "Initial Access", evidence="Link T1566.001 and parent T1566")],
        "findings": [{"text": "Technique identified: T1566.001 (phishing with malicious link).", "ref": ["t1"]},
                     {"text": "T1566.0012 is not an id, T15660 neither, T9999 is unknown", "ref": []}],
        "actions": [{"action": "Hunt for T1086"}], "gaps": ["No data for T1064 or T1110"]})
    assert report["headline"] == "T1059.001 seen"
    assert report["attack"][0]["evidence"] == "Link T1566.002 and parent T1566"
    assert report["findings"][0]["text"] == "Technique identified: T1566.002 (phishing with malicious link)."
    assert report["findings"][1]["text"] == "T1566.0012 is not an id, T15660 neither, T9999 is unknown"
    assert report["actions"][0]["action"] == "Hunt for T1059.001"
    assert report["gaps"] == ["No data for T1064 or T1110"]  # retired with no replacement: left alone in text
    assert {"given": "T1086", "used": "T1059.001", "reason": "revoked"} in corrections


def test_a_tech_value_that_is_not_an_id_is_checked_by_its_name():
    step = {"tactic": "Execution", "name": "PowerShell", "evidence": "", "ents": [], "ref": [], **rb.guardian_report_tech_fields("1059.001")}
    assert step["tech"] == "" and step["tech_given"] == "1059.001"
    report, corrections = _fix({"attack": [step]})
    assert (report["attack"][0]["tech"], "tech_given" in report["attack"][0]) == ("T1059.001", False)
    assert corrections == [{"given": "1059.001", "used": "T1059.001", "reason": "unknown_id_name_match"}]


def test_a_report_without_technique_ids_is_not_touched():
    report = {"headline": "x", "attack": [], "timeline": [{"t": "", "event": "e", "tech": ""}], "gaps": ["g"]}
    assert _fix(copy.deepcopy(report)) == (report, [])


def test_generate_validates_the_model_reply_and_records_every_change():
    story = dict(STORY, attack=[dict(STORY["attack"][0], tech="T1086", name="PowerShell"),
                                dict(STORY["attack"][0], tech="T1566.001", name="Spearphishing Link", tactic="Initial Access")],
                 timeline=[dict(STORY["timeline"][0], tech="T1086")])
    close = dict(CLOSE, findings=[{"text": "Phishing link (T1566.001)", "ref": ["t2"]}])
    record = _generate(Model(CORE, story, close))
    report = record["report"]
    assert [(s["tech"], s["name"]) for s in report["attack"]] == [("T1059.001", "PowerShell"), ("T1566.002", "Spearphishing Link")]
    assert report["timeline"][0]["tech"] == "T1059.001" and report["findings"][0]["text"] == "Phishing link (T1566.002)"
    assert record["attack_corrections"] == [{"given": "T1086", "used": "T1059.001", "reason": "revoked"},
                                            {"given": "T1566.001", "used": "T1566.002", "reason": "name_overrides_id"}]
    assert "tech_given" not in json.dumps(report)


def test_a_failing_attack_check_does_not_cost_the_report(monkeypatch):
    def boom(report):
        raise RuntimeError("table broke")

    monkeypatch.setattr(rb, "guardian_report_validate_attack", boom)
    story = dict(STORY, attack=[dict(STORY["attack"][0], tech="1059.001")])
    record = _generate(Model(CORE, story, CLOSE))
    assert record["report"] and record["attack_corrections"] == []
    assert any("ATT&CK check failed" in error for error in record["errors"])
    assert "tech_given" not in json.dumps(record["report"])


def test_the_corrections_are_in_the_war_room_note_and_the_audit_row(monkeypatch):
    story = dict(STORY, attack=[dict(STORY["attack"][0], tech="T1086", name="PowerShell")])
    log = _tenant(monkeypatch, context={"Loop": LOOP, "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]},
                  replies=[CORE, story, CLOSE])
    rb.guardian_report_run_all()
    record = log["context"][0][1]
    assert record["attack_corrections"] == [{"given": "T1086", "used": "T1059.001", "reason": "revoked"}]
    note = rb.guardian_report_readable(record, rb.guardian_report_summary(record))
    assert "ATT&CK corrections" in note and "T1086" in note and "T1059.001" in note and "revoked" in note
    audit = [a for c, a in log["execute"] if c == "GuardianAuditWrite"][0]
    assert json.loads(audit["detail"])["attack_corrections"] == 1


def test_a_report_with_no_corrections_has_no_corrections_table():
    record = _generate(Model(CORE, STORY, CLOSE))
    assert record["attack_corrections"] == []
    assert "ATT&CK corrections" not in rb.guardian_report_readable(record, rb.guardian_report_summary(record))


# --- the timeline from the alert's own times ---------------------------------------------------------------------------

ALERT = {"id": "4217", "name": "Beacon", "created": "2026-10-27T21:40:05.123456789Z", "occurred": "2026-10-27T21:38:00+00:00",
         "CustomFields": {"emailsenttime": "2026-10-27T21:20:00Z", "port": "8443", "subject": "Invoice 2026-10-27",
                          "alerttime": "2026-10-27T21:35:00Z", "slaexpiry": "2026-10-27T22:00:00Z", "dbotmirrorlasttime": "1793136200",
                          "guardianlastrun": "2026-10-27T21:41:00Z", "tcpport": 4433}}


def _empty_story():
    return dict(STORY, timeline=[])


def test_an_empty_timeline_is_seeded_from_the_alert_and_marked():
    record = _generate(Model(CORE, _empty_story(), CLOSE), inp=_inputs(incident=dict(INCIDENT, **ALERT)))
    timeline = record["report"]["timeline"]
    assert [e["t"] for e in timeline] == ["2026-10-27T21:20:00Z", "2026-10-27T21:35:00Z", "2026-10-27T21:38:00Z", "2026-10-27T21:40:05Z"]
    assert [e["event"] for e in timeline] == [
        "Alert field emailsenttime (taken from the alert)", "Alert field alerttime (taken from the alert)",
        "Alert occurred (taken from the alert)", "Issue created (taken from the alert)"]
    assert all(e["src"] == "alert" and e["ref"] == [] and e["ents"] == [] and e["tech"] == "" for e in timeline)
    assert record["timeline_from_alert"] == 4


def test_a_timeline_the_model_returned_is_never_replaced():
    record = _generate(Model(CORE, STORY, CLOSE), inp=_inputs(incident=dict(INCIDENT, **ALERT)))
    assert [e["event"] for e in record["report"]["timeline"]] == ["powershell.exe started"] and record["timeline_from_alert"] == 0


def test_a_missing_timeline_is_seeded_too_but_only_when_a_report_exists():
    record = _generate(Model(CORE, "no json", "still none"), inp=_inputs(incident=dict(INCIDENT, **ALERT)))
    assert [e["src"] for e in record["report"]["timeline"]] == ["alert"] * 4
    nothing = _generate(Model("no json", "none", "none"), inp=_inputs(incident=dict(INCIDENT, **ALERT)))
    assert nothing["report"] is None and nothing["timeline_from_alert"] == 0


def test_no_time_is_invented():
    incident = dict(INCIDENT, created="0001-01-01T00:00:00Z", occurred="2026-10-27", CustomFields={
        "alerttime": "2026-10-27 21:35:00",          # no zone
        "alerttime2": "2026-10-27",                   # a date only
        "alerttime3": "8443",                         # a port
        "alerttime4": "12345678901",                  # eleven digits
        "alerttime5": True, "alerttime6": None})
    assert rb.guardian_report_alert_times(incident) == []
    record = _generate(Model(CORE, _empty_story(), CLOSE), inp=_inputs(incident=incident))
    assert record["report"]["timeline"] == [] and record["timeline_from_alert"] == 0


def test_epoch_times_need_ten_or_thirteen_digits_and_a_nearby_created_time():
    incident = {"created": "2026-10-27T21:40:05Z", "CustomFields": {
        "firstseen": "1793136200",                    # seconds, 2026-10-27T21:23:20Z
        "lastseen": 1793136300000,                    # milliseconds, 2026-10-27T21:25:00Z
        "starttime": "1500000000",                    # years earlier
        "endtime": "1900000000"}}                     # years later
    assert [row["t"] for row in rb.guardian_report_alert_times(incident)] == [
        "2026-10-27T21:23:20Z", "2026-10-27T21:25:00Z", "2026-10-27T21:40:05Z"]


def test_fields_about_the_record_and_names_that_are_not_times_are_skipped():
    incident = {"created": "2026-10-27T21:40:05Z", "CustomFields": {
        "slabreach": "2026-10-27T21:00:00Z", "duedate": "2026-10-27T21:01:00Z", "modified": "2026-10-27T21:02:00Z",
        "closetime": "2026-10-27T21:03:00Z", "retentionexpiry": "2026-10-27T21:04:00Z", "guardiantime": "2026-10-27T21:05:00Z",
        "owner": "2026-10-27T21:06:00Z", "firstseen": "2026-10-27T21:07:00Z"}}
    assert [row["event"] for row in rb.guardian_report_alert_times(incident)] == [
        "Alert field firstseen (taken from the alert)", "Issue created (taken from the alert)"]


def test_a_field_far_from_the_creation_time_is_not_an_alert_time():
    incident = {"created": "2026-10-27T21:40:05Z", "CustomFields": {
        "firstseen": "2026-08-01T00:00:00Z", "lastseen": "2026-10-29T21:40:05Z", "detected": "2026-10-20T00:00:00Z"}}
    assert [row["t"] for row in rb.guardian_report_alert_times(incident)] == ["2026-10-20T00:00:00Z", "2026-10-27T21:40:05Z"]


def test_times_in_the_evidence_packet_count_too_and_each_time_is_listed_once():
    packet = {"items": [
        {"name": "issue_fields", "ok": True, "data": {"name": "x", "alertstart": "2026-10-27T21:30:00Z", "details": "2026-10-27T21:00:00Z"}},
        {"name": "issue_status", "ok": True, "data": {"reply": {"DATA": [
            {"detection_timestamp": 1793136600000, "insert_time": "2026-10-27T21:38:00Z", "modification_time": "2026-10-27T21:39:00Z",
             "alert_id": "8443", "nested": {"first_seen_time": "2026-10-27T21:36:00+00:00"}}]}}},
        {"name": "prior_rules", "ok": True, "data": {"detected": "2026-10-27T21:10:00Z"}}]}
    incident = {"created": "2026-10-27T21:40:05Z", "occurred": "2026-10-27T21:38:00Z"}
    found = rb.guardian_report_alert_times(incident, packet)
    assert [row["t"] for row in found] == sorted({row["t"] for row in found}) and len(found) == len({row["t"] for row in found})
    times = {row["t"] for row in found}
    assert {"2026-10-27T21:30:00Z", "2026-10-27T21:36:00Z", "2026-10-27T21:38:00Z", "2026-10-27T21:40:05Z"} <= times
    assert "2026-10-27T21:10:00Z" not in times and "2026-10-27T21:39:00Z" not in times  # another item; a modification time
    assert "2026-10-27T21:00:00Z" not in times  # `details` is not a time field


def test_a_time_with_an_offset_is_converted_to_utc():
    assert rb.guardian_report_strict_time("2026-10-27T23:38:00+02:00") == rb.guardian_report_strict_time("2026-10-27T21:38:00Z")
    assert rb.guardian_report_strict_time("2026-10-27T21:38:00") is None


def test_run_all_reads_the_evidence_packet_for_the_alert_times(monkeypatch):
    packet = {"items": [{"name": "issue_fields", "ok": True, "data": {"detectiontime": "2026-10-27T21:37:00Z"}}]}
    incident = dict(INCIDENT, created="2026-10-27T21:40:05Z")
    log = _tenant(monkeypatch, incident=incident, context={"Loop": LOOP, "Evidence": packet,
                                                           "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]},
                  replies=[CORE, _empty_story(), CLOSE])
    rb.guardian_report_run_all()
    timeline = log["context"][0][1]["report"]["timeline"]
    assert [e["t"] for e in timeline] == ["2026-10-27T21:37:00Z", "2026-10-27T21:40:05Z"] and timeline[0]["src"] == "alert"


# --- ATT&CK v20 tactics, alert-sourced rows, the verdict's own technique lists ------------------------------------------

def test_the_tactic_list_follows_attack_v20_and_the_old_defense_evasion_lands_on_stealth():
    assert len(rb.GUARDIAN_REPORT_TACTICS) == 15 and rb.GUARDIAN_REPORT_TACTICS[6:8] == ("Stealth", "Defense Impairment")
    for name in ("Defense Evasion", "defense-evasion", "TA0005", "stealth", "Stealth"):
        assert rb.guardian_report_tactic(name) == "Stealth", name
    assert rb.guardian_report_tactic("Defense Impairment") == "Defense Impairment" and rb.guardian_report_tactic("TA0112") == "Defense Impairment"
    assert rb.guardian_report_tactic("credential-access") == "Credential Access" and rb.guardian_report_tactic("Impact") == "Impact"


def test_the_shared_name_tie_break_knows_the_stealth_tactic():
    assert any("stealth" in tactics for tactics in rb.GUARDIAN_ATTACK_SHARED_TACTICS.values())


def test_a_timeline_event_from_the_alert_is_not_counted_unverified():
    report = {"timeline": [{"t": "x", "event": "a", "src": "alert", "ref": []}, {"t": "x", "event": "b", "src": "EDR", "ref": []},
                           {"t": "x", "event": "c", "src": "EDR", "ref": ["t1"]}], "findings": [{"text": "f", "ref": []}]}
    assert rb.guardian_report_unverified(report) == 2


def test_a_model_cannot_claim_the_alert_as_the_source_of_an_event():
    story = dict(STORY, timeline=[{"t": "2026-10-27T21:31:00Z", "event": "claimed", "src": "Alert", "ents": [], "ref": []}])
    record = _generate(Model(CORE, story, CLOSE))
    assert record["report"]["timeline"][0]["src"] == ""
    assert rb.guardian_report_unverified(record["report"]) >= 1


def test_the_seeded_timeline_is_counted_verified():
    record = _generate(Model(CORE, _empty_story(), CLOSE), inp=_inputs(incident=dict(INCIDENT, **ALERT)))
    assert record["timeline_from_alert"] == 4 and rb.guardian_report_unverified(record["report"]) == 0
    assert all(e["src"] == "alert" for e in record["report"]["timeline"])
    unverified_timeline = [e for e in record["report"]["timeline"] if not e["ref"] and e["src"] != "alert"]
    assert unverified_timeline == []


def test_verdict_technique_lists_get_the_same_corrections():
    used, corrections = rb.guardian_report_fix_technique_list(["T1086", "T1110", "T9999", "T1064"], {})
    assert used == ["T1059", "T1110"]
    assert corrections == [{"given": "T1086", "used": "T1059", "reason": "revoked"},
                           {"given": "T9999", "used": "", "reason": "unknown_id_removed"},
                           {"given": "T1064", "used": "", "reason": "retired_id_removed"}]


def test_a_valid_verdict_list_is_left_exactly_as_written():
    assert rb.guardian_report_fix_technique_list(["T1110", "T1059.001"], {}) == (["T1059.001", "T1110"], [])
    assert rb.guardian_report_fix_technique_list("T1110, t1078", {}) == (["T1078", "T1110"], [])
    assert rb.guardian_report_fix_technique_list(None, {}) == ([], [])


def test_the_verdict_follows_the_attack_chains_corrections():
    follow = rb.guardian_report_follow_map([{"given": "T9999", "used": "T1110", "reason": "unknown_id_name_match"},
                                            {"given": "T9998", "used": "", "reason": "unknown_id_removed"}])
    assert follow == {"T9999": ("T1110", "unknown_id_name_match")}
    assert rb.guardian_report_fix_technique_list(["T9999"], follow) == (["T1110"], [{"given": "T9999", "used": "T1110", "reason": "unknown_id_name_match"}])


def test_fix_verdict_techniques_reports_only_the_lists_that_change():
    loop = {"verdict": {"verdict": "Suspicious", "techniques": ["T1086"]}}
    incident = {"CustomFields": {"guardianattacktechniques": ["T1086", "T1110"]}}
    corrections = [{"given": "T1086", "used": "T1059.001", "reason": "revoked"}]
    change = rb.guardian_report_fix_verdict_techniques(loop, incident, corrections)
    assert change == {"loop": {"given": ["T1086"], "used": ["T1059"]}, "field": {"given": ["T1086", "T1110"], "used": ["T1059", "T1110"]}}
    assert {"given": "T1086", "used": "T1059", "reason": "revoked"} in corrections
    assert rb.guardian_report_fix_verdict_techniques({"verdict": {"techniques": ["T1110"]}}, {}, []) == {}


def _tenant_with_verdict(monkeypatch, loop_techniques, field_techniques, fields_enabled=True, replies=None):
    loop = dict(copy.deepcopy(LOOP), verdict={"verdict": "Suspicious", "confidence": 65, "techniques": loop_techniques})
    if not fields_enabled:
        loop["incident_fields_enabled"] = False
    incident = dict(INCIDENT, CustomFields=dict(INCIDENT["CustomFields"], guardianattacktechniques=field_techniques))
    log = _tenant(monkeypatch, incident=incident, context={"Loop": loop, "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]},
                  replies=replies or [CORE, STORY, CLOSE])
    writes = []
    monkeypatch.setattr(rb, "guardian_set_incident_fields", lambda incident_id, fields, details=None: writes.append((incident_id, fields)) or {"ok": True})
    return log, writes


def test_run_all_corrects_the_verdict_in_the_run_state_and_the_issue_field(monkeypatch):
    log, writes = _tenant_with_verdict(monkeypatch, ["T1086", "T1110"], ["T1086", "T1110"])
    rb.guardian_report_run_all()
    contexts = dict(log["context"])
    assert contexts["Guardian.Loop.verdict.techniques"] == ["T1059", "T1110"]
    assert writes == [("4217", {"guardianattacktechniques": ["T1059", "T1110"]})]
    record = contexts["Guardian.Report"]
    assert record["verdict_techniques"]["loop"] == {"given": ["T1086", "T1110"], "used": ["T1059", "T1110"], "status": "written"}
    assert record["verdict_techniques"]["field"]["status"] == "written"
    assert {"given": "T1086", "used": "T1059", "reason": "revoked"} in record["attack_corrections"]
    note = rb.guardian_report_readable(record, rb.guardian_report_summary(record))
    assert "Corrected the verdict in the run state: T1086, T1110 -> T1059, T1110 (written)" in note
    assert "Corrected the issue's ATT&CK techniques field" in note


def test_run_all_leaves_a_clean_verdict_alone(monkeypatch):
    log, writes = _tenant_with_verdict(monkeypatch, ["T1071"], ["T1071"])
    rb.guardian_report_run_all()
    assert writes == [] and "Guardian.Loop.verdict.techniques" not in dict(log["context"])
    assert dict(log["context"])["Guardian.Report"]["verdict_techniques"] == {}


def test_run_all_does_not_write_the_field_when_field_writes_are_off(monkeypatch):
    log, writes = _tenant_with_verdict(monkeypatch, ["T1086"], ["T1086"], fields_enabled=False)
    rb.guardian_report_run_all()
    record = dict(log["context"])["Guardian.Report"]
    assert writes == [] and record["verdict_techniques"]["field"]["status"].startswith("skipped")
    assert record["verdict_techniques"]["loop"]["status"] == "written"


def test_a_failed_field_write_is_recorded_and_does_not_stop_the_step(monkeypatch):
    log, writes = _tenant_with_verdict(monkeypatch, ["T1086"], ["T1086"])
    monkeypatch.setattr(rb, "guardian_set_incident_fields", lambda *a, **k: {"ok": False, "error": "version conflict api_key=" + FAKE_KEY})
    rb.guardian_report_run_all()
    status = dict(log["context"])["Guardian.Report"]["verdict_techniques"]["field"]["status"]
    assert status.startswith("failed: version conflict") and FAKE_KEY not in status


# --- the Cortex platform's own shapes ---------------------------------------------------------------------------------

def test_a_platform_severity_label_is_read_as_a_severity_name():
    for label, name in (("SEV_040_HIGH", "high"), ("SEV_050_CRITICAL", "critical"), ("SEV_030_MEDIUM", "medium"),
                        ("SEV_020_LOW", "low"), ("SEV_010_INFO", "informational"), ("SEV_000_UNKNOWN", "")):
        assert rb.guardian_report_severity_name(label) == name, label
    assert rb.guardian_report_severity_name(3) == "high" and rb.guardian_report_severity_name("Low") == "low"


def test_the_model_call_sends_its_messages_as_a_b64_argument(monkeypatch):
    sent = []

    def execute(command, args, using=None):
        sent.append((command, args))
        completion = {"model": "m", "usage": {}, "choices": [{"message": {"content": "{}"}}]}
        return {"ok": True, "data": [{"Type": 1, "Contents": completion}], "error": None}

    monkeypatch.setattr(rb, "guardian_execute", execute)
    messages = [{"role": "user", "content": "tool result with a \\ backslash and \"quotes\""}]
    rb.guardian_report_call_llm(messages)
    args = sent[0][1]
    assert args["messages"].startswith("b64:") and rb.guardian_arg_decode(args["messages"]) == messages and args["tool_choice"] == "none"
    assert "tools" not in args and "response_format" not in args


def test_the_user_message_and_the_war_room_note_speak_of_issues():
    inp = _inputs()
    assert rb.guardian_report_user_message(inp, "", None).startswith("ISSUE: ")


# --- the report as one War Room note (tenants without the report page) -----------------------------------------------

def _full_record():
    story = dict(STORY, attack=[dict(STORY["attack"][0], tech="T1086", name="PowerShell", evidence="Beacon every 60 s")])
    return _generate(Model(CORE, story, CLOSE))


def test_the_report_note_has_the_sections_an_analyst_needs_and_no_html():
    note = rb.guardian_report_note(_full_record())
    for part in ("### Guardian report", "**Verdict:**", "#### Key findings", "#### ATT&CK techniques", "#### Timeline",
                 "#### Recommended actions", "#### Gaps"):
        assert part in note, part
    assert "T1059.001 PowerShell" in note and "powershell.exe started" in note and "Block the domain" in note
    assert "(t2 domain)" in note  # the finding says which tool call it rests on
    assert "<" not in note.replace("\\<", "") and "</" not in note


def test_untrusted_text_cannot_make_a_link_an_image_or_a_tag_in_the_note():
    record = _full_record()
    record["report"]["findings"] = [{"text": "see [x](http://example.org/a) ![i](http://example.org/b.png) <b>bold</b> `code` | cell *em*",
                                     "ref": []}]
    note = rb.guardian_report_note(record)
    finding = next(line for line in note.splitlines() if line.startswith("- see"))
    for char in "[]<>`|*!":
        assert char not in finding.replace("\\" + char, ""), char


def test_the_note_is_capped_in_bytes_and_says_so():
    record = _full_record()
    record["report"]["timeline"] = [{"t": "2026-10-27T21:31:00Z", "event": "\u00e9" * 220, "src": "EDR", "ref": []} for _ in range(25)]
    record["report"]["findings"] = [{"text": "\u4e2d" * 300, "ref": []} for _ in range(10)]
    note = rb.guardian_report_note(record)
    assert len(note.encode("utf-8")) <= rb.GUARDIAN_REPORT_NOTE_MAX_BYTES == 20000
    shorter = dict(record, report=dict(record["report"], timeline=record["report"]["timeline"][:2], findings=[], attack=[], actions=[]))
    assert "was cut" not in rb.guardian_report_note(shorter)
    capped = dict(record, report=dict(record["report"], timeline=record["report"]["timeline"] * 20))
    assert capped["report"]["timeline"] and len(rb.guardian_report_note(capped).encode("utf-8")) <= 20000
    assert "was cut" in rb.guardian_report_note(capped)


def test_there_is_no_note_without_a_report():
    assert rb.guardian_report_note({"report": None}) == "" and rb.guardian_report_note(None) == ""
    assert rb.guardian_report_post_note({"report": None}) == "none"


def test_run_all_posts_the_report_as_one_markdown_note_with_the_tag(monkeypatch):
    log = _tenant(monkeypatch, context={"Loop": LOOP, "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    notes = [a for c, a in log["execute"] if c == "addEntries"]
    assert len(notes) == 1
    entry = notes[0]["entries"][0]
    assert entry["ContentsFormat"] == "markdown" and entry["Note"] is True and entry["Tags"] == ["guardian-report"]
    assert "### Guardian report" in entry["Contents"]
    record = dict(log["context"])["Guardian.Report"]
    assert record["war_room_note"] == "posted"
    audit = [a for c, a in log["execute"] if c == "GuardianAuditWrite"][0]
    assert json.loads(audit["detail"])["war_room_note"] == "posted"


def test_run_all_posts_no_note_when_no_report_was_built(monkeypatch):
    log = _tenant(monkeypatch, context={"Loop": LOOP, "ToolCatalog": []}, replies=["no json", "no json", "no json", "no json", "no json", "no json"])
    rb.guardian_report_run_all()
    assert [c for c, a in log["execute"] if c == "addEntries"] == [] and dict(log["context"])["Guardian.Report"]["war_room_note"] == "none"


def test_a_failed_note_does_not_stop_the_step(monkeypatch):
    log = _tenant(monkeypatch, context={"Loop": LOOP, "ToolCatalog": []}, replies=[CORE, STORY, CLOSE])
    original = rb.guardian_execute

    def execute(command, args, using=None):
        if command == "addEntries":
            return {"ok": False, "data": None, "error": "boom api_key=" + FAKE_KEY, "retryable": False, "is_auth_error": False}
        return original(command, args, using)

    monkeypatch.setattr(rb, "guardian_execute", execute)
    rb.guardian_report_run_all()
    status = dict(log["context"])["Guardian.Report"]["war_room_note"]
    assert status.startswith("failed: boom") and FAKE_KEY not in status

# --- links in model and tool text are defanged -------------------------------------------------------------------------------

LINKY = "see http://evil.example.org/a.png and https://x.io/p?q=1 and www.bad.example.net, or mail me@corp.example.com. ftp://h.example.net/x"


def test_defang_makes_urls_www_hosts_and_email_addresses_unclickable():
    out = rb.guardian_report_defang(LINKY)
    assert "hxxp://evil[.]example[.]org/a[.]png" in out and "hxxps://x[.]io/p?q=1" in out
    assert "www[.]bad[.]example[.]net" in out and "me[@]corp[.]example[.]com" in out and "fxp://h[.]example[.]net/x" in out
    for needle in ("http://", "https://", "ftp://", "www.", "@corp", "evil.example"):
        assert needle not in out, needle


def test_defang_leaves_plain_names_alone_and_is_idempotent():
    plain = "powershell.exe ran T1059.001 from C:\\Users\\jdoe\\invoice.docm on WS-0142 at 203.0.113.50"
    assert rb.guardian_report_defang(plain) == plain
    once = rb.guardian_report_defang(LINKY)
    assert rb.guardian_report_defang(once) == once
    assert rb.guardian_report_defang(None) == ""


def test_war_room_output_of_the_step_defangs_error_text_and_ids():
    record = {"calls": 1, "seconds": 1.0, "report": None, "errors": ["core: model call failed: GET https://api.example.net/v1 returned 500"]}
    text = rb.guardian_report_readable(record, {"entities": 0, "techniques": 0, "unverified": 0})
    assert "https://" not in text and "hxxps://api[.]example[.]net/v1" in text
    record = {"calls": 1, "seconds": 1.0, "report": {"x": 1}, "errors": [], "attack_corrections": [{"given": "http://t.example.org", "used": "", "reason": "unknown_id_removed"}],
              "verdict_techniques": {"loop": {"given": ["www.t.example.org"], "used": [], "status": "written"}}}
    text = rb.guardian_report_readable(record, {"entities": 0, "techniques": 0, "unverified": 0})
    assert "http://" not in text and "www." not in text


def test_the_report_note_defangs_links_in_tool_and_model_text():
    record = _full_record()
    record["report"]["headline"] = "Beacon to " + LINKY
    record["report"]["findings"] = [{"text": LINKY, "ref": []}]
    record["report"]["timeline"] = [{"t": "2026-10-27T21:31:00Z", "event": LINKY, "src": "www.src.example.org", "ref": []}]
    record["report"]["gaps"] = [LINKY]
    record["report"]["attack"] = [{"tech": "T1071.001", "name": "Web Protocols", "tactic": "Command and Control", "evidence": LINKY}]
    record["report"]["actions"] = [{"p": 1, "action": LINKY, "owner": "analyst", "approval": True, "cmd": "domain url=http://evil.example.org"}]
    note = rb.guardian_report_note(record)
    for needle in ("http://", "https://", "ftp://", "www.", "@corp", "evil.example", "bad.example"):
        assert needle not in note, needle
    assert "hxxp" in note and "me\\[@\\]corp" in note

def test_a_kill_switch_thrown_during_the_model_calls_stops_the_verdict_write(monkeypatch):
    log, writes = _tenant_with_verdict(monkeypatch, ["T1086"], ["T1086"])
    state = {"calls": 0}

    def switch(name):
        state["calls"] += 1
        return state["calls"] > 3  # off for the early check and the two reads between the group calls; on when the writes come

    monkeypatch.setattr(rb, "guardian_report_kill_switch_on", lambda: switch("x"))
    rb.guardian_report_run_all()
    record = dict(log["context"])["Guardian.Report"]
    assert writes == [] and "Guardian.Loop.verdict.techniques" not in dict(log["context"])
    assert record["verdict_techniques"] == {} and any("kill switch is on" in e for e in record["errors"])

    assert [c for c, a in log["execute"] if c == "addEntries"] == [] and record["war_room_note"] == "none"


def test_the_report_note_is_posted_with_ignore_auto_extract(monkeypatch):
    log = _tenant(monkeypatch, context={"Loop": LOOP, "ToolCatalog": [{"function": {"name": n}} for n in TOOLS]}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    notes = [a for c, a in log["execute"] if c == "addEntries"]
    assert notes[0]["entries"][0]["IgnoreAutoExtract"] is True


def _note_switch(monkeypatch, setting):
    settings = {"report_enabled": True}
    if setting is not None:
        settings["report_note_enabled"] = setting
    log = _tenant(monkeypatch, lists={"guardian_settings": settings}, replies=[CORE, STORY, CLOSE])
    rb.guardian_report_run_all()
    return log, dict(log["context"])["Guardian.Report"]


@pytest.mark.parametrize("setting", [None, True, "true", "yes"])
def test_the_note_is_posted_unless_report_note_enabled_says_otherwise(monkeypatch, setting):
    log, record = _note_switch(monkeypatch, setting)
    assert len([c for c, a in log["execute"] if c == "addEntries"]) == 1 and record["war_room_note"] == "posted"


@pytest.mark.parametrize("setting", [False, "false", "no", "0", "off"])
def test_report_note_enabled_false_skips_the_note_and_nothing_else(monkeypatch, setting):
    log, record = _note_switch(monkeypatch, setting)
    assert [c for c, a in log["execute"] if c == "addEntries"] == [] and record["war_room_note"] == "off"
    assert record["report"] and record["calls"] >= 1  # the report is built and kept as before
    assert json.loads([a for c, a in log["execute"] if c == "GuardianAuditWrite"][0]["detail"])["war_room_note"] == "off"


def test_the_settings_reader_reports_the_note_switch_apart_from_the_report_switch(monkeypatch):
    for data, expected in (({}, (True, True)), ({"report_note_enabled": False}, (True, False)),
                           ({"report_enabled": False, "report_note_enabled": True}, (False, True))):
        monkeypatch.setattr(rb, "guardian_report_load_list_json", lambda name, data=data: (data, ""))
        settings = rb.guardian_report_read_settings()
        assert (settings["enabled"], settings["note_enabled"]) == expected, data
