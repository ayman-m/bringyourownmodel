import json
from pathlib import Path

import GuardianCaseNote as case_note


REPO_ROOT = Path(__file__).resolve().parents[4]


def _shipped_list_text(list_name):
    path = REPO_ROOT / "Packs" / "GuardianXSIAM" / "Lists" / "list-{}.json".format(list_name)
    data = json.loads(path.read_text())["data"]
    try:
        data = json.loads(data)
    except ValueError:
        pass
    return json.dumps(data, sort_keys=True) if isinstance(data, (dict, list)) else data


def _install(monkeypatch, addentries_handler=None):
    calls = []

    def handler(args):
        calls.append(args)
        return [{"Type": 1, "Contents": "Done"}]

    def fake_execute(command, args):
        if command != "addEntries":
            raise AssertionError("unexpected command dispatched: {} {}".format(command, args))
        return (addentries_handler or handler)(args)

    monkeypatch.setattr(case_note.demisto, "executeCommand", fake_execute)
    monkeypatch.setattr(case_note.demisto, "error", lambda msg: None)
    monkeypatch.setattr(case_note.demisto, "info", lambda msg: None)
    return calls


def test_case_note_rejects_blank_content(monkeypatch):
    _install(monkeypatch)

    ok, result = case_note.guardian_case_note_run("  ")

    assert ok is False
    assert "required" in result["error"]


def test_case_note_writes_only_the_fixed_current_incident_shape(monkeypatch):
    calls = _install(monkeypatch)

    ok, result = case_note.guardian_case_note_run("IP reputation returned Bad; escalate to the incident owner.")

    assert ok is True
    assert result["status"] == "documented"
    assert len(calls) == 1
    assert calls[0] == {
        "entries": [
            {
                "Contents": "**Guardian Case Note**\n\nIP reputation returned Bad; escalate to the incident owner.",
                "ContentsFormat": "markdown",
                "Tags": ["guardian-case-note"],
                "Note": True,
                "IgnoreAutoExtract": True,
            }
        ]
    }


def test_case_note_scrubs_scalar_secret_text_before_writing(monkeypatch):
    calls = _install(monkeypatch)

    ok, result = case_note.guardian_case_note_run("The API key is sk-abcdefghijklmnopqrstuvwxyz123456.")

    assert ok is True
    rendered = calls[0]["entries"][0]["Contents"]
    assert "abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "***" in rendered


def test_case_note_keeps_identifiers_but_still_masks_secrets(monkeypatch):
    calls = _install(monkeypatch)

    ok, _ = case_note.guardian_case_note_run(
        "asset 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 "
        "rule 3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b status STATUS_250_RESOLVED_FIXED "
        "key sk-abcdefghijklmnopqrstuvwxyz123456 md5 d41d8cd98f00b204e9800998ecf8427e"
    )

    assert ok is True
    rendered = calls[0]["entries"][0]["Contents"]
    assert "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08" in rendered
    assert "3f2b8c1e-9a4d-4e6f-8b7a-1c2d3e4f5a6b" in rendered
    assert "STATUS_250_RESOLVED_FIXED" in rendered
    assert "abcdefghijklmnopqrstuvwxyz" not in rendered
    assert "d41d8cd98f00b204e9800998ecf8427e" not in rendered


LIMIT = case_note.GUARDIAN_CASE_NOTE_MAX_CONTENT_LEN
SINGLE_PREFIX = len("**Guardian Case Note**\n\n")
PART_PREFIX = len("**Guardian Case Note (part 1 of 2)**\n\n")


def _entries(calls):
    assert len(calls) == 1
    return calls[0]["entries"]


def _bodies(calls):
    return [entry["Contents"].split("\n\n", 1)[1] for entry in _entries(calls)]


def test_content_that_makes_a_note_of_exactly_the_limit_is_one_note(monkeypatch):
    calls = _install(monkeypatch)

    ok, result = case_note.guardian_case_note_run("x" * (LIMIT - SINGLE_PREFIX))

    assert ok is True and result["parts"] == 1 and result["truncated"] is False
    entries = _entries(calls)
    assert len(entries) == 1 and len(entries[0]["Contents"]) == LIMIT
    assert entries[0]["Contents"].startswith("**Guardian Case Note**\n\n")


def test_one_character_more_is_split_into_two_notes_each_within_the_limit(monkeypatch):
    calls = _install(monkeypatch)
    content = "x" * (LIMIT - SINGLE_PREFIX + 1)

    ok, result = case_note.guardian_case_note_run(content)

    assert ok is True and result["parts"] == 2 and result["truncated"] is False
    entries = _entries(calls)
    assert [len(entry["Contents"]) <= LIMIT for entry in entries] == [True, True]
    assert entries[0]["Contents"].startswith("**Guardian Case Note (part 1 of 2)**\n\n")
    assert entries[1]["Contents"].startswith("**Guardian Case Note (part 2 of 2)**\n\n")
    assert "".join(_bodies(calls)) == content
    assert result["content_length"] == len(content)


def test_the_old_limit_of_4000_characters_no_longer_posts_a_note_over_the_limit(monkeypatch):
    calls = _install(monkeypatch)

    ok, result = case_note.guardian_case_note_run("y" * LIMIT)

    assert ok is True and result["parts"] == 2
    assert all(len(entry["Contents"]) <= LIMIT for entry in _entries(calls))


def test_a_blob_without_breaks_is_cut_at_the_part_size_and_loses_nothing(monkeypatch):
    calls = _install(monkeypatch)
    content = "z" * 9000

    ok, result = case_note.guardian_case_note_run(content)

    assert ok is True and result["parts"] == 3
    bodies = _bodies(calls)
    assert len(bodies[0]) == LIMIT - PART_PREFIX and "".join(bodies) == content
    assert all(len(entry["Contents"]) <= LIMIT for entry in _entries(calls))


def test_a_paragraph_break_in_the_last_quarter_of_a_part_is_where_it_is_cut(monkeypatch):
    calls = _install(monkeypatch)
    first, second = "a" * 3000, "b" * 2000

    ok, result = case_note.guardian_case_note_run(first + "\n\n" + second)

    assert ok is True and result["parts"] == 2
    assert _bodies(calls) == [first, second]


def test_a_line_break_is_used_when_there_is_no_paragraph_break_in_the_last_quarter(monkeypatch):
    calls = _install(monkeypatch)
    first, second = "a" * 1000 + "\n\n" + "c" * 2600, "b" * 2000

    ok, _result = case_note.guardian_case_note_run(first + "\n" + second)

    assert ok is True
    assert _bodies(calls) == [first, second]


def test_a_paragraph_break_is_preferred_to_a_later_line_break(monkeypatch):
    calls = _install(monkeypatch)
    first, second = "a" * 3000, "b" * 700 + "\n" + "c" * 2000

    ok, _result = case_note.guardian_case_note_run(first + "\n\n" + second)

    assert ok is True
    assert _bodies(calls)[0] == first


def test_a_break_outside_the_last_quarter_is_ignored(monkeypatch):
    calls = _install(monkeypatch)
    content = "a" * 1000 + "\n\n" + "b" * 6000

    ok, _result = case_note.guardian_case_note_run(content)

    assert ok is True
    assert len(_bodies(calls)[0]) == LIMIT - PART_PREFIX


def test_more_than_four_parts_are_cut_and_the_last_part_says_so(monkeypatch):
    calls = _install(monkeypatch)
    content = "w" * 20000

    ok, result = case_note.guardian_case_note_run(content)

    assert ok is True
    assert result["parts"] == 4 and result["truncated"] is True and result["original_length"] == 20000
    entries = _entries(calls)
    assert len(entries) == 4 and all(len(entry["Contents"]) <= LIMIT for entry in entries)
    assert entries[3]["Contents"].startswith("**Guardian Case Note (part 4 of 4)**")
    kept = result["content_length"]
    assert 3 * (LIMIT - PART_PREFIX) < kept < 4 * (LIMIT - PART_PREFIX) and kept < 20000
    assert entries[3]["Contents"].endswith("Note cut here. The whole note was 20000 characters long.]_")
    assert "cut" not in entries[2]["Contents"]


def test_the_reply_says_how_many_notes_were_posted_and_whether_the_note_was_cut():
    one = case_note.guardian_case_note_reply({"parts": 1, "content_length": 120, "truncated": False, "original_length": 120})
    assert one == "Documented a Guardian case note (120 characters)."
    two = case_note.guardian_case_note_reply({"parts": 2, "content_length": 5000, "truncated": False, "original_length": 5000})
    assert "2 notes" in two and "5000 characters" in two and "cut" not in two
    cut = case_note.guardian_case_note_reply({"parts": 4, "content_length": 15500, "truncated": True, "original_length": 20000})
    assert "4 notes" in cut and "cut after 15500 of 20000 characters" in cut


def test_all_parts_are_posted_in_one_call_with_the_tag_the_note_flag_and_no_auto_extract(monkeypatch):
    calls = _install(monkeypatch)

    ok, _result = case_note.guardian_case_note_run("Host 198.51.100.7 " + "k" * 9000)

    assert ok is True
    for entry in _entries(calls):
        assert entry["Tags"] == ["guardian-case-note"] and entry["Note"] is True
        assert entry["ContentsFormat"] == "markdown" and entry["IgnoreAutoExtract"] is True


def test_secrets_are_scrubbed_before_the_content_is_split(monkeypatch):
    calls = _install(monkeypatch)
    secret = "sk-abcdefghijklmnopqrstuvwxyz123456"

    ok, _result = case_note.guardian_case_note_run("m" * (LIMIT - PART_PREFIX - 10) + " key " + secret + " " + "n" * 500)

    assert ok is True
    assert "abcdefghijklmnopqrstuvwxyz" not in "".join(entry["Contents"] for entry in _entries(calls))


def test_a_failed_write_posts_nothing_and_reports_the_error(monkeypatch):
    _install(monkeypatch, addentries_handler=lambda args: [{"Type": 4, "Contents": "addEntries is down"}])

    ok, result = case_note.guardian_case_note_run("q" * 9000)

    assert ok is False and "failed to post Guardian case note" in result["error"]


def test_shipped_model_surfaces_use_case_note_not_raw_addentries():
    surfaces = (
        "guardian_prompt_head",
        "guardian_prompt_tail",
        "guardian_skill_cortex_case_investigation",
        "guardian_skill_cortex_issue_reference",
        "guardian_skill_cortex_detection_investigation",
        "guardian_skill_cortex_posture_misconfiguration",
        "guardian_skills_index",
    )
    rendered = "\n".join(_shipped_list_text(name) for name in surfaces)

    assert "GuardianCaseNote" in rendered
    assert "addEntries" not in rendered
    assert "positive disconfirming evidence" in rendered
    assert "at least 20 characters" in rendered


def test_case_note_is_in_the_shipped_callable_allowlist():
    assert "GuardianCaseNote" in json.loads(_shipped_list_text("guardian_tool_allowlist"))["commands"]


def test_the_note_is_posted_with_ignore_auto_extract(monkeypatch):
    calls = _install(monkeypatch)

    ok, _result = case_note.guardian_case_note_run("Host 198.51.100.7 contacted 203.0.113.9 over TCP 443.")

    assert ok is True
    assert calls[0]["entries"][0]["IgnoreAutoExtract"] is True
