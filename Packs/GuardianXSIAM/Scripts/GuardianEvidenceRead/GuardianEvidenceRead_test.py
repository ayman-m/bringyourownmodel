import json

import pytest

import GuardianEvidenceRead as reader


ROWS = [{"row": n, "host": "host{:04d}".format(n), "user": "user{:03d}".format(n % 50), "action": "logon" if n % 3 else "logoff",
         "note": "NEEDLE-{}".format(n) if n in (40, 400, 760) else "x" * 40} for n in range(1, 801)]


class WarRoom:
    """The entries of one incident and the files they hold (`tagged` entries carry the guardian-evidence tag), and the session
    state of the incident, whose `evidence_index` names what the session stored."""

    def __init__(self, monkeypatch, tmp_path):
        self.entries = []
        self.index = []
        self.state = {"status": "running", "evidence_index": self.index}
        self.tmp_path = tmp_path
        self.calls = []
        monkeypatch.setattr(reader.demisto, "executeCommand", self.execute)
        monkeypatch.setattr(reader.demisto, "getFilePath", self.path)
        monkeypatch.setattr(reader.demisto, "incident", lambda: {"id": "77"})
        monkeypatch.setattr(reader.demisto, "context", lambda: {"Guardian": {"Loop": self.state}})

    def add(self, name, text, tagged=True, file_id=None, record=None):
        """Add a file entry; ``record`` (an evidence id) also adds the record of the session that names it."""
        entry_id = "{}@77".format(len(self.entries) + 1)
        (self.tmp_path / entry_id).write_bytes(text.encode("utf-8"))
        file_id = file_id or "fid-{}".format(len(self.entries) + 1)
        self.entries.append({"ID": entry_id, "File": name, "FileID": file_id, "Tags": ["guardian-evidence"] if tagged else [], "Type": 3})
        if record:
            self.index.append({"id": record, "file": name, "file_id": file_id})
        return entry_id

    def execute(self, command, args):
        self.calls.append((command, args))
        if command == "getEntries":
            wanted = args["filter"]
            if "tags" in wanted:
                return [e for e in self.entries if set(wanted["tags"]) & set(e["Tags"])]
            return list(self.entries)
        if command == "getList":
            return [{"Type": 4, "Contents": "Item not found (8)"}]
        raise AssertionError("unexpected command " + command)

    def path(self, entry_id):
        return {"name": "x", "path": str(self.tmp_path / entry_id)}


@pytest.fixture
def room(monkeypatch, tmp_path):
    war_room = WarRoom(monkeypatch, tmp_path)
    war_room.add("guardian-evidence-getEntries-call_1.json", json.dumps({"total": len(ROWS), "data": ROWS}, indent=2), record="E1")
    war_room.add("guardian-evidence-history-77-1.json", "line one\nthe answer is 42\n" + "z" * 9000 + "MARK" + "z" * 100 + "\nlast",
                 record="H1")
    return war_room


def read(**args):
    args.setdefault("evidence", "E1")
    return reader.guardian_evidence_read(args)


def test_info_gives_the_size_the_shape_and_the_lists_of_rows(room):
    answer = read()
    assert answer["json"] is True and answer["lines"] > 800 and answer["bytes"] > 50000
    assert "data: 800 rows (row, host, user, action, note)" in answer["shape"]
    assert answer["row_lists"] == [{"path": "data", "rows": 800}] and "mode=rows" in answer["how"]


def test_search_finds_every_match_with_its_line_and_pages_through_them(room):
    first = read(mode="search", pattern="needle", max_matches="2", context_lines="1")
    assert first["matches"] == "1 to 2 of 3" and [m["match"] for m in first["found"]] == [1, 2]
    assert "NEEDLE-40" in first["found"][0]["text"] and ">" in first["found"][0]["text"]
    assert first["next"] == "evidence=E1 mode=search start_match=3 max_matches=2 pattern=needle"
    last = read(mode="search", pattern="needle", start_match="3")
    assert last["matches"] == "3 to 3 of 3" and "NEEDLE-760" in last["found"][0]["text"] and "next" not in last


def test_a_regular_expression_search_and_its_guards(room):
    assert read(mode="search", pattern=r'NEEDLE-\d{3}"', regex="true")["matches"].endswith("of 2")
    with pytest.raises(reader.GuardianEvidenceReadError, match="does not compile"):
        read(mode="search", pattern="(unclosed", regex="true")
    with pytest.raises(reader.GuardianEvidenceReadError, match="nests a repeat"):
        read(mode="search", pattern="(a+)+b", regex="true")
    with pytest.raises(reader.GuardianEvidenceReadError, match="pattern"):
        read(mode="search")


def test_range_reads_lines_and_says_where_the_next_part_starts(room):
    answer = read(mode="range", start_line="10", line_count="5")
    assert answer["lines"].startswith("10 to 14 of ") and answer["text"].splitlines()[0].startswith("10: ")
    assert answer["next"] == "evidence=E1 mode=range start_line=15 line_count=5"


def test_tail_reads_the_last_lines(room):
    answer = read(mode="tail", line_count="3")
    total = int(answer["lines"].split(" of ")[1])
    assert answer["lines"] == "{} to {} of {}".format(total - 2, total, total) and answer["text"].endswith("}")


def test_rows_filters_projects_and_counts(room):
    answer = read(mode="rows", where="action=logoff,user~04", fields="host,user", row_count="2")
    assert answer["path"] == "data" and answer["rows"].startswith("1 to 2 of ") and "(800 rows in all)" in answer["rows"]
    assert set(answer["found"][0]) == {"row", "host", "user"} and answer["found"][0]["user"].startswith("user04")
    assert "start_row=3" in answer["next"] and "where=action=logoff,user~04" in answer["next"]
    with pytest.raises(reader.GuardianEvidenceReadError, match="`where`"):
        read(mode="rows", where="nonsense")


def test_every_answer_stays_within_the_byte_bound(room):
    for mode in ("range", "search", "rows"):
        answer = read(mode=mode, pattern="host", line_count="5000", max_matches="200", row_count="1000", max_bytes="3000")
        assert len(json.dumps(answer).encode()) <= 3000 and "next" in answer
    big = read(mode="range", line_count="5000", max_bytes="999999", limit_bytes="8000")
    assert len(json.dumps(big).encode()) <= 8000


def test_a_long_line_is_shown_as_a_window_and_can_be_read_by_offset(room):
    history = dict(evidence="H1")
    found = read(mode="search", pattern="MARK", **history)["found"][0]["text"]
    assert "MARK" in found and "characters" in found and "offset=" in found
    offset = int(found.split("offset=")[1].split()[0])
    piece = read(mode="range", offset=str(offset), length="3000", **history)
    assert "MARK" in piece["text"]
    assert read(mode="search", pattern="answer is", **history)["found"][0]["line"] == 2


def test_a_text_file_has_no_rows(room):
    with pytest.raises(reader.GuardianEvidenceReadError, match="not JSON"):
        read(mode="rows", evidence="H1")
    assert read(evidence="H1")["json"] is False


@pytest.mark.parametrize("name", ["report.json", "guardian-evidence-x.txt", "../guardian-evidence-x.json", "guardian-evidence-a/b.json",
                                  "guardian-evidence-x.json\n"])
def test_any_other_attachment_is_refused_even_when_a_record_names_it(room, name):
    room.add(name, "secret", tagged=False, record="E5")
    for args in ({"evidence": "E5"}, {"evidence": None, "file": name}):
        with pytest.raises(reader.GuardianEvidenceReadError, match="Refused"):
            read(**args)


def test_a_missing_file_says_so(room):
    room.index.append({"id": "E9", "file": "guardian-evidence-ip-call_9.json", "file_id": "fid-9"})
    with pytest.raises(reader.GuardianEvidenceReadError, match="not in this incident's War Room"):
        read(evidence="E9")


def test_the_file_id_picks_the_right_file_when_names_repeat(room):
    room.add("guardian-evidence-history-77-1.json", "an older session's history", file_id="fid-old", record="H2")
    room.entries.insert(0, room.entries.pop())  # the older one first
    room.add("guardian-evidence-history-77-1.json", "the newest", file_id="fid-new", record="H3")
    assert read(evidence="H2", mode="range")["text"] == "1: an older session's history"
    assert read(evidence="H3", mode="range")["text"] == "1: the newest"


def test_a_record_whose_file_id_matches_no_entry_is_refused_and_no_other_file_of_that_name_is_opened(room):
    room.add("guardian-evidence-ip-call_5.json", "a tagged file with another id", file_id="fid-other")
    room.add("guardian-evidence-ip-call_5.json", "an attachment with another id", tagged=False, file_id="fid-other-2")
    room.index.append({"id": "E5", "file": "guardian-evidence-ip-call_5.json", "file_id": "fid-mine"})
    with pytest.raises(reader.GuardianEvidenceReadError, match="not in this incident's War Room"):
        read(evidence="E5")


def test_a_record_with_a_file_id_opens_that_exact_tagged_entry_and_never_an_untagged_one(room):
    room.add("guardian-evidence-ip-call_5.json", "a look-alike", tagged=False, file_id="fid-look-alike")
    room.add("guardian-evidence-ip-call_5.json", '{"mine": 1}', file_id="fid-mine", record="E5")
    room.add("guardian-evidence-ip-call_5.json", "a later look-alike", tagged=False, file_id="fid-later")
    assert read(evidence="E5", mode="range")["text"] == '1: {"mine": 1}'
    room.add("guardian-evidence-ip-call_6.json", '{"untagged": 1}', tagged=False, file_id="fid-6", record="E6")
    with pytest.raises(reader.GuardianEvidenceReadError, match="not in this incident's War Room"):
        read(evidence="E6")
    assert not [c for c in room.calls if c[0] == "getEntries" and "categories" in c[1]["filter"]]  # the attachments are never listed


def test_a_record_with_no_file_id_matches_by_name_among_the_tagged_entries_only(room):
    room.index.append({"id": "E5", "file": "guardian-evidence-ip-call_5.json", "file_id": ""})
    room.add("guardian-evidence-ip-call_5.json", "a look-alike attachment", tagged=False)
    with pytest.raises(reader.GuardianEvidenceReadError, match="not in this incident's War Room"):
        read(evidence="E5")
    room.add("guardian-evidence-ip-call_5.json", '{"stored": 1}')
    assert read(evidence="E5", mode="range")["text"] == '1: {"stored": 1}'
    assert not [c for c in room.calls if c[0] == "getEntries" and "categories" in c[1]["filter"]]


#: The arguments the reader is given on each path: by a person (an id, or a file name), by the reasoning script through the
#: bridge (the id, with the file and file id it filled in), and by an approved call that the bridge runs later (the same).
_PATHS = {
    "by hand": lambda name, file_id: {"file": name},
    "bridge": lambda name, file_id: {"evidence": "E1", "file": name, "file_id": file_id, "limit_bytes": "8000"},
    "approval flow": lambda name, file_id: {"evidence": "E1", "file": name, "file_id": file_id, "limit_bytes": "8000",
                                            "mode": "range"},
}


@pytest.mark.parametrize("path", sorted(_PATHS))
def test_a_file_that_no_record_of_the_session_names_is_refused_on_every_path(room, path):
    room.add("guardian-evidence-ip-call_7.json", "an unrecorded file", file_id="fid-7")
    with pytest.raises(reader.GuardianEvidenceReadError, match="Refused"):
        reader.guardian_evidence_read(_PATHS[path]("guardian-evidence-ip-call_7.json", "fid-7"))
    assert not [c for c in room.calls if c[0] == "getEntries"]  # refused before anything was looked up


@pytest.mark.parametrize("path", ["bridge", "approval flow"])
def test_a_file_id_the_record_does_not_name_is_refused_on_every_path(room, path):
    room.add("guardian-evidence-getEntries-call_1.json", "a second file of that name", file_id="fid-other")
    with pytest.raises(reader.GuardianEvidenceReadError, match="Refused"):
        reader.guardian_evidence_read(_PATHS[path]("guardian-evidence-getEntries-call_1.json", "fid-other"))


@pytest.mark.parametrize("path", sorted(_PATHS))
def test_the_file_a_record_names_is_read_on_every_path(room, path):
    answer = reader.guardian_evidence_read(_PATHS[path]("guardian-evidence-getEntries-call_1.json", "fid-1"))
    assert answer["evidence"] == "E1" and "lines" in answer


def test_the_reader_refuses_when_the_session_state_cannot_be_read(room, monkeypatch):
    def broken():
        raise RuntimeError("context unavailable")

    monkeypatch.setattr(reader.demisto, "context", broken)
    with pytest.raises(reader.GuardianEvidenceReadError, match="session state of this incident could not be read"):
        read()
    monkeypatch.setattr(reader, "guardian_session_view", lambda incident_id: {"readable": False, "found": False, "state": None})
    with pytest.raises(reader.GuardianEvidenceReadError, match="session state of this incident could not be read"):
        read()
    assert not [c for c in room.calls if c[0] == "getEntries"]


def test_a_person_resolves_the_id_from_the_session_state(room):
    assert reader.guardian_evidence_read({"evidence": "e1"})["json"] is True
    with pytest.raises(reader.GuardianEvidenceReadError, match="The ids that exist: E1, H1"):
        reader.guardian_evidence_read({"evidence": "E7"})


def test_the_answer_keys_survive_the_bridge_redaction(room):
    for answer in (read(), read(mode="search", pattern="needle"), read(mode="rows", row_count="1"), read(mode="tail")):
        shallow = {key: value for key, value in answer.items() if key != "found"}
        assert reader.guardian_redact(shallow) == shallow


def test_main_returns_the_answer_or_an_error(room, monkeypatch):
    import CommonServerPython as csp

    csp.RESULTS.clear()
    monkeypatch.setattr(reader.demisto, "args", lambda: {"evidence": "E1", "file": "guardian-evidence-getEntries-call_1.json"})
    reader.main()
    assert csp.RESULTS[-1].raw_response["evidence"] == "E1"
    monkeypatch.setattr(reader.demisto, "args", lambda: {"evidence": "E1", "file": "guardian-evidence-nope.json"})
    with pytest.raises(SystemExit):
        reader.main()


def test_a_person_reads_history_the_session_still_holds_in_its_buffer(room, monkeypatch):
    buffer = {"id": "H2", "messages": [{"role": "tool", "content": "the cleared answer is 42"}]}
    room.index.append({"id": "H2", "file": "guardian-evidence-history-77-2.json", "file_id": "", "kind": "history", "pending": True})
    room.state["history_buffer"] = buffer
    answer = reader.guardian_evidence_read({"evidence": "H2", "mode": "search", "pattern": "answer is 42"})
    assert answer["found"][0]["line"] == 4
    assert not [c for c in room.calls if c[0] == "getEntries"]  # nothing was looked up in the War Room
