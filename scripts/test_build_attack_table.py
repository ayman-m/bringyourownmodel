"""Tests for the ATT&CK table generator, on a small synthetic STIX bundle (no MITRE data is needed to run them)."""

import importlib.util
import json
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("build_attack_table.py")
SPEC = importlib.util.spec_from_file_location("build_attack_table_under_test", MODULE_PATH)
tool = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tool)


def _pattern(key, attack_id, name, phases=("execution",), **flags):
    obj = {"type": "attack-pattern", "id": "attack-pattern--" + key, "name": name,
           "external_references": [{"source_name": "mitre-attack", "external_id": attack_id},
                                   {"source_name": "other", "external_id": "X1"}],
           "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": phase} for phase in phases]}
    obj.update(flags)
    return obj


def _revoked_by(source, target):
    return {"type": "relationship", "relationship_type": "revoked-by", "source_ref": "attack-pattern--" + source,
            "target_ref": "attack-pattern--" + target}


BUNDLE = {"type": "bundle", "objects": [
    {"type": "x-mitre-collection", "x_mitre_version": "99.1", "modified": "2030-01-02T03:04:05.000Z"},
    {"type": "marking-definition", "definition": {"statement": "Copyright 2030, Someone. ATT&CK is a trademark."}},
    _pattern("a", "T1000", "Parent One"),
    _pattern("b", "T1000.001", "Shared Name", phases=("initial-access",)),
    _pattern("c", "T1001", "Parent Two"),
    _pattern("d", "T1001.001", "Shared Name", phases=("reconnaissance", "resource-development")),
    _pattern("e", "T1002", "Pipe | and \\ and \"quote\" café"),
    # revoked: straight replacement, a chain, a cycle, no relationship, two replacements
    _pattern("r1", "T0001", "Old One", revoked=True),
    _pattern("r2", "T0002", "Old Two", revoked=True),
    _pattern("r3", "T0003", "Old Three", revoked=True),
    _pattern("r4", "T0004", "Old Four", revoked=True),
    _pattern("r5", "T0005", "Old Five", revoked=True),
    _pattern("r6", "T0006", "Old Six", revoked=True),
    _pattern("x1", "T0007", "Old Seven", revoked=True),
    _pattern("dep", "T0008", "Gone", x_mitre_deprecated=True),
    _pattern("odd", "ABC", "Not an attack id"),
    {"type": "attack-pattern", "id": "attack-pattern--noext", "name": "No reference"},
    _revoked_by("r1", "a"),
    _revoked_by("r2", "r1"),      # T0002 -> T0001 -> T1000: a chain
    _revoked_by("r3", "r4"),
    _revoked_by("r4", "r3"),      # a cycle
    _revoked_by("r6", "a"),
    _revoked_by("r6", "c"),       # two replacements: ambiguous
    _revoked_by("x1", "dep"),     # replaced by something deprecated
    {"type": "relationship", "relationship_type": "uses", "source_ref": "attack-pattern--a", "target_ref": "attack-pattern--c"},
]}


def test_current_techniques_are_the_ones_neither_revoked_nor_deprecated_and_with_a_real_id():
    table = tool.build_table(BUNDLE)
    assert table["current"] == {"T1000": "Parent One", "T1000.001": "Shared Name", "T1001": "Parent Two",
                                "T1001.001": "Shared Name", "T1002": "Pipe and / and 'quote' café"}
    assert (table["version"], table["modified"]) == ("99.1", "2030-01-02")
    assert table["copyright"].startswith("Copyright 2030")


def test_a_revoked_id_is_mapped_through_revoked_by_to_a_current_technique():
    retired = tool.build_table(BUNDLE)["retired"]
    assert retired["T0001"] == ("T1000", "Old One")
    assert retired["T0002"] == ("T1000", "Old Two")  # a chain is followed to the end
    assert retired["T0003"][0] == "" and retired["T0004"][0] == ""  # a cycle has no replacement
    assert retired["T0005"][0] == ""  # revoked with no revoked-by relationship
    assert retired["T0006"][0] == ""  # two replacements: not guessed
    assert retired["T0007"][0] == ""  # replaced by a deprecated technique
    assert retired["T0008"] == ("", "Gone")  # deprecated with no replacement
    assert "T1000" not in retired


def test_a_name_that_more_than_one_current_technique_carries_gets_its_tactics_listed():
    shared = tool.build_table(BUNDLE)["shared"]
    assert shared == {"T1000.001": ["initial-access"], "T1001.001": ["reconnaissance", "resource-development"]}


def test_the_block_is_python_that_loads_back_to_the_same_table():
    table = tool.build_table(BUNDLE)
    namespace = {}
    exec(tool.render_block(table), namespace)  # noqa: S102 - the generator's own output
    assert namespace["GUARDIAN_ATTACK_VERSION"] == "99.1"
    lines = [line.split("|", 1) for line in namespace["GUARDIAN_ATTACK_CURRENT_TEXT"].splitlines()]
    assert dict(lines) == table["current"]
    retired = {row[0]: (row[1], row[2]) for row in (line.split("|", 2) for line in namespace["GUARDIAN_ATTACK_RETIRED_TEXT"].splitlines())}
    assert retired == table["retired"]
    shared = {row[0]: row[1].split(",") for row in (line.split("|", 1) for line in namespace["GUARDIAN_ATTACK_SHARED_NAME_TACTICS_TEXT"].splitlines())}
    assert shared == table["shared"]


def test_the_block_is_plain_ascii_and_credits_mitre():
    block = tool.render_block(tool.build_table(BUNDLE))
    assert block.isascii() and "\\u00e9" in block
    assert "MITRE ATT&CK(R)" in block and "mitre-attack/attack-stix-data/blob/master/LICENSE.txt" in block
    assert tool.MITRE_COPYRIGHT in block and tool.MITRE_LICENSE in block  # MITRE asks for both in any copy
    assert block.startswith(tool.START) and block.endswith(tool.END)


def test_ids_are_sorted_numerically_not_as_text():
    bundle = {"objects": [_pattern("a", "T1000.010", "B"), _pattern("b", "T1000.002", "A"), _pattern("c", "T999", "Not four digits"),
                          _pattern("d", "T1000", "P")]}
    table = tool.build_table(bundle)
    assert [line.split("|")[0] for line in tool.render_block(table).split('"""\\\n')[1].split('"""')[0].splitlines()] == [
        "T1000", "T1000.002", "T1000.010"]


def test_replace_block_swaps_only_the_marked_region():
    source = "before\n{}\nold\n{}\nafter\n".format(tool.START, tool.END)
    new = tool.replace_block(source, "{}\nnew\n{}".format(tool.START, tool.END))
    assert new == "before\n{}\nnew\n{}\nafter\n".format(tool.START, tool.END)


def test_a_missing_or_doubled_marker_is_refused():
    for source in ("nothing", tool.START + "\n", "{0}\n{1}\n{0}\n{1}\n".format(tool.START, tool.END)):
        try:
            tool.replace_block(source, "x")
        except SystemExit:
            continue
        raise AssertionError("expected a refusal for {!r}".format(source))


def test_main_updates_then_reports_up_to_date_and_check_finds_drift(tmp_path, capsys):
    stix = tmp_path / "enterprise-attack.json"
    stix.write_text(json.dumps(BUNDLE))
    target = tmp_path / "GuardianReportBuild.py"
    target.write_text("head\n{}\n{}\ntail\n".format(tool.START, tool.END))
    assert tool.main([str(stix), "--check", "--target", str(target)]) == 1
    assert "out of date" in capsys.readouterr().out and target.read_text().count("T1000") == 0
    assert tool.main([str(stix), "--target", str(target)]) == 0
    assert "updated to ATT&CK v99.1" in capsys.readouterr().out
    text = target.read_text()
    assert text.startswith("head\n") and text.endswith("tail\n") and "T1000.001|Shared Name" in text
    assert tool.main([str(stix), "--check", "--target", str(target)]) == 0
    assert "up to date" in capsys.readouterr().out
