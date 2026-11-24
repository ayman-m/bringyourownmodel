"""No entry that a Guardian automation returns or posts may let the platform extract indicators from it. An approval id is 32
hexadecimal characters (it looks like an MD5), and a ledger, a trace, a note or a health report holds every address, hash and domain
the model touched: each reply would create junk indicators and start enrichment. So every `CommandResults` carries
`ignore_auto_extract=True` and every hand-built entry carries `IgnoreAutoExtract`, with the exceptions listed here and nowhere else.

The test reads the code of every automation outside the shared block that is copied into it, and the shared block itself (its helpers
build entries too)."""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
INJECT_END = "# </GUARDIAN_COMMON_INJECT>"

#: Whole automations that are exempt: the two session engines keep their entries as they are until indicators are created
#: deliberately from the verdict.
EXEMPT_SCRIPTS = {"GuardianReasoningTick", "GuardianReasoningTurn"}
#: Single entries that are exempt, by (automation, function): the success entry of a lookup keeps extraction on, because extracting
#: and enriching the indicators a lookup returned is what the lookup is for. Its failure entry is flagged, and the test below checks it.
EXEMPT_ENTRIES = {("GuardianLookup", "guardian_lookup_entry")}


def own_code(path):
    text = path.read_text()
    return text.split(INJECT_END, 1)[1] if INJECT_END in text else text


def common_block(path):
    text = path.read_text()
    return text.split("# <GUARDIAN_COMMON>", 1)[1].split("# </GUARDIAN_COMMON>", 1)[0]


def is_entry_dict(node):
    keys = [k.value for k in node.keys if isinstance(k, ast.Constant)]
    return "ContentsFormat" in keys or ("Contents" in keys and "Type" in keys)


def call_name(node):
    fn = node.func
    return fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)


def unflagged(source):
    """``[(line, function, what)]`` of every entry in `source` that lacks the flag."""
    tree = ast.parse(source)
    found = []

    def walk(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call):
            name = call_name(node)
            if name in ("CommandResults", "return_outputs") and not any(k.arg == "ignore_auto_extract" for k in node.keywords):
                found.append((node.lineno, function, name))
        elif isinstance(node, ast.Dict) and is_entry_dict(node):
            if "IgnoreAutoExtract" not in [k.value for k in node.keys if isinstance(k, ast.Constant)]:
                found.append((node.lineno, function, "entry"))
        for child in ast.iter_child_nodes(node):
            walk(child, function)

    walk(tree, None)
    return found


def automations():
    return sorted(p for p in (PACK / "Scripts").glob("*/*.py") if not p.name.endswith("_test.py") and p.parent.name != "GuardianCommon")


@pytest.mark.parametrize("path", automations(), ids=lambda p: p.parent.name)
def test_every_entry_an_automation_returns_or_posts_ignores_auto_extract(path):
    if path.parent.name in EXEMPT_SCRIPTS:
        pytest.skip("a session engine: listed in EXEMPT_SCRIPTS")
    missing = [m for m in unflagged(own_code(path)) if (path.parent.name, m[1]) not in EXEMPT_ENTRIES]
    assert missing == [], "{}: entries that may trigger indicator extraction (line, function, kind): {}".format(path.parent.name, missing)


def test_the_helpers_of_the_shared_block_follow_the_rule_too():
    assert unflagged(common_block(PACK / "Scripts" / "GuardianCommon" / "GuardianCommon.py")) == []


def test_the_lookup_exemption_is_the_success_entry_only_and_its_failure_entries_are_flagged():
    source = own_code(PACK / "Scripts" / "GuardianLookup" / "GuardianLookup.py")
    assert [(f, w) for _line, f, w in unflagged(source)] == [("guardian_lookup_entry", "entry")]
    assert 'entry["IgnoreAutoExtract"] = True' in source and "if not result[\"ok\"]" in source


def test_the_exemptions_are_exactly_the_listed_ones_and_exist():
    assert EXEMPT_SCRIPTS == {"GuardianReasoningTick", "GuardianReasoningTurn"}
    for name in EXEMPT_SCRIPTS | {script for script, _function in EXEMPT_ENTRIES}:
        assert (PACK / "Scripts" / name / (name + ".py")).exists(), name


def test_the_detector_finds_what_it_is_for():
    assert unflagged("def f():\n    return_results(CommandResults(readable_output='x'))\n") == [(2, "f", "CommandResults")]
    assert unflagged("def f():\n    return_results(CommandResults(readable_output='x', ignore_auto_extract=True))\n") == []
    assert unflagged("def f():\n    demisto.results({'Type': 1, 'ContentsFormat': 'markdown', 'Contents': 'x'})\n") == [(2, "f", "entry")]
    assert unflagged("def f():\n    demisto.results({'Type': 1, 'ContentsFormat': 'markdown', 'Contents': 'x', 'IgnoreAutoExtract': True})\n") == []
    assert unflagged("def f():\n    return_outputs('x', {})\n") == [(2, "f", "return_outputs")]
    assert unflagged("def f():\n    return {'a': 1}\n") == []  # a dict that is not an entry
