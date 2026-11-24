"""The shipped denylist keeps the agent away from the commands that schedule work.

A scheduled command runs later and outside the tool bridge and has no approval-gated use, so the three commands are on `denied` even if
an operator's runtime allowlist names them. `taskComplete` is NOT denied: it is a human-gated capability (`require_approval` in the
policy). Nothing in this pack runs the scheduling commands (the loop driver and its waits are XSOAR 6 only), so the denylist cannot
block any of its own code: the last test pins that."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "GuardianXSIAM"
COMMANDS = ["scheduleEntry", "ScheduleCommand", "stopScheduleEntry"]


def _list_payload(name):
    return json.loads(json.loads((PACK / "Lists" / "list-{}.json".format(name)).read_text())["data"])


def test_the_denylist_names_the_scheduling_commands_and_the_allowlist_does_not():
    denied = _list_payload("guardian_tool_denylist")["denied"]
    allowed = _list_payload("guardian_tool_allowlist")["commands"]
    for name in COMMANDS:
        assert name in denied, name
        assert name not in allowed, name
    assert len(denied) == len(set(denied))


def test_task_complete_is_not_denied_and_stays_require_approval_in_the_policy():
    assert "taskComplete" not in _list_payload("guardian_tool_denylist")["denied"]
    assert _list_payload("guardian_policy")["taskComplete"] == "require_approval"


def test_no_script_of_this_pack_runs_these_commands_itself():
    pattern = re.compile(r"""(executeCommand|guardian_execute)\(\s*["'](%s)["']""" % "|".join(COMMANDS))
    for path in sorted((PACK / "Scripts").glob("*/*.py")):
        if path.name.endswith("_test.py"):
            continue
        assert not pattern.search(path.read_text()), path
