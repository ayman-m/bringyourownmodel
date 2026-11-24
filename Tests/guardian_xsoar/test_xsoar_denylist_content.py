"""The shipped denylist keeps the agent away from the commands that schedule work.

A scheduled command runs later and outside the tool bridge and has no approval-gated use, so the three commands are on `denied` even if
an operator's runtime allowlist names them. `taskComplete` is NOT denied: it is a human-gated capability (`require_approval` in the
policy). Guardian's own scripts call these commands directly, never through the bridge, so the denylist does not touch them: the last
test pins that this stays true (their own code never reads the denylist)."""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
INJECT_END = "# </GUARDIAN_COMMON_INJECT>"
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


def test_own_code_that_runs_these_commands_never_reads_the_denylist():
    own_code = [PACK / "Scripts" / "GuardianWake" / "GuardianWake.py", ROOT / "scripts" / "guardian_turn_tail.py"]
    for path in own_code:
        text = path.read_text()
        own = text.split(INJECT_END, 1)[1] if INJECT_END in text else text
        assert re.search(r"\b(%s)\b" % "|".join(COMMANDS), own), path
        assert "guardian_tool_denylist" not in own, path
    common = (PACK / "Scripts" / "GuardianCommon" / "GuardianCommon.py").read_text()
    body = common[common.index("def guardian_wait_complete"):]
    body = body[: body.index("\ndef ", 10)]
    assert "taskComplete" in body and "denylist" not in body.lower()
