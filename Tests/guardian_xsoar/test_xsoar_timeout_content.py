"""Time limits of the automations. The server stops a script after about 186 seconds unless its yml says otherwise, and when a script
runs another with `executeCommand` only the limit of the outermost script counts (measured on XSOAR 6.14). So every automation that a
playbook task, a Job or a person starts and that can properly run longer than three minutes (a model call, a loop over incidents or
Lists with server calls, a wait) carries an explicit `timeout: 600ns` (ten minutes, the form `GuardianReasoningTurn` uses); the quick
ones keep the default.

A NEW AUTOMATION THAT CALLS A MODEL (or loops over incidents or Lists with server calls) MUST BE ADDED TO `LIMITS` BELOW. The test reads
every automation's own code and fails for one that names the model command and is not listed here."""
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
INJECT_END = "# </GUARDIAN_COMMON_INJECT>"
TEN_MINUTES = "600ns"

#: The automations with an explicit limit, in seconds, and why.
LIMITS = {
    "GuardianReasoningTick": 600,       # a model turn and its tools; the scheduled driver, and the playbook task that starts it
    "GuardianReasoningTurn": 600,       # the same turn under the loop driver (generated from the tick)
    "GuardianReportBuild": 600,         # up to three model calls
    "GuardianIncidentSummary": 600,     # the conclusion: notes and incident fields (the code makes no model call; kept with the report step)
    "GuardianHousekeeping": 600,        # the hourly sweep: loops over Lists, incidents and sessions with server calls
    "GuardianProbeModel": 600,          # many model calls
    "GuardianHealthCheck": 600,         # a model call and many endpoints
    "GuardianSubagentDispatch": 600,    # up to five model iterations, a summary and tools, when run by hand
    "GuardianCompact": 600,             # a summarising model call
    "GuardianPlanCommand": 600,         # one plan-only model turn, run by a person
    "GuardianTriageResult": 600,        # may ask the model once more to repair an answer
    "GuardianEval": 600,                # replays cases: creates incidents and waits for them
    "GuardianEvalHarvest": 600,         # loops over closed incidents
    "GuardianCaseCapture": 600,         # loops over up to 200 closed incidents
    "GuardianContentBackup": 600,       # downloads the content bundle of the server
    "GuardianSeedContent": 600,         # creates and updates Lists in a loop
}
#: Automations whose code holds the name of the model command only to look an instance up by it (they never call it).
ONLY_NAME_THE_MODEL_COMMAND = {"GuardianModelCommand", "GuardianModelProfileCheck", "GuardianSocAgentReadiness"}


def automations():
    return sorted(p.parent.name for p in (PACK / "Scripts").glob("*/*.yml") if p.parent.name != "GuardianCommon")


def timeout_of(name):
    return str((yaml.safe_load((PACK / "Scripts" / name / (name + ".yml")).read_text()) or {}).get("timeout"))


@pytest.mark.parametrize("name", automations())
def test_every_automation_has_the_limit_listed_for_it_and_the_quick_ones_keep_the_default(name):
    expected = TEN_MINUTES if LIMITS.get(name) == 600 else "0"
    assert timeout_of(name) == expected, "{}: {} (listed: {})".format(name, timeout_of(name), LIMITS.get(name))


def test_every_listed_automation_exists_and_the_form_is_the_turns_form():
    assert set(LIMITS) <= set(automations())
    assert {timeout_of(name) for name in LIMITS} == {TEN_MINUTES}
    assert LIMITS["GuardianReasoningTick"] == 600


def test_an_automation_that_calls_the_model_is_on_the_list():
    unlisted = []
    for name in automations():
        text = (PACK / "Scripts" / name / (name + ".py")).read_text()
        own = text.split(INJECT_END, 1)[1] if INJECT_END in text else text
        if '"guardian-llm-chat"' in own and name not in LIMITS and name not in ONLY_NAME_THE_MODEL_COMMAND:
            unlisted.append(name)
    assert unlisted == [], "add to LIMITS (and give the yml `timeout: 600ns`): {}".format(unlisted)


def test_the_generated_turn_script_keeps_the_limit_the_tick_has():
    assert timeout_of("GuardianReasoningTurn") == timeout_of("GuardianReasoningTick") == TEN_MINUTES
