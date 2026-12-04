"""Stored results and cleared history (GuardianEvidenceRead): the reader is a read-only tool the agent is always allowed, it is
offered from the first full tool list on (never in the small-model first-turn subset), its internal arguments are never offered to
the model, the prompt tells the model about it, the health check knows it, and the clearing setting ships with today's behaviour."""
import ast
import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "GuardianXSIAM"
READER = "GuardianEvidenceRead"


def list_data(name):
    data = json.loads((PACK / "Lists" / "list-{}.json".format(name)).read_text())["data"]
    return json.loads(data)


def constant(script, name):
    tree = ast.parse((PACK / "Scripts" / script / (script + ".py")).read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError("{} not found in {}".format(name, script))


def test_the_reader_is_allowed_with_policy_allow_and_never_denied():
    assert READER in list_data("guardian_tool_allowlist")["commands"]
    assert list_data("guardian_policy")[READER] == "allow"
    assert READER not in json.dumps(list_data("guardian_tool_denylist"))


def test_the_reader_is_not_in_the_small_model_first_turn_subset():
    tier0 = constant("GuardianReasoningTick", "GUARDIAN_TICK_TIER0_COMMANDS")
    assert READER not in {node.value for node in ast.walk(tier0) if isinstance(node, ast.Constant)}


def test_the_readers_internal_arguments_are_declared_and_never_offered_to_the_model():
    doc = yaml.safe_load((PACK / "Scripts" / READER / (READER + ".yml")).read_text())
    names = [arg["name"] for arg in doc["args"]]
    hidden = ast.literal_eval(constant("GuardianToolCatalogBuilder", "GUARDIAN_INTERNAL_TOOL_ARGS"))
    assert set(hidden[READER]) <= set(names) and {"evidence", "mode", "pattern", "start_line", "where"} <= set(names)
    assert len(doc["comment"]) <= 300 and "instead of running the tool again" in doc["comment"]
    dispatch = yaml.safe_load((PACK / "Scripts" / "GuardianSubagentDispatch" / "GuardianSubagentDispatch.yml").read_text())
    assert set(hidden["GuardianSubagentDispatch"]) <= {arg["name"] for arg in dispatch["args"]}


def test_the_prompt_tells_the_model_about_stored_results_and_history():
    tail = list_data("guardian_prompt_tail")["tail"]
    assert "GuardianEvidenceRead evidence=<id>" in tail and "H1" in tail and "Do not run the tool again" in tail


def test_the_health_check_knows_the_reader_and_the_clearing_setting():
    scripts = constant("GuardianHealthCheck", "GUARDIAN_HC_SCRIPTS")
    assert READER in {node.value for node in ast.walk(scripts) if isinstance(node, ast.Constant)}
    keys = ast.literal_eval(constant("GuardianHealthCheck", "GUARDIAN_HC_SETTINGS_KEYS"))
    assert "clear_to_percent" in keys


def test_the_clearing_setting_ships_with_todays_behaviour():
    settings = list_data("guardian_settings")
    assert settings["clear_to_percent"] == 100 and "_comment_clear_to_percent" in settings


def test_the_reader_is_the_one_name_the_bridge_allows_outside_the_allowlist_and_the_catalogue_always_offers():
    always = constant("GuardianToolBridge", "GUARDIAN_BRIDGE_ALWAYS_ALLOWED")
    assert [node.value for node in ast.walk(always) if isinstance(node, ast.Constant)] == [READER]
    built_in = constant("GuardianToolCatalogBuilder", "GUARDIAN_BUILT_IN_TOOLS")
    assert [node.id for node in ast.walk(built_in) if isinstance(node, ast.Name)] == ["GUARDIAN_EVIDENCE_READER"]
    for script in ("GuardianSocAgentApplyToolPolicy", "GuardianSocAgentValidateToolPolicy"):
        assert ast.literal_eval(constant(script, "BUILT_IN_TOOLS")) == (READER,)


def test_the_history_buffer_setting_ships_with_its_comment_and_health_check_key():
    settings = list_data("guardian_settings")
    assert settings["history_file_min_bytes"] == 65536 and "_comment_history_file_min_bytes" in settings
    assert "history_file_min_bytes" in ast.literal_eval(constant("GuardianHealthCheck", "GUARDIAN_HC_SETTINGS_KEYS"))
