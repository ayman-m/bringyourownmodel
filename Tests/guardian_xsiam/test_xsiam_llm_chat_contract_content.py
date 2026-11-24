"""The `guardian-llm-chat` contract (docs/GUARDIAN_LLM_CHAT_CONTRACT.md): every provider integration declares the same arguments,
and every argument the reasoning loop sends is one of them (the server drops an argument a command does not declare)."""
import ast
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "GuardianXSIAM"
PROVIDERS = ("GuardianCohere", "GuardianFoundry", "GuardianGLM", "GuardianOpenAI", "GuardianVertex")


def chat_arguments(name):
    doc = yaml.safe_load((PACK / "Integrations" / name / (name + ".yml")).read_text())
    command = [c for c in doc["script"]["commands"] if c["name"] == "guardian-llm-chat"][0]
    return {argument["name"] for argument in command["arguments"]}


def test_every_provider_declares_the_same_arguments():
    assert len({frozenset(chat_arguments(name)) for name in PROVIDERS}) == 1


@pytest.mark.parametrize("name", PROVIDERS)
def test_every_argument_the_reasoning_loop_sends_is_declared(name):
    tree = ast.parse((PACK / "Scripts" / "GuardianReasoningTick" / "GuardianReasoningTick.py").read_text())
    builder = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "guardian_tick_build_request"][0]
    sent = {node.slice.value for node in ast.walk(builder) if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name)
            and node.value.id == "call_args" and isinstance(node.slice, ast.Constant)}
    sent |= {key.value for node in ast.walk(builder) if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict)
             and any(isinstance(target, ast.Name) and target.id == "call_args" for target in node.targets)
             for key in node.value.keys if isinstance(key, ast.Constant)}
    assert {"messages", "tool_choice", "tools", "model", "cache_key"} <= sent
    assert sent <= chat_arguments(name), sent - chat_arguments(name)
