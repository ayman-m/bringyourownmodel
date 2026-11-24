"""The session state `Guardian.Loop` is written in one place. The generated turn script (`GuardianReasoningTurn`) is the tick's own code
before `main()` plus a tail, and it re-points the tick's one write helper to the session's state List. Any other way the tick's code
could write the state (a direct `setContext`, a `guardian_ctx_write` of the Loop key outside the helper, an entry whose outputs land on
`Guardian.Loop`, a write of a sub-path of it) would go around the re-pointing and write the context copy the turn keeps in the List.

The one other write there is, the outputs of a concluded run that `main()` of the tick returns, is in `main()`, which the turn script
does not have: the generator cuts the tick at it. This test pins that, so a second such write cannot appear unnoticed."""
import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "Guardian"
INJECT_END = "# </GUARDIAN_COMMON_INJECT>"
LOOP_KEY_NAMES = {"GUARDIAN_LOOP_CONTEXT_KEY", "GUARDIAN_LOOP_CONTEXT_PATH"}
#: The only function that may write the Loop key through the context helper.
HELPER = "guardian_tick_persist"
#: The function the turn script does not carry. Its write of the concluded run's outputs is allowed there, and only there.
CUT_AT = "main"


def tick_source(pack_dir=None):
    text = ((pack_dir or PACK) / "Scripts" / "GuardianReasoningTick" / "GuardianReasoningTick.py").read_text()
    return text.split(INJECT_END, 1)[1]


def names_a_loop_path(node):
    """Whether an expression names the Loop key or path: the constant, a string that starts with `Loop` or `Guardian.Loop`, or a format
    call or concatenation that does."""
    for part in ast.walk(node):
        if isinstance(part, ast.Name) and part.id in LOOP_KEY_NAMES:
            return True
        if isinstance(part, ast.Constant) and isinstance(part.value, str) and (part.value.split(".")[0] == "Loop" or part.value.startswith("Guardian.Loop")):
            return True
    return False


def is_guardian_root(node):
    """Whether an expression is the namespace `Guardian` itself (or `Guardian.`)."""
    if isinstance(node, ast.Name):
        return node.id == "GUARDIAN_CONTEXT_NAMESPACE"
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.rstrip(".") == "Guardian"


def writes(source):
    """``[(kind, function, line)]`` for every way the code could write the context: the kind is `setContext`, `ctx_write` (a call of the
    helper `guardian_ctx_write`), `ctx_write_loop` (one whose key names the Loop), `outputs_loop` (a `CommandResults` whose outputs prefix
    names it), `command` (a command that sets context, by name) and `unknown_key` (a helper call whose key cannot be read)."""
    found = []

    def walk(node, function):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            function = node.name
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            if name == "setContext":
                found.append(("setContext", function, node.lineno))
            elif name == "guardian_ctx_write":
                key = node.args[0] if node.args else None
                if key is None:
                    found.append(("unknown_key", function, node.lineno))
                elif names_a_loop_path(key):
                    found.append(("ctx_write_loop", function, node.lineno))
                elif not isinstance(key, ast.Constant):
                    found.append(("unknown_key", function, node.lineno))
                else:
                    found.append(("ctx_write", function, node.lineno))
            elif name == "CommandResults":
                prefix = next((k.value for k in node.keywords if k.arg == "outputs_prefix"), None)
                outputs = next((k.value for k in node.keywords if k.arg == "outputs"), None)
                if prefix is not None and names_a_loop_path(prefix):
                    found.append(("outputs_loop", function, node.lineno))
                elif prefix is not None and is_guardian_root(prefix) and outputs is not None:
                    # `outputs_prefix="Guardian", outputs={"Loop": ...}`: the Loop key sits in the outputs, not in the prefix
                    if not isinstance(outputs, ast.Dict) or any(k is None or names_a_loop_path(k) for k in outputs.keys):
                        found.append(("outputs_loop", function, node.lineno))
        if isinstance(node, ast.Constant) and node.value in ("setContext", "SetAndHandleEmpty", "Set"):
            found.append(("command", function, node.lineno))
        if isinstance(node, ast.Dict):
            # a hand-built entry (or any dict) whose key is the Loop path or starts with it: `{"EntryContext": {"Guardian.Loop": ...}}`
            for key in node.keys:
                if key is not None and names_a_loop_path(key) and not (isinstance(key, ast.Constant) and key.value == "Loop"):
                    found.append(("entry_context_loop", function, node.lineno))
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Store) and names_a_loop_path(node.slice):
            found.append(("entry_context_loop", function, node.lineno))
        for child in ast.iter_child_nodes(node):
            walk(child, function)

    walk(ast.parse(source), None)
    return found


def violations(source):
    """Every way the code writes the session state other than through the one helper, `main()` aside (see below)."""
    found = writes(source)
    bad = [w for w in found if w[0] in ("setContext", "command", "unknown_key", "ctx_write")]
    bad += [w for w in found if w[0] == "ctx_write_loop" and w[1] != HELPER]
    bad += [w for w in found if w[0] in ("outputs_loop", "entry_context_loop") and w[1] != CUT_AT]
    if [w for w in found if w[0] == "ctx_write_loop" and w[1] == HELPER] == []:
        bad.append(("no_helper", HELPER, 0))
    return bad


def test_the_tick_writes_the_session_state_only_through_its_one_helper():
    assert violations(tick_source()) == []
    # the whole state goes through that helper: it is called once, with the Loop key
    assert [(kind, function) for kind, function, _line in writes(tick_source()) if kind == "ctx_write_loop"] == [("ctx_write_loop", HELPER)]


def test_the_one_other_write_of_the_loop_path_is_in_main_which_the_turn_script_does_not_have():
    found = [w for w in writes(tick_source()) if w[0] == "outputs_loop"]
    assert [(kind, function) for kind, function, _line in found] == [("outputs_loop", CUT_AT)]
    turn = (PACK / "Scripts" / "GuardianReasoningTurn" / "GuardianReasoningTurn.py").read_text().split(INJECT_END, 1)[1]
    assert "outputs_prefix=GUARDIAN_LOOP_CONTEXT_PATH if outputs" not in turn and "guardian_tick_concluding_outputs(outcome" not in turn


def test_the_detector_finds_what_it_is_for():
    assert writes("def f():\n    demisto.setContext('Guardian.Loop', {})\n") == [("setContext", "f", 2)]
    assert writes("def f():\n    guardian_ctx_write(GUARDIAN_LOOP_CONTEXT_KEY, s)\n") == [("ctx_write_loop", "f", 2)]
    assert writes("def f():\n    guardian_ctx_write('Loop.status', 'x')\n") == [("ctx_write_loop", "f", 2)]
    assert writes("def f():\n    guardian_ctx_write('{}.{}'.format('a', GUARDIAN_LOOP_CONTEXT_KEY), 'x')\n") == [("ctx_write_loop", "f", 2)]
    assert writes("def f():\n    guardian_ctx_write(key, 'x')\n") == [("unknown_key", "f", 2)]
    assert writes("def f():\n    guardian_ctx_write('Step', 'x')\n") == [("ctx_write", "f", 2)]
    assert writes("def f():\n    return CommandResults(outputs_prefix='Guardian.Loop.x', outputs={})\n") == [("outputs_loop", "f", 2)]
    assert writes("def f():\n    return CommandResults(outputs_prefix='Guardian.Other', outputs={})\n") == []
    assert writes("def f():\n    guardian_execute('setContext', {})\n") == [("command", "f", 2)]


#: Each snippet is appended to the tick's real code, in a function of its own, and must make `violations` find it: a write of the session
#: state that goes around the helper. The last two are the shapes of a hand-built entry and of a `Guardian` root prefix.
MUTATIONS = {
    "a direct setContext": "def guardian_mutation():\n    demisto.setContext('Guardian.Loop', {})\n",
    "a helper call with the Loop key": "def guardian_mutation(state):\n    guardian_ctx_write(GUARDIAN_LOOP_CONTEXT_KEY, state)\n",
    "a helper call with a sub-path": "def guardian_mutation():\n    guardian_ctx_write('Loop.status', 'done')\n",
    "an entry whose context is the Loop path": (
        "def guardian_mutation(state):\n    return {'Type': 1, 'ContentsFormat': 'text', 'Contents': 'x', 'EntryContext': {'Guardian.Loop': state}}\n"),
    "an entry whose context key starts with the Loop path": (
        "def guardian_mutation(state):\n    return {'Type': 1, 'EntryContext': {'Guardian.Loop.status': 'done'}}\n"),
    "an entry whose context key is built from the Loop path": (
        "def guardian_mutation(state):\n    return {'Type': 1, 'EntryContext': {GUARDIAN_LOOP_CONTEXT_PATH + '.step': state}}\n"),
    "a context subscript assignment": "def guardian_mutation(state):\n    context = {}\n    context['Guardian.Loop'] = state\n",
    "a CommandResults with the Loop prefix": (
        "def guardian_mutation(state):\n    return CommandResults(outputs_prefix='Guardian.Loop', outputs=state)\n"),
    "a CommandResults with the Guardian prefix and a Loop output": (
        "def guardian_mutation(state):\n    return CommandResults(outputs_prefix='Guardian', outputs={'Loop': state})\n"),
    "a CommandResults with the Guardian prefix and outputs that cannot be read": (
        "def guardian_mutation(outputs):\n    return CommandResults(outputs_prefix='Guardian', outputs=outputs)\n"),
    "a CommandResults with the namespace constant and a Loop output": (
        "def guardian_mutation(state):\n    return CommandResults(outputs_prefix=GUARDIAN_CONTEXT_NAMESPACE, outputs={'Loop': {'status': state}})\n"),
}


@pytest.mark.parametrize("name", sorted(MUTATIONS))
def test_a_tick_that_writes_the_session_state_another_way_is_caught(name):
    assert violations(tick_source()) == []
    caught = violations(tick_source() + "\n\n" + MUTATIONS[name])
    assert [w for w in caught if w[1] == "guardian_mutation"], (name, caught)


def test_a_write_of_another_context_key_is_not_a_session_state_write():
    ordinary = "def guardian_other(x):\n    return CommandResults(outputs_prefix='Guardian.Step', outputs={'a': x}, readable_output='x')\n"
    assert violations(tick_source() + "\n\n" + ordinary) == []
    root = "def guardian_other(x):\n    return CommandResults(outputs_prefix='Guardian', outputs={'Step': x})\n"
    assert violations(tick_source() + "\n\n" + root) == []
