"""An audit row's detail must come out of the audit write as it went in. `GuardianAuditWrite` redacts the keys of a detail dict that look
secret-ish (a key that holds `token`, `session`, `secret` ...), so a detail named `session_status` was written as `***`. This reads every
automation's code, takes the keys of every literal `detail` dict of an audit call and checks that the redactor leaves them alone."""
import ast
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACK = ROOT / "Packs" / "GuardianXSIAM"
INJECT_END = "# </GUARDIAN_COMMON_INJECT>"
#: Keys that are masked today and were not written by this round's code: the sub-agent's audit row holds its token count under
#: `cost_tokens_total`, which the redactor masks. Listed so that it is seen, and to be renamed with its readers.
KNOWN_MASKED = {("GuardianSubagentDispatch", "cost_tokens_total")}


def _common():
    path = PACK / "Scripts" / "GuardianCommon" / "GuardianCommon.py"
    spec = importlib.util.spec_from_file_location("guardian_common_under_test_{}".format(PACK.name), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def detail_keys():
    """``{(automation, key)}`` of every literal detail dict that an audit call passes."""
    found = set()
    for path in sorted((PACK / "Scripts").glob("*/*.py")):
        if path.name.endswith("_test.py") or path.parent.name == "GuardianCommon":
            continue
        text = path.read_text()
        source = text.split(INJECT_END, 1)[1] if INJECT_END in text else text
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Dict):
                keys = [k.value for k in node.keys if isinstance(k, ast.Constant)]
                if "detail" in keys and "action" in keys:
                    value = node.values[keys.index("detail")]
                    if isinstance(value, ast.Dict):
                        found |= {(path.parent.name, k.value) for k in value.keys if isinstance(k, ast.Constant)}
    return found


def test_every_audit_detail_key_survives_the_redactor_except_the_ones_listed():
    redact = _common().guardian_redact
    masked = {(script, key) for script, key in detail_keys() if redact({key: "value"}).get(key) != "value"}
    assert masked == KNOWN_MASKED, sorted(masked ^ KNOWN_MASKED)


def test_the_stop_command_names_its_detail_so_that_it_survives():
    keys = {key for script, key in detail_keys() if script == "GuardianStop"}
    assert keys == {"how", "reason", "status_before", "named_by_the_platform"}


def test_the_known_masked_key_is_still_there_or_the_list_is_emptied():
    assert {pair for pair in KNOWN_MASKED if pair in detail_keys()} == KNOWN_MASKED
