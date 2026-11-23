#!/usr/bin/env python3
"""Refresh the MITRE ATT&CK reference table that GuardianReportBuild validates technique ids against.

The table is built from MITRE's official STIX data for Enterprise ATT&CK (repository `mitre-attack/attack-stix-data`,
file `enterprise-attack/enterprise-attack.json`, or the older `mitre/cti`), never typed by hand. It holds:

- every current technique and sub-technique: id and official name;
- every revoked or deprecated id: the id that replaced it (found through the `revoked-by` relationships, followed to a
  current technique) or nothing when there is none, and its last official name;
- for the names that more than one current technique carries, the tactics of those techniques, so a name that is not
  unique can still be resolved.

Usage:

    python3 scripts/build_attack_table.py PATH/TO/enterprise-attack.json            # rewrite the table in place
    python3 scripts/build_attack_table.py PATH/TO/enterprise-attack.json --check    # exit 1 when a script is out of date

It rewrites the block between `# <ATTACK_TABLE>` and `# </ATTACK_TABLE>` in `GuardianReportBuild.py` of each pack that has
one. Download the data into an ignored folder first, for example:

    curl -L -o .local/attack-stix/enterprise-attack.json \\
      https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json

MITRE ATT&CK(R) is a registered trademark of The MITRE Corporation. The data is Copyright 2015-2026, The MITRE
Corporation, and is used under the ATT&CK Terms of Use (https://attack.mitre.org/resources/terms-of-use/) and the licence
reproduced in the generated block (see MITRE_LICENSE).
"""

import argparse
import json
import pathlib
import re
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TARGETS = (
    REPO_ROOT / "Packs" / "Guardian" / "Scripts" / "GuardianReportBuild" / "GuardianReportBuild.py",
    REPO_ROOT / "Packs" / "GuardianXSIAM" / "Scripts" / "GuardianReportBuild" / "GuardianReportBuild.py",
)
START = "# <ATTACK_TABLE>"
END = "# </ATTACK_TABLE>"
ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
MAX_CHAIN = 20
#: MITRE's licence for ATT&CK (https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt) asks that any copy
#: reproduces its copyright designation and the licence. The generated table is such a copy.
MITRE_COPYRIGHT = "(c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
MITRE_LICENSE = (
    "License: The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK(R) for "
    "research, development, and commercial purposes. Any copy you make for such purposes is authorized provided that you "
    "reproduce MITRE's copyright designation and this license in any such copy."
)


def _attack_id(obj):
    for reference in obj.get("external_references") or []:
        if reference.get("source_name") == "mitre-attack":
            return reference.get("external_id")
    return None


def _clean(name):
    """One line of plain text; `|`, backslashes and quotes cannot occur, so a name can never break the table format."""
    return " ".join(str(name).replace("|", " ").replace("\\", "/").replace('"', "'").split())


def build_table(bundle):
    """The reference table from a STIX bundle.

    :return: ``{"version", "modified", "copyright", "current", "retired", "shared"}`` where ``current`` maps id to name,
        ``retired`` maps id to ``(replacement or "", name)`` and ``shared`` maps the id of each technique whose name is
        carried by more than one current technique to its tactics (kill chain phase names).
    """
    objects = bundle.get("objects") or []
    by_ref = {obj["id"]: obj for obj in objects if isinstance(obj, dict) and obj.get("id")}
    collection = next((obj for obj in objects if obj.get("type") == "x-mitre-collection"), {})
    marking = next((obj for obj in objects if obj.get("type") == "marking-definition"), {})
    patterns = [obj for obj in objects if obj.get("type") == "attack-pattern" and ID_PATTERN.match(_attack_id(obj) or "")]
    current, retired_objects = {}, {}
    for obj in patterns:
        attack_id = _attack_id(obj)
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            retired_objects[attack_id] = obj
        else:
            current[attack_id] = _clean(obj["name"])
    replaced_by = {}
    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "revoked-by":
            replaced_by.setdefault(obj.get("source_ref"), []).append(obj.get("target_ref"))

    def replacement(obj):
        """Follow `revoked-by` to a current technique; empty when the chain ends without one or loops."""
        seen = set()
        for _step in range(MAX_CHAIN):
            if obj["id"] in seen:
                return ""
            seen.add(obj["id"])
            targets = replaced_by.get(obj["id"]) or []
            if len(targets) != 1 or targets[0] not in by_ref:
                return ""
            obj = by_ref[targets[0]]
            attack_id = _attack_id(obj)
            if attack_id in current and obj.get("type") == "attack-pattern":
                return attack_id
            if obj.get("type") != "attack-pattern":
                return ""
        return ""

    retired = {attack_id: (replacement(obj), _clean(obj["name"])) for attack_id, obj in retired_objects.items()}
    by_name = {}
    for attack_id, name in current.items():
        by_name.setdefault(name.lower(), []).append(attack_id)
    tactics = {}
    for obj in patterns:
        attack_id = _attack_id(obj)
        if attack_id in current and len(by_name[current[attack_id].lower()]) > 1:
            tactics[attack_id] = sorted(
                {phase["phase_name"] for phase in obj.get("kill_chain_phases") or [] if phase.get("phase_name")}
            )
    return {
        "version": str(collection.get("x_mitre_version") or ""),
        "modified": str(collection.get("modified") or "")[:10],
        "copyright": str((marking.get("definition") or {}).get("statement") or ""),
        "current": current,
        "retired": retired,
        "shared": tactics,
    }


def _sort_key(attack_id):
    return [int(part) for part in attack_id[1:].split(".")]


def _text(lines):
    body = "".join("{}\n".format(line) for line in lines)
    return '"""\\\n{}"""'.format(body.encode("ascii", "backslashreplace").decode("ascii").replace("\\x", "\\u00"))


def render_block(table):
    """The marked block, as Python source."""
    current = ["{}|{}".format(attack_id, table["current"][attack_id]) for attack_id in sorted(table["current"], key=_sort_key)]
    retired = ["{}|{}|{}".format(attack_id, table["retired"][attack_id][0], table["retired"][attack_id][1])
               for attack_id in sorted(table["retired"], key=_sort_key)]
    shared = ["{}|{}".format(attack_id, ",".join(table["shared"][attack_id])) for attack_id in sorted(table["shared"], key=_sort_key)]
    lines = [
        START,
        "# MITRE ATT&CK(R) Enterprise v{} ({}). Generated by scripts/build_attack_table.py from MITRE's STIX data: do not edit by hand.".format(
            table["version"], table["modified"]),
        "# {}".format(table["copyright"]),
        "# {}".format(MITRE_COPYRIGHT),
        "# {}".format(MITRE_LICENSE),
        "# Full licence and disclaimers: https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt",
        'GUARDIAN_ATTACK_VERSION = "{}"'.format(table["version"]),
        "#: `id|official name`, one current technique or sub-technique per line.",
        "GUARDIAN_ATTACK_CURRENT_TEXT = " + _text(current),
        "#: `id|replacing id (empty when none)|last official name`, one revoked or deprecated id per line.",
        "GUARDIAN_ATTACK_RETIRED_TEXT = " + _text(retired),
        "#: `id|tactics` for each current technique whose name another current technique also carries.",
        "GUARDIAN_ATTACK_SHARED_NAME_TACTICS_TEXT = " + _text(shared),
        END,
    ]
    return "\n".join(lines)


def replace_block(source, block):
    """`source` with the block between the markers replaced; each marker must appear exactly once."""
    for marker in (START, END):
        if source.count(marker) != 1:
            raise SystemExit("the marker line {!r} must appear exactly once".format(marker))
    head, rest = source.split(START, 1)
    _old, tail = rest.split(END, 1)
    return head + block + tail


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("stix", help="path to enterprise-attack.json")
    parser.add_argument("--check", action="store_true", help="change nothing; exit 1 when a script is out of date")
    parser.add_argument("--target", action="append", help="a GuardianReportBuild.py to update (default: both packs' scripts)")
    args = parser.parse_args(argv)
    with open(args.stix, encoding="utf-8") as handle:
        table = build_table(json.load(handle))
    if not table["current"]:
        raise SystemExit("no current techniques found: is this an Enterprise ATT&CK STIX bundle?")
    block = render_block(table)
    targets = [pathlib.Path(path) for path in args.target] if args.target else [path for path in TARGETS if path.exists()]
    stale = 0
    for path in targets:
        old = path.read_text(encoding="utf-8")
        new = replace_block(old, block)
        if new == old:
            print("{}: up to date (ATT&CK v{})".format(path, table["version"]))
            continue
        stale += 1
        if args.check:
            print("{}: out of date".format(path))
        else:
            path.write_text(new, encoding="utf-8")
            print("{}: updated to ATT&CK v{} ({} current, {} retired)".format(
                path, table["version"], len(table["current"]), len(table["retired"])))
    return 1 if (args.check and stale) else 0


if __name__ == "__main__":
    sys.exit(main())
