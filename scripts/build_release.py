#!/usr/bin/env python3
"""Build the customer release packages for Guardian into release/ and verify them.

There are three editions, released separately; a customer downloads only the one for their platform, unzips it and follows its
README.md. Each edition has a pack package and a manual-upload package:

  Guardian-XSOAR-v<ver>.zip           Cortex XSOAR 6      (source: Packs/Guardian)
  Guardian-XSIAM-v<ver>.zip           Cortex XSIAM        (source: Packs/GuardianXSIAM, everything)
  Guardian-Cortex-Platform-v<ver>.zip Cortex platform     (source: Packs/GuardianXSIAM, a subset made here, at build time)
    Guardian-<EDITION>-v<ver>/
      README.md                 the install guide for this platform (start here)
      pack/<Pack>-<ver>.zip     the pack, ready to install (unified YAML inside)
      tools/                    install_pack.py, create_jobs.py and the job definitions (not on the Cortex platform), adopt_playbooks.py and the playbooks (both Cortex editions)
      integrations/             the Foundry, GLM and OpenAI-compatible model integrations alone, one unified YAML each
      docs/                     model setup, the operator runbook, the capabilities guide, the model contract, an overview
      SHA256SUMS                checksums of every file in the package

Every integration and automation inside the pack zips is a single unified YAML file (code, image and description embedded);
there are no separate .py files to build. The repository keeps the split source layout that demisto-sdk expects, and this script
makes the unified form with `demisto-sdk zip-packs`.

The two Cortex editions come from the same source folder and behave the same at runtime: no list or setting is changed. The
Cortex platform package leaves out the layouts, the Jobs, the indicator types and indicator fields, and every item that exists
only to serve them (the layout display scripts, the buttons, the SOC Agent scripts, the playbooks that only a Job runs); see
PLATFORM_LEFT_OUT below, which was worked out by reading the code that calls each item. The pack name inside each zip is
patched ("Guardian for Cortex XSIAM", "Guardian for the Cortex platform"); the pack id stays GuardianXSIAM.

The build FAILS when a check fails: a loose .py or image file inside Integrations/ or Scripts/, an empty script, an item
count that does not match the source folder, an item tagged for the wrong marketplace, text that matches a forbidden
pattern (tenant hostnames, home-folder paths, key-looking strings, and every regular expression listed one per line in
scripts/release_forbidden.local.txt, a local file that is not committed: put customer names there) and, for the Cortex platform
package, any playbook task, script command call, list or document that still names an item that was left out.

Before anything is built, the shared code block is injected (scripts/inject_common.py) and the XSOAR 6 pack's generated items are
generated: the automation GuardianReasoningTurn (scripts/generate_turn.py, from the tick) and the "(no scheduling)" playbooks
(scripts/generate_session_playbooks.py, from the pack's playbooks). The generators run after the injector, because the generated
script carries the tick's copy of the shared block, and each is then run again with --check, so a build can never ship a stale
generated file. With --skip-inject the three steps only check: nothing in the tree is changed, and a file that is out of date fails the build.

Usage: python3 scripts/build_release.py [--out release] [--edition xsoar|xsiam|platform|all] [--skip-inject] [--sdk PATH]
       (demisto-sdk: --sdk, else $DEMISTO_SDK, else .venv/bin/demisto-sdk, else demisto-sdk on the PATH)
       (--out may be any folder, inside the repository or not: it must be new, empty, or hold only the Guardian-*.zip and
        Guardian-*.zip.sha256 files an earlier build wrote, which are deleted one by one; any other entry fails the build before it starts)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
#: pack folder name -> marketplace tag every item in it must carry
PACKS = {"Guardian": "xsoar", "GuardianXSIAM": "marketplacev2"}
#: edition key -> what it is built from and how it is named and documented
EDITIONS = {
    "xsoar": {"pack": "Guardian", "label": "XSOAR", "guide": "xsoar/README.md", "manual": "xsoar/MANUAL_UPLOAD.md", "runbook": "OPERATOR_RUNBOOK.md",
              "zip": "Guardian", "pack_name": None, "docs": ["GUARDIAN_GUIDE.md", "GUARDIAN_LLM_CHAT_CONTRACT.md", "MODEL_SETUP.md", "CONTENT_REFERENCE.md"],
              "overview": True, "jobs": True, "adopt": False, "subset": False},
    "xsiam": {"pack": "GuardianXSIAM", "label": "XSIAM", "guide": "xsiam/README.md", "manual": "xsiam/MANUAL_UPLOAD.md", "runbook": "CORTEX_XSIAM_RUNBOOK.md",
              "zip": "GuardianXSIAM", "pack_name": "Guardian for Cortex XSIAM", "docs": ["GUARDIAN_GUIDE.md", "GUARDIAN_LLM_CHAT_CONTRACT.md", "MODEL_SETUP.md", "CONTENT_REFERENCE.md"],
              "overview": True, "jobs": True, "adopt": True, "subset": False},
    "platform": {"pack": "GuardianXSIAM", "label": "Cortex-Platform", "guide": "cortex-platform/README.md", "manual": "cortex-platform/MANUAL_UPLOAD.md",
                 "runbook": "CORTEX_PLATFORM_RUNBOOK.md", "zip": "GuardianCortexPlatform", "pack_name": "Guardian for the Cortex platform",
                 "docs": ["GUARDIAN_GUIDE.md", "GUARDIAN_LLM_CHAT_CONTRACT.md", "MODEL_SETUP.md", "CONTENT_REFERENCE.md"],
                 #: the guide and the content reference describe the full Cortex XSIAM edition. This package ships them as copies with a
                 #: preface that says what does not apply (see platform_copy), and the reference check leaves them alone: they name the left-out
                 #: items on purpose, and the preface says so
                 "cut_docs": ("GUARDIAN_GUIDE.md", "CONTENT_REFERENCE.md"),
                 "overview": False, "jobs": False, "adopt": True, "subset": True},
}

#: Model integrations that also sit alone in the package's integrations/ folder, for a server that is upgraded by importing one
#: integration file (the OpenAI-compatible one runs on a server whose other scripts are unchanged). Every provider integration is in the pack zip.
STANDALONE_INTEGRATIONS = ("GuardianFoundry", "GuardianGLM", "GuardianOpenAI")

#: What the Cortex platform package leaves out. A platform tenant has no layouts, no Jobs and no indicator types, so the folders
#: below go, together with the items that exist only to serve them. Each name was found by reading the code that calls it, not
#: from its name: for example GuardianLayoutRecommendedActions stays, because the GuardianApprovalGate playbook runs it, and the
#: scripts GuardianHousekeeping, GuardianCaseCapture, GuardianEvalHarvest and GuardianEval stay, because the playbooks that left
#: with the Jobs say the automation runs by hand just as well.
PLATFORM_LEFT_OUT = {
    "folders": ("Layouts", "Jobs", "IndicatorTypes", "IndicatorFields"),
    #: the dynamic sections of the two layouts, and the report page (the report is also posted as a War Room note). The tool-call
    #: ledger and the trace sections stay: `!guardian-ledger` and `!guardian-trace` run them in their markdown form
    "layout_scripts": ("GuardianLayoutAssessment", "GuardianLayoutAssessmentFindings", "GuardianLayoutAssessmentStory",
                       "GuardianLayoutSocAgentMemory", "GuardianLayoutSocAgentPersona", "GuardianLayoutSocAgentTools"),
    #: the action buttons of the Agent Run layout (the same actions are War Room commands: guardian-approve, guardian-deny,
    #: guardian-compact and guardian-killswitch)
    "button_scripts": ("GuardianButtonApprove", "GuardianButtonApproveCredential", "GuardianButtonCompact", "GuardianButtonDeny",
                       "GuardianButtonPause", "GuardianButtonReply", "GuardianButtonResume"),
    #: the SOC Agent indicator flow: the buttons and sections of the SOC Agent layout, the investigation it creates from the
    #: SOC_Agent indicator, and the refresh that creates the runtime allowlist its Apply Policy button writes
    "soc_agent_scripts": ("GuardianSocAgentApplyToolPolicy", "GuardianSocAgentCreateInvestigation", "GuardianSocAgentExportConfiguration",
                          "GuardianSocAgentReadiness", "GuardianSocAgentReadinessCheck", "GuardianSocAgentSetState",
                          "GuardianSocAgentValidateToolPolicy", "GuardianToolRegistryRefresh"),
    #: playbooks that exist only to give a Job something to run
    "job_playbooks": ("GuardianCaseCapture", "GuardianEvalHarvest", "GuardianEvalScore", "GuardianHousekeeping"),
}
#: the layout an issue type points at; the issue types stay, so the reference is removed from them
PLATFORM_LAYOUT_NAMES = ("GuardianAgentRunLayout", "GuardianSocAgentLayout")


def platform_copy(text: str, names: set[str]) -> str:
    """The text of a document that covers all three editions as the Cortex platform package ships it: the same text with a short
    preface right under its title, which says that this package is a subset and lists what is not part of it. The list comes from the
    build's own left-out names."""
    preface = (
        "> **Cortex platform package.** This document covers all three editions (XSOAR 6, Cortex XSIAM and the Cortex platform), and "
        "this package is a subset of the full Cortex XSIAM edition. The layouts, the Jobs, the indicator type and its fields, and these "
        "automations and playbooks are not part of it: "
        + ", ".join(f"`{name}`" for name in sorted(names))
        + ". Where the text is about one of them, it does not apply here.")
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if line.startswith("# "):
            return "\n".join(lines[:index + 1] + ["", preface] + lines[index + 1:])
    return preface + "\n\n" + text


def left_out_scripts() -> set[str]:
    return set(PLATFORM_LEFT_OUT["layout_scripts"]) | set(PLATFORM_LEFT_OUT["button_scripts"]) | set(PLATFORM_LEFT_OUT["soc_agent_scripts"])


#: patterns that must never appear in a release file
GENERIC_FORBIDDEN = [
    r"\.xdr\.[a-z]{2,4}\.paloaltonetworks\.com",
    r"api-[a-z0-9-]+\.xdr\.",
    r"(?i)\bsshpass\b",
    r"/Users/[A-Za-z0-9._-]+/",
    r"(?i)\b(?:api[_-]?key|secret|password)\s*[:=]\s*['\"][A-Za-z0-9+/=_-]{16,}['\"]",
]
LOCAL_FORBIDDEN_FILE = ROOT / "scripts" / "release_forbidden.local.txt"
EMAIL_ALLOW: set[str] = set()
TEXT_SUFFIXES = {".yml", ".yaml", ".json", ".md", ".txt", ".py", ".ps1"}


def fail(message: str) -> None:
    print(f"\nBUILD FAILED: {message}", file=sys.stderr)
    sys.exit(1)


def sdk_command(explicit: str | None = None) -> list[str]:
    if explicit:
        return [explicit]
    if os.environ.get("DEMISTO_SDK"):
        return [os.environ["DEMISTO_SDK"]]
    venv = ROOT / ".venv" / "bin" / "demisto-sdk"
    return [str(venv)] if venv.exists() else ["demisto-sdk"]


def pack_version(pack: str) -> str:
    return json.loads((ROOT / "Packs" / pack / "pack_metadata.json").read_text())["currentVersion"]


def forbidden_patterns() -> list[re.Pattern]:
    patterns = list(GENERIC_FORBIDDEN)
    if LOCAL_FORBIDDEN_FILE.exists():
        patterns += [ln.strip() for ln in LOCAL_FORBIDDEN_FILE.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    else:
        print("note: scripts/release_forbidden.local.txt not found; only the generic checks run (add customer names there)")
    return [re.compile(p) for p in patterns]


def scan_text(label: str, text: str, patterns: list[re.Pattern]) -> list[str]:
    hits = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            if match.group(0) in EMAIL_ALLOW:
                continue
            hits.append(f"{label}: matches /{pattern.pattern[:40]}/ at '{match.group(0)[:50]}'")
            break
    return hits


def source_names(pack: str) -> dict[str, set[str]]:
    """The ids of the items in a pack folder, by kind, read from the files themselves."""
    src = ROOT / "Packs" / pack
    names: dict[str, set[str]] = {"scripts": set(), "playbooks": set(), "layouts": set(), "jobs": set(), "indicator_fields": set(), "indicator_types": set()}
    for f in (src / "Scripts").glob("*/*.yml"):
        names["scripts"].add(yaml.safe_load(f.read_text())["commonfields"]["id"])
    for f in (src / "Playbooks").glob("playbook-*.yml"):
        names["playbooks"].add(yaml.safe_load(f.read_text())["id"])
    for kind, folder, prefix in (("layouts", "Layouts", "layoutscontainer-"), ("jobs", "Jobs", "job-"), ("indicator_fields", "IndicatorFields", ""),
                                 ("indicator_types", "IndicatorTypes", "reputation-")):
        if (src / folder).is_dir():
            for f in (src / folder).glob("*.json"):
                body = json.loads(f.read_text())
                names[kind].add(str(body.get("id") or body.get("name") or f.stem))
    return names


def expected_counts(pack: str, edition: str | None = None) -> dict[str, int]:
    src = ROOT / "Packs" / pack
    counts = {
        "Integrations": len([d for d in (src / "Integrations").iterdir() if d.is_dir()]),
        "Scripts": len([d for d in (src / "Scripts").iterdir() if d.is_dir()]),
        "Playbooks": len(list((src / "Playbooks").glob("playbook-*.yml"))),
        "Lists": len(list((src / "Lists").glob("list-*.json"))),
        "Jobs": len(list((src / "Jobs").glob("job-*.json"))),
        "Layouts": len(list((src / "Layouts").glob("layoutscontainer-*.json"))),
        "IndicatorTypes": len(list((src / "IndicatorTypes").glob("*.json"))),
        "IndicatorFields": len(list((src / "IndicatorFields").glob("*.json"))),
    }
    if edition and EDITIONS[edition]["subset"]:
        counts["Scripts"] -= len(left_out_scripts())
        counts["Playbooks"] -= len(PLATFORM_LEFT_OUT["job_playbooks"])
        for folder in PLATFORM_LEFT_OUT["folders"]:
            counts[folder] = 0
    return counts


def shared_task_id_problems(zf: zipfile.ZipFile) -> list[str]:
    """One message per task id that two playbooks of the package use, for ``taskid`` and for the inner ``task.id``. The server keeps one
    task definition per id across all playbooks, so two playbooks that share an id are given each other's task."""
    owners: dict[tuple[str, str], list[str]] = {}
    for n in zf.namelist():
        if not (n.startswith("Playbooks/") and n.endswith(".yml")):
            continue
        body = yaml.safe_load(zf.read(n)) or {}
        label = str(body.get("name") or body.get("id") or n)
        for task in (body.get("tasks") or {}).values():
            for field, ident in (("taskid", task.get("taskid")), ("task.id", (task.get("task") or {}).get("id"))):
                if ident and label not in owners.setdefault((field, str(ident)), []):
                    owners[(field, str(ident))].append(label)
    return [f"playbooks '{labels[0]}' and '{labels[1]}' share the {field} {ident}" + (f" (and {len(labels) - 2} more)" if len(labels) > 2 else "")
            for (field, ident), labels in sorted(owners.items()) if len(labels) > 1]


def task_key_problems(zf: zipfile.ZipFile) -> list[str]:
    """One message per task of a playbook of the package whose top-level ``id`` is not its key in ``tasks``. The server keys a running
    task by that id, so two tasks with the same id overwrite one another in the incident's copy of the playbook."""
    problems: list[str] = []
    for n in zf.namelist():
        if not (n.startswith("Playbooks/") and n.endswith(".yml")):
            continue
        body = yaml.safe_load(zf.read(n)) or {}
        label = str(body.get("name") or body.get("id") or n)
        problems += [f"playbook '{label}': the task with key {key} has the id {task.get('id')}"
                     for key, task in (body.get("tasks") or {}).items() if str(task.get("id")) != str(key)]
    return problems


def verify_zip(pack: str, marketplace: str, zip_path: Path, patterns: list[re.Pattern], edition: str | None = None) -> dict[str, int]:
    zf = zipfile.ZipFile(zip_path)
    names = zf.namelist()
    problems: list[str] = []
    # 1. unified: no loose code, image or description files under Integrations/ or Scripts/
    for n in names:
        if n.startswith(("Integrations/", "Scripts/")) and not n.endswith("/"):
            if not n.endswith(".yml"):
                problems.append(f"{n}: not a unified YAML (only .yml allowed under Integrations/ and Scripts/)")
    # 2. every integration and script has code embedded
    for n in names:
        if n.startswith("Integrations/") and n.endswith(".yml"):
            body = yaml.safe_load(zf.read(n))
            if not (body.get("script") or {}).get("script", "").strip() or (body["script"]["script"].strip() == "-"):
                problems.append(f"{n}: integration has no embedded script")
            if not body.get("image"):
                problems.append(f"{n}: integration has no embedded image")
        if n.startswith("Scripts/") and n.endswith(".yml"):
            body = yaml.safe_load(zf.read(n))
            if not isinstance(body.get("script"), str) or body["script"].strip() in ("", "-"):
                problems.append(f"{n}: script has no embedded code")
    # 3. counts match the source folders (less what the Cortex platform package leaves out)
    want = expected_counts(pack, edition)
    got = {
        "Integrations": len([n for n in names if n.startswith("Integrations/") and n.endswith(".yml")]),
        "Scripts": len([n for n in names if n.startswith("Scripts/") and n.endswith(".yml")]),
        "Playbooks": len([n for n in names if n.startswith("Playbooks/") and n.endswith(".yml")]),
        "Lists": len([n for n in names if n.startswith("Lists/") and n.endswith(".json")]),
        "Jobs": len([n for n in names if n.startswith("Jobs/") and n.endswith(".json")]),
        "Layouts": len([n for n in names if n.startswith("Layouts/") and n.endswith(".json")]),
        "IndicatorTypes": len([n for n in names if n.startswith("IndicatorTypes/") and n.endswith(".json")]),
        "IndicatorFields": len([n for n in names if n.startswith("IndicatorFields/") and n.endswith(".json")]),
    }
    for kind, count in want.items():
        if got[kind] != count:
            problems.append(f"{kind}: expected {count}, zip has {got[kind]}")
    # 4. marketplace tags
    for n in names:
        if n.endswith((".yml", ".json")) and n.split("/")[0] in {"Integrations", "Scripts", "Playbooks", "Lists", "Jobs", "Layouts", "IncidentFields", "IncidentTypes"}:
            raw = zf.read(n)
            body = yaml.safe_load(raw)
            tags = body.get("marketplaces") if isinstance(body, dict) else None
            if tags is not None and marketplace not in tags:
                problems.append(f"{n}: marketplaces {tags} does not include {marketplace}")
    # 5. no two playbooks share a task id
    problems += shared_task_id_problems(zf)
    problems += task_key_problems(zf)
    # 6. forbidden text
    for n in names:
        if Path(n).suffix in TEXT_SUFFIXES:
            problems += scan_text(n, zf.read(n).decode("utf-8", errors="replace"), patterns)
    if problems:
        fail(f"{zip_path.name} failed verification:\n  - " + "\n  - ".join(problems[:40]))
    print(f"  verified {zip_path.name}: {got['Integrations']} integrations, {got['Scripts']} automations, {got['Playbooks']} playbooks, "
          f"{got['Lists']} lists, {got['Jobs']} jobs, {got['Layouts']} layouts, {got['IndicatorTypes']} indicator types, "
          f"{got['IndicatorFields']} indicator fields; all unified; no forbidden text")
    return got


def set_pack_name(zip_path: Path, name: str) -> None:
    """Patch the pack's display name in pack_metadata.json and metadata.json; the pack id stays GuardianXSIAM."""
    with zipfile.ZipFile(zip_path) as zf:
        entries = {n: zf.read(n) for n in zf.namelist()}
    for member in ("pack_metadata.json", "metadata.json"):
        body = json.loads(entries[member])
        body["name"] = name
        entries[member] = (json.dumps(body, indent=4, ensure_ascii=False) + "\n").encode()
    rewrite_zip(zip_path, entries)


def rewrite_zip(zip_path: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as out:
        for n in sorted(entries):
            out.writestr(n, entries[n])


def make_platform_subset(zip_path: Path) -> dict[str, list[str]]:
    """Cut the Cortex platform pack out of the full Cortex pack zip.

    Leaves out PLATFORM_LEFT_OUT, rewrites metadata.json to match, and removes the layout reference from the issue types (they
    stay; a platform tenant holds them, but not the layouts). Lists, settings and every script that stays are byte for byte
    the full edition's, so both Cortex editions behave the same at runtime. Returns what was removed, by kind.
    """
    drop_scripts, drop_playbooks = left_out_scripts(), set(PLATFORM_LEFT_OUT["job_playbooks"])
    with zipfile.ZipFile(zip_path) as zf:
        entries = {n: zf.read(n) for n in zf.namelist()}
    removed: dict[str, list[str]] = {"scripts": [], "playbooks": [], "folders": []}
    for n in list(entries):
        top = n.split("/")[0]
        if n.endswith("/"):
            if top in PLATFORM_LEFT_OUT["folders"]:
                del entries[n]
            continue
        if top in PLATFORM_LEFT_OUT["folders"]:
            removed["folders"].append(n)
            del entries[n]
        elif top == "Scripts" and n.endswith(".yml") and yaml.safe_load(entries[n])["commonfields"]["id"] in drop_scripts:
            removed["scripts"].append(n)
            del entries[n]
        elif top == "Playbooks" and n.endswith(".yml") and yaml.safe_load(entries[n])["id"] in drop_playbooks:
            removed["playbooks"].append(n)
            del entries[n]
    # the pack's release notes describe the layouts and Jobs of the full pack; the platform package carries its changes in its docs
    for n in [n for n in entries if n.startswith("ReleaseNotes/")]:
        del entries[n]
    meta = json.loads(entries["metadata.json"])
    for key in list(meta["contentItems"]):
        if key in ("job", "layoutscontainer", "layout", "indicatorfield", "reputation", "indicatortype"):
            del meta["contentItems"][key]
    meta["contentItems"]["automation"] = [i for i in meta["contentItems"]["automation"] if i["name"] not in drop_scripts]
    meta["contentItems"]["playbook"] = [i for i in meta["contentItems"]["playbook"] if i["name"] not in drop_playbooks]
    entries["metadata.json"] = (json.dumps(meta, indent=4, ensure_ascii=False) + "\n").encode()
    for n in [n for n in entries if n.startswith("IncidentTypes/") and n.endswith(".json")]:
        body = json.loads(entries[n])
        if body.get("layout") in PLATFORM_LAYOUT_NAMES:
            body["layout"] = ""
        entries[n] = (json.dumps(body, indent=4, ensure_ascii=False) + "\n").encode()
    rewrite_zip(zip_path, entries)
    return removed


def left_out_names(pack: str) -> set[str]:
    """Names of the items the platform package leaves out that no remaining item shares. A Job, a playbook and a script can carry
    the same name (GuardianHousekeeping is all three); the name is left out only when nothing that stays has it."""
    full = source_names(pack)
    leftover = set(full["scripts"]) - left_out_scripts() | set(full["playbooks"]) - set(PLATFORM_LEFT_OUT["job_playbooks"])
    # the indicator type is called "SOC Agent", which is also plain prose, so only its fields (named by id) are checked for
    out = left_out_scripts() | set(PLATFORM_LEFT_OUT["job_playbooks"]) | full["layouts"] | full["jobs"] | full["indicator_fields"]
    out |= set(PLATFORM_LAYOUT_NAMES)
    return {n for n in out if n and n not in leftover}


#: the call forms that run a command by name
CALL_PATTERN = r"""(?:executeCommand|guardian_execute|execute_command)\(\s*["']{}["']"""


def references_to_left_out(zip_path: Path, names: set[str], docs: dict[str, str], scripts: set[str] | None = None,
                           playbooks: set[str] | None = None) -> list[str]:
    """Every place in the package that still names an item that was left out: a playbook task, a command a script or an
    integration runs, a list or a document. Names are whole words. Entries of the deny lists (guardian_tool_denylist and the deny
    entries of guardian_policy) are exempt: a deny entry for a command that does not exist is inert, and removing it would only
    loosen the chokepoint's text, never the chokepoint.

    `scripts` and `playbooks` are the full sets of dropped automations and playbooks. A task or a call is checked against them even
    when an item that stays has the same name (the script GuardianHousekeeping stays, the playbook of that name does not): a task
    that runs a dropped script, or starts a dropped playbook, is a reference whatever else carries the name."""
    scripts = left_out_scripts() if scripts is None else scripts
    playbooks = set(PLATFORM_LEFT_OUT["job_playbooks"]) if playbooks is None else playbooks
    found: list[str] = []
    zf = zipfile.ZipFile(zip_path)
    word = {n: re.compile(r"(?<![A-Za-z0-9_])" + re.escape(n) + r"(?![A-Za-z0-9_])") for n in names}
    call = {n: re.compile(CALL_PATTERN.format(re.escape(n))) for n in scripts}
    for n in zf.namelist():
        if n.endswith("/"):
            continue
        top = n.split("/")[0]
        if top == "Playbooks" and n.endswith(".yml"):
            raw = zf.read(n).decode("utf-8", errors="replace")
            body = yaml.safe_load(raw)
            for tid, task in (body.get("tasks") or {}).items():
                spec = task.get("task") or {}
                for field in ("script", "scriptName"):
                    value = str(spec.get(field) or "").removeprefix("|||")
                    if value in scripts:
                        found.append(f"{n}: task {tid} runs the script {value}")
                for field in ("playbookName", "playbookId"):
                    value = str(spec.get(field) or task.get(field) or "")
                    if value in playbooks:
                        found.append(f"{n}: task {tid} starts the playbook {value}")
            for name in names:
                if word[name].search(raw):
                    found.append(f"{n}: names {name}")
        elif top in ("Scripts", "Integrations") and n.endswith(".yml"):
            body = yaml.safe_load(zf.read(n))
            code = body.get("script") if top == "Scripts" else (body.get("script") or {}).get("script")
            code = code if isinstance(code, str) else ""
            for name in scripts:
                if call[name].search(code):
                    found.append(f"{n}: runs the command {name}")
        elif top in ("Lists", "IncidentTypes", "IncidentFields", "Widgets", "Dashboards", "XSIAMDashboards", "ReleaseNotes") or n == "README.md":
            text = zf.read(n).decode("utf-8", errors="replace")
            if n == "Lists/list-guardian_tool_denylist.json":
                text = ""
            elif n == "Lists/list-guardian_policy.json":
                policy = json.loads(json.loads(text)["data"])
                text = json.dumps({k: v for k, v in policy.items() if v != "deny"}) if isinstance(policy, dict) else text
            for name in names:
                if word[name].search(text):
                    found.append(f"{n}: names {name}")
    for label, text in docs.items():
        for name in names:
            if word[name].search(text):
                found.append(f"{label}: names {name}")
    return found


def stage_package(stage: Path, edition: str, pack_zip: Path, patterns: list[re.Pattern], left_out: set[str] | None = None) -> None:
    """Lay out one edition's customer package under `stage`."""
    ed = EDITIONS[edition]
    pack = ed["pack"]
    (stage / "pack").mkdir(parents=True)
    shutil.copyfile(pack_zip, stage / "pack" / f"{ed['zip']}-{pack_version(pack)}.zip")
    tools = stage / "tools"
    tools.mkdir()
    shutil.copyfile(ROOT / "scripts" / "install_pack.py", tools / "install_pack.py")
    if ed["jobs"]:
        shutil.copyfile(ROOT / "scripts" / "deploy_jobs.py", tools / "create_jobs.py")
        (tools / "jobs").mkdir(parents=True)
        for job in sorted((ROOT / "Packs" / pack / "Jobs").glob("job-*.json")):
            shutil.copyfile(job, tools / "jobs" / job.name)
    zf = zipfile.ZipFile(pack_zip)
    if ed["adopt"]:
        shutil.copyfile(ROOT / "scripts" / "adopt_playbooks.py", tools / "adopt_playbooks.py")
        (tools / "playbooks").mkdir()
        for n in zf.namelist():
            if n.startswith("Playbooks/") and n.endswith(".yml"):
                (tools / "playbooks" / Path(n).name).write_bytes(zf.read(n))
    (stage / "integrations").mkdir()
    for integration in STANDALONE_INTEGRATIONS:
        (stage / "integrations" / f"integration-{integration}-{ed['label']}.yml").write_bytes(zf.read(f"Integrations/integration-{integration}.yml"))
    (stage / "docs").mkdir()
    for name in ed["docs"] + [ed["runbook"]]:
        if name in ed.get("cut_docs", ()):
            (stage / "docs" / name).write_text(platform_copy((ROOT / "docs" / name).read_text(), left_out_names(pack)))
        else:
            shutil.copyfile(ROOT / "docs" / name, stage / "docs" / name)
    if ed["overview"]:
        shutil.copyfile(ROOT / "README.md", stage / "docs" / "OVERVIEW.md")
    # the install guide sits at the package root, so its links (relative to docs/<edition> in the repository) are re-pointed
    guide = (ROOT / "docs" / ed["guide"]).read_text().replace("](../", "](docs/")
    (stage / "README.md").write_text(guide)
    # links that only work inside the repository (the other edition's guide, files outside docs/) become plain text
    for md in stage.rglob("*.md"):
        text = md.read_text()

        def _drop_dead(match: re.Match) -> str:
            target = match.group(2).split("#")[0]
            if not target or target.startswith(("http://", "https://", "mailto:")) or (md.parent / target).exists():
                return match.group(0)
            return match.group(1)

        md.write_text(re.sub(r"\[([^\]]+)\]\(([^)]*)\)", _drop_dead, text))
    problems = []
    for f in stage.rglob("*"):
        if f.is_file() and f.suffix in TEXT_SUFFIXES:
            problems += scan_text(str(f.relative_to(stage)), f.read_text(errors="replace"), patterns)
    if problems:
        fail("package files failed the forbidden-text check:\n  - " + "\n  - ".join(problems[:30]))
    lines = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(stage)}" for f in sorted(stage.rglob("*")) if f.is_file()]
    (stage / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def package_docs(stage: Path, edition: str | None = None) -> dict[str, str]:
    """The text files of a staged package for the reference check, without the documents the edition exempts (`cut_docs`: they
    name the left-out items on purpose and say so in their preface)."""
    exempt = {f"docs/{name}" for name in EDITIONS[edition].get("cut_docs", ())} if edition else set()
    return {str(f.relative_to(stage)): f.read_text(errors="replace") for f in stage.rglob("*") if f.is_file() and f.suffix in (".md", ".txt", ".py", ".json", ".yml")
            and "pack" not in f.relative_to(stage).parts[:1] and f.relative_to(stage).parts[0] != "playbooks"
            and str(f.relative_to(stage)) not in exempt}


#: content types the console imports one file at a time; a Cortex platform tenant does not install widgets or dashboards
MANUAL_SKIP = {"xsoar": set(), "xsiam": {"Widgets", "Dashboards"}, "platform": {"Widgets", "Dashboards"}}


def stage_manual_package(stage: Path, edition: str, pack_zip: Path, patterns: list[re.Pattern]) -> None:
    """Lay out the file-by-file package: every item in the form the console's one-at-a-time upload expects.

    The console takes the file name as an item's name and the file text as its content. That is correct for unified
    integrations, automations and playbooks, but a pack's list file wraps the data (id, name, type, data), so each list
    is written here as a file that holds only its data, named exactly as the list must be named.
    """
    ed = EDITIONS[edition]
    stage.mkdir(parents=True)
    zf = zipfile.ZipFile(pack_zip)
    lists = []
    for n in sorted(zf.namelist()):
        parts = Path(n).parts
        if n.endswith("/") or parts[0] in ("metadata.json", "pack_metadata.json", "README.md", "ReleaseNotes", "Author_image.png", "DIVERGENCE.md"):
            continue
        if parts[0] in MANUAL_SKIP[edition] or parts[0] == "Jobs" or not n.endswith((".yml", ".json")):
            continue
        if parts[0] == "Lists":
            item = json.loads(zf.read(n))
            ext = "md" if item["type"] == "markdown" else "json"
            if item["name"].startswith("list-") or item["name"] != Path(n).stem.removeprefix("list-"):
                fail(f"list file {n} has an unexpected name {item['name']!r}")
            (stage / "Lists").mkdir(exist_ok=True)
            (stage / "Lists" / f"{item['name']}.{ext}").write_text(item["data"])
            lists.append(item["name"])
            continue
        dest = stage / n
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(zf.read(n))
    guide = (ROOT / "docs" / ed["manual"]).read_text()
    missing = [name for name in lists if f"`{name}`" not in guide]
    if missing or not lists:
        fail(f"{ed['manual']} does not describe these lists: {missing}")
    (stage / "README.md").write_text(guide.replace("](../", "](docs/"))
    shutil.copyfile(ROOT / "docs" / "MODEL_SETUP.md", stage / "MODEL_SETUP.md")
    for md in stage.rglob("*.md"):
        text = md.read_text()

        def _drop_dead(match: re.Match) -> str:
            target = match.group(2).split("#")[0]
            if not target or target.startswith(("http://", "https://", "mailto:")) or (md.parent / target).exists():
                return match.group(0)
            return match.group(1)

        md.write_text(re.sub(r"\[([^\]]+)\]\(([^)]*)\)", _drop_dead, text))
    problems = []
    for f in stage.rglob("*"):
        if f.is_file() and f.suffix in TEXT_SUFFIXES:
            problems += scan_text(str(f.relative_to(stage)), f.read_text(errors="replace"), patterns)
    if problems:
        fail("manual package files failed the forbidden-text check:\n  - " + "\n  - ".join(problems[:30]))
    lines = [f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(stage)}" for f in sorted(stage.rglob("*")) if f.is_file()]
    (stage / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def add_missing_xsiam_items(pack: str, pack_zip: Path) -> None:
    """demisto-sdk's pack zip leaves out XSIAMDashboards; add them from the pack folder so both packages carry them."""
    folder = ROOT / "Packs" / pack / "XSIAMDashboards"
    if not folder.is_dir():
        return
    with zipfile.ZipFile(pack_zip, "a", zipfile.ZIP_DEFLATED) as zf:
        present = set(zf.namelist())
        for f in sorted(folder.glob("*.json")):
            name = f"XSIAMDashboards/{f.name}"
            if name not in present:
                zf.write(f, name)


def item_counts(zip_path: Path) -> dict[str, int]:
    """How many items of each kind a pack zip holds (for the report at the end of the build)."""
    counts: dict[str, int] = {}
    for n in zipfile.ZipFile(zip_path).namelist():
        parts = n.split("/")
        if len(parts) > 1 and parts[1] and parts[0] not in ("ReleaseNotes",):
            counts[parts[0]] = counts.get(parts[0], 0) + 1
    return counts


#: The build steps that bring generated content up to date, in the order they must run (the generators read the injected tick).
BUILD_STEPS = ("inject_common.py", "generate_turn.py", "generate_session_playbooks.py")


def run_build_steps(check_only: bool) -> None:
    """Run the injector and the two generators in order, then confirm each finds nothing left to change."""
    for step in BUILD_STEPS:
        if not check_only:
            subprocess.run([sys.executable, str(ROOT / "scripts" / step)], cwd=ROOT, check=True)
        result = subprocess.run([sys.executable, str(ROOT / "scripts" / step), "--check"], cwd=ROOT, capture_output=True, text=True)
        if result.returncode != 0:
            fail(f"{step} --check: generated content is out of date\n{result.stdout[-1500:]}{result.stderr[-500:]}")


def out_folder_problem(out: Path) -> str | None:
    """Why `out` cannot be the output folder, or None. A folder that does not exist yet is fine; so is one that holds nothing but what this
    script writes (`Guardian-*.zip` and `Guardian-*.zip.sha256`, regular files). Anything else (a sub-folder, a link, any other file
    name) is refused by name, because the folder is cleaned before the build and a wrong path must never lose someone's files."""
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        return f"{out} exists and is not a folder; choose an empty or a new folder with --out"
    if not out.exists():
        return None
    for entry in sorted(out.iterdir(), key=lambda p: p.name):
        mine = entry.name.startswith("Guardian-") and entry.name.endswith((".zip", ".zip.sha256"))
        if entry.is_symlink() or not entry.is_file() or not mine:
            return (f"{entry} in the output folder is not a package this script wrote (Guardian-*.zip or Guardian-*.zip.sha256); "
                    "choose an empty or a new folder with --out")
    return None


def prepare_out_folder(out: Path) -> None:
    """Delete the packages an earlier build left in `out` (one file at a time: no folder is ever removed) and create the folder
    when it is missing. Call out_folder_problem first."""
    if out.exists():
        for entry in out.iterdir():
            entry.unlink()
    else:
        out.mkdir(parents=True)


def display_path(path: Path) -> str:
    """The path as the report shows it: relative to the repository when it is inside it, absolute when `--out` points elsewhere."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--out", default="release", help="output folder (default: release)")
    parser.add_argument("--edition", choices=[*EDITIONS, "all"], default="all")
    parser.add_argument("--skip-inject", action="store_true",
                        help="do not run scripts/inject_common.py and the generators first; only check that nothing is out of date")
    parser.add_argument("--sdk", help="path to demisto-sdk (default: $DEMISTO_SDK, .venv/bin/demisto-sdk, or the PATH)")
    args = parser.parse_args()
    out = (ROOT / args.out).resolve()
    patterns = forbidden_patterns()
    editions = list(EDITIONS) if args.edition == "all" else [args.edition]

    problem = out_folder_problem(out)
    if problem:
        fail(problem)
    run_build_steps(check_only=args.skip_inject)
    prepare_out_folder(out)

    packages = []
    summary = []
    full_zips: dict[str, Path] = {}
    with tempfile.TemporaryDirectory() as tmp:
        for edition in editions:
            ed = EDITIONS[edition]
            pack, marketplace = ed["pack"], PACKS[ed["pack"]]
            version = pack_version(pack)
            print(f"\n{pack} {version} ({marketplace}) -> {ed['label']}")
            work = Path(tmp) / edition
            work.mkdir()
            if pack not in full_zips:
                result = subprocess.run(sdk_command(args.sdk) + ["zip-packs", "-i", f"Packs/{pack}", "-o", str(work / "sdk")], cwd=ROOT, capture_output=True, text=True)
                built = work / "sdk" / "uploadable_packs" / f"{pack}.zip"
                if result.returncode != 0 or not built.exists():
                    fail(f"demisto-sdk zip-packs failed for {pack}:\n{result.stdout[-1500:]}\n{result.stderr[-1500:]}")
                full = Path(tmp) / f"{pack}-full.zip"
                shutil.copyfile(built, full)
                add_missing_xsiam_items(pack, full)
                full_zips[pack] = full
            pack_zip = work / f"{pack}-{version}.zip"
            shutil.copyfile(full_zips[pack], pack_zip)
            if ed["subset"]:
                removed = make_platform_subset(pack_zip)
                print(f"  left out: {len(removed['scripts'])} automations, {len(removed['playbooks'])} playbooks, "
                      f"{len(removed['folders'])} files of {', '.join(PLATFORM_LEFT_OUT['folders'])}")
            if ed["pack_name"]:
                set_pack_name(pack_zip, ed["pack_name"])
            counts = verify_zip(pack, marketplace, pack_zip, patterns, edition)

            name = f"Guardian-{ed['label']}-v{version}"
            stage = work / name
            stage_package(stage, edition, pack_zip, patterns)
            if ed["subset"]:
                names = left_out_names(pack)
                problems = references_to_left_out(pack_zip, names, package_docs(stage, edition))
                if problems:
                    fail("the Cortex platform package still names items it leaves out:\n  - " + "\n  - ".join(problems[:60]))
                print(f"  reference check: no playbook task, command call, list or document names any of the {len(names)} items left out")
            bundle = out / f"{name}.zip"
            with zipfile.ZipFile(bundle, "w", zipfile.ZIP_DEFLATED) as zout:
                for f in sorted(stage.rglob("*")):
                    if f.is_file():
                        zout.write(f, f"{name}/{f.relative_to(stage)}")
            digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
            (out / f"{bundle.name}.sha256").write_text(f"{digest}  {bundle.name}\n")
            packages.append((bundle, digest))

            manual_name = f"Guardian-{ed['label']}-Manual-Upload-v{version}"
            manual_stage = work / manual_name
            stage_manual_package(manual_stage, edition, pack_zip, patterns)
            if ed["subset"]:
                # the items in the manual package are the pack zip's own (checked above): only its guides are new text
                guides = {f.name: f.read_text(errors="replace") for f in manual_stage.glob("*.md")}
                problems = references_to_left_out(pack_zip, left_out_names(pack), guides)
                if problems:
                    fail("the Cortex platform manual package still names items it leaves out:\n  - " + "\n  - ".join(problems[:60]))
            manual_bundle = out / f"{manual_name}.zip"
            with zipfile.ZipFile(manual_bundle, "w", zipfile.ZIP_DEFLATED) as zout:
                for f in sorted(manual_stage.rglob("*")):
                    if f.is_file():
                        zout.write(f, f"{manual_name}/{f.relative_to(manual_stage)}")
            manual_digest = hashlib.sha256(manual_bundle.read_bytes()).hexdigest()
            (out / f"{manual_bundle.name}.sha256").write_text(f"{manual_digest}  {manual_bundle.name}\n")
            packages.append((manual_bundle, manual_digest))
            summary.append((ed["label"], item_counts(pack_zip), sum(1 for f in manual_stage.rglob("*") if f.is_file() and f.name != "SHA256SUMS")))

    for bundle, digest in packages:
        print(f"\nRelease package: {display_path(bundle)} ({bundle.stat().st_size / 1024:.0f} KB)")
        print(f"sha256 {digest}")
    print("\nItems per pack (folder in the pack zip: items), and files in the manual-upload package")
    for label, counts, manual_files in summary:
        print(f"  {label}: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + f"; manual-upload files {manual_files}")


if __name__ == "__main__":
    main()
