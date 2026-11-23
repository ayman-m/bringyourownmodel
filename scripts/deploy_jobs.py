#!/usr/bin/env python3
"""Create/update Guardian scheduled Jobs on XSOAR 6 via the REST API (standard library only, Python 3.8 or later).

Why this exists (skill gotcha #23): on XSOAR 6.14.0 neither a content-pack zip
install nor `demisto-sdk upload` actually creates a Job on the server -- the Job
JSON ships in the pack for `validate`/git, but the live object is only created
by a raw `POST /jobs`, which additionally requires a `startDate` the pack JSON
omits. `demisto-sdk upload -z` (scripts/deploy.sh) therefore delivers every
OTHER content type; this script closes the Jobs gap.

`POST /jobs` is upsert-by-object, not by-name, so posting a Job without the
existing id/version creates a DUPLICATE. We search by name first and merge the
server's id/version onto our payload (the JobCreator pattern) so re-running is
idempotent. When the search itself fails, that Job is skipped and counted as a failure: nothing is created while it is not known whether
the Job already exists, because a second, enabled housekeeping Job would run beside the first.

GuardianHousekeeping is created ENABLED: it is the only thing that expires pending approvals, rotates the audit list, reaps old memory rows and
watches for stalled runs, and a tenant without it runs none of that. Add --no-housekeeping to create it disabled. Every other Job is created
DISABLED, so nothing else runs before you choose. A Job is disabled with its writable `forceDisable` flag, the one the console's own "disable"
action flips and the one the pack's GuardianJobGuard sets; the script then reads the Job back and says if it is still enabled.
--enable creates the other Jobs enabled (scheduled) too, except GuardianIntakeSweep, which works through the incident queue with a model and
costs tokens every run: add --enable-intake-sweep for that one too. A Job that already exists keeps its on/off state, whatever the default
above, unless --enable is given.

The server and the API key: DEMISTO_BASE_URL and DEMISTO_API_KEY from the environment (deploy.sh sources .env before calling this). When
one is missing the script asks: the server as an IP address, a host name or a URL (it becomes https://...), the key at a hidden prompt.
The key is never taken from the command line, printed, logged or stored. A server with a self-signed or an internal certificate needs
--skip-certificate-check (DEMISTO_VERIFY_SSL=false does the same).
"""

from __future__ import annotations

import argparse
import getpass
import glob
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request

# GUARDIAN_PACK selects the pack whose Jobs are deployed ("Guardian" for XSOAR 6, "GuardianXSIAM" for Cortex platform).
PACK = os.environ.get("GUARDIAN_PACK", "Guardian")
# GUARDIAN_JOBS_DIR points at a folder of job-*.json files instead. In a release download the folder `jobs` sits next to this script
# (tools/jobs), and is used when the variable is not set.
JOBS_DIR = os.environ.get("GUARDIAN_JOBS_DIR") or (
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "jobs") if os.path.isdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "jobs")) else None)
JOBS_GLOB = os.path.join(JOBS_DIR, "job-*.json") if JOBS_DIR else f"Packs/{PACK}/Jobs/job-*.json"
# GUARDIAN_SKIP_JOBS is a comma-separated list of job names to leave out (for example GuardianIntakeSweep on an
# Cortex platform tenant whose real issue queue should not be triaged by a model).
SKIP_JOBS = {n.strip() for n in os.environ.get("GUARDIAN_SKIP_JOBS", "").split(",") if n.strip()}
# A fixed, deterministic startDate -- the recurrence is driven by humanCron, not
# this value; it only needs to be a valid past timestamp so the scheduler arms.
DEFAULT_START_DATE = "2024-01-01T00:00:00Z"
# Tenant rule: at least a second between calls, so every call is followed by a pause (also when it fails).
PAUSE_SECONDS = 1.5
# The Job that reads the whole incident queue with a model: never enabled by --enable alone.
INTAKE_SWEEP = "GuardianIntakeSweep"
# The Job that does the maintenance nothing else does: created enabled unless --no-housekeeping is given.
HOUSEKEEPING = "GuardianHousekeeping"


def _normalise(text):
    """An IP address, a host name or a URL as https://host[:port]."""
    value = (text or "").strip()
    if not value:
        return ""
    if not re.match(r"(?i)^https?://", value):
        value = "https://" + value
    return value.rstrip("/")


def _client(skip_certificate_check=False):
    base = os.environ.get("DEMISTO_BASE_URL", "").strip()
    if not base:
        try:
            base = input("Server (IP address, host name or URL): ")
        except EOFError:
            base = ""
    base = _normalise(base)
    key = os.environ.get("DEMISTO_API_KEY", "").strip()
    if not key:
        try:
            key = getpass.getpass("API key (hidden): ").strip()
        except (EOFError, KeyboardInterrupt):
            key = ""
    if not base or not key:
        sys.exit("create_jobs: the server and the API key are needed (set DEMISTO_BASE_URL and DEMISTO_API_KEY, or type them when asked)")
    # Secure-by-default: TLS verification is ON unless DEMISTO_VERIFY_SSL is
    # explicitly set to a false-y value or --skip-certificate-check is given. A properly-provisioned server needs no override.
    verify = os.environ.get("DEMISTO_VERIFY_SSL", "true").lower() in ("true", "1", "yes") and not skip_certificate_check
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    headers = {"Authorization": key, "Content-Type": "application/json", "Accept": "application/json"}
    xsiam_id = os.environ.get("XSIAM_AUTH_ID")
    if xsiam_id:
        # Cortex platform: the standard key needs its numeric id, and the content API lives under /xsoar
        headers["x-xdr-auth-id"] = xsiam_id
        base += "/xsoar"
    return base, headers, ctx


def _mask(text, headers):
    key = headers.get("Authorization")
    return str(text).replace(key, "***") if key else str(text)


def _post(base, headers, ctx, path, body):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
            raw = resp.read().decode()
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            sys.exit("create_jobs: the server refused the API key (HTTP %d). Check the key, and that its user is an administrator." % exc.code)
        raise
    except (urllib.error.URLError, ssl.SSLError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
            sys.exit("create_jobs: the TLS certificate of the server was not accepted. If the server uses a self-signed or an internal "
                     "certificate, run again with --skip-certificate-check.")
        sys.exit("create_jobs: cannot reach the server: " + _mask(reason, headers))
    finally:
        time.sleep(PAUSE_SECONDS)
    return json.loads(raw) if raw.strip() else {}


def _all_jobs(base, headers, ctx):
    """Every Job object (no name query: a wildcard query matches nothing on XSOAR 6.14, so all are asked for)."""
    res = _post(base, headers, ctx, "/jobs/search", {"page": 0, "size": 200})
    return res.get("data") or res.get("jobs") or []


class SearchFailed(Exception):
    """The search for a Job did not answer: whether the Job exists is not known, so nothing may be created."""


def _find_existing(base, headers, ctx, name):
    """The existing job object (with id/version), or None when the search worked and found no such Job. A search that fails, or
    answers in a shape that cannot be read, raises SearchFailed: creating the Job then could add a second one beside it."""
    try:
        res = _post(base, headers, ctx, "/jobs/search", {"query": f'name:"{name}"', "page": 0, "size": 1})
    except SystemExit:
        raise
    except Exception as exc:
        raise SearchFailed(_mask(exc, headers))
    rows = res.get("data") if isinstance(res, dict) else None
    if rows is None and isinstance(res, dict):
        rows = res.get("jobs")
    if rows is None and isinstance(res, dict) and res.get("total") in (0, "0"):
        rows = []
    if not isinstance(rows, list):
        raise SearchFailed("the server answered in a shape this tool does not know")
    return rows[0] if rows else None


def _is_enabled(row):
    """Whether a Job object is enabled: its derived `schedulingStatus`, else `forceDisable`; None when neither is there."""
    status = str(row.get("schedulingStatus") or "").strip().lower()
    if status:
        return status == "enabled"
    if "forceDisable" in row:
        return not row.get("forceDisable")
    return None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Create or update the Guardian Jobs over the REST API. GuardianHousekeeping is created enabled; the other Jobs are created disabled.",
        epilog="The server and the key come from DEMISTO_BASE_URL and DEMISTO_API_KEY, or are asked for. The key is never an argument.")
    parser.add_argument("--enable", action="store_true", help="create the other Jobs enabled (scheduled) too, and enable the ones that exist; GuardianIntakeSweep stays disabled unless --enable-intake-sweep is also given")
    parser.add_argument("--no-housekeeping", action="store_true", help="create GuardianHousekeeping disabled (by default it is created enabled), and leave it out of --enable")
    parser.add_argument("--enable-intake-sweep", action="store_true", help="also enable GuardianIntakeSweep (it works through the incident queue with a model and costs tokens every run)")
    parser.add_argument("--skip-certificate-check", action="store_true", help="accept the server's TLS certificate whatever it is (a self-signed certificate)")
    args = parser.parse_args(argv)
    files = sorted(glob.glob(JOBS_GLOB))
    if not files:
        print("deploy_jobs: no Jobs/job-*.json to deploy")
        return 0
    base, headers, ctx = _client(args.skip_certificate_check)
    failures = 0
    wanted_enabled = {}
    for path in files:
        with open(path) as handle:
            job = json.load(handle)
        name = job.get("name") or job.get("id")
        if name in SKIP_JOBS:
            print(f"  - {name}: skipped (GUARDIAN_SKIP_JOBS)")
            continue
        job.setdefault("startDate", DEFAULT_START_DATE)
        try:
            existing = _find_existing(base, headers, ctx, name)
        except SearchFailed as exc:
            print(f"  [failed] {name}: could not look up whether it exists ({exc}); skipped, nothing was created or changed")
            failures += 1
            continue
        enable = args.enable and (name != INTAKE_SWEEP or args.enable_intake_sweep) and not (name == HOUSEKEEPING and args.no_housekeeping)
        on_when_new = enable or (name == HOUSEKEEPING and not args.no_housekeeping)
        if existing:
            # Merge server id/version so this is an UPDATE, not a duplicate create.
            job["id"] = existing.get("id", job.get("id"))
            job["version"] = existing.get("version", -1)
            # an operator's on/off choice is kept unless --enable says otherwise
            if enable:
                job["forceDisable"] = False
            else:
                state = _is_enabled(existing) if "forceDisable" not in existing else not existing["forceDisable"]
                if state is None:
                    # neither field tells: posting the Job could switch it on, so it is left exactly as found
                    print(f"  {name}: the server does not report whether it is enabled; left as found, nothing was sent")
                    continue
                job["forceDisable"] = not state
        else:
            job.setdefault("version", -1)
            job["forceDisable"] = not on_when_new
        wanted_enabled[name] = not job["forceDisable"]
        try:
            saved = _post(base, headers, ctx, "/jobs", job)
        except urllib.error.HTTPError as exc:
            print(f"  [failed] {name}: POST /jobs failed: HTTP {exc.code}")
            failures += 1
            continue
        except Exception as exc:
            print(f"  [failed] {name}: POST /jobs failed: {_mask(exc, headers)}")
            failures += 1
            continue
        # POST /jobs returns HTTP 200 even on a bad spec; the failure is an
        # envelope with id == 'editJobErr' (skill gotcha).
        if isinstance(saved, dict) and saved.get("id") == "editJobErr":
            print(f"  [failed] {name}: server rejected the job spec ({_mask(saved.get('error') or saved, headers)})")
            failures += 1
            continue
        verb = "updated" if existing else "created"
        print(f"  [ok] {name}: {verb} (id={saved.get('id') if isinstance(saved, dict) else '?'})")
    failures += _check_states(base, headers, ctx, wanted_enabled)
    if wanted_enabled.get(HOUSEKEEPING):
        print(f"\n{HOUSEKEEPING} is enabled: it is the only thing that expires pending approvals, rotates the audit list, reaps old memory rows "
              "and watches for stalled runs. To keep it off, disable it on the Jobs page, or create it with --no-housekeeping.")
    disabled = sorted(name for name, wanted in wanted_enabled.items() if not wanted)
    if disabled:
        print(f"\nDisabled: {', '.join(disabled)}. Enable the ones you want in the console (Jobs page, the Job, Enable). The README says which; "
              "GuardianIntakeSweep last, because it uses the model on every run.")
    return 1 if failures else 0


def _check_states(base, headers, ctx, wanted_enabled):
    """Read the Jobs back; a Job that should be disabled and is not gets one more update with forceDisable set. Returns the failures."""
    if not wanted_enabled:
        return 0
    failures = 0
    try:
        rows = {row.get("name"): row for row in _all_jobs(base, headers, ctx)}
    except SystemExit:
        raise
    except Exception as exc:
        print(f"  (could not read the Jobs back: {_mask(exc, headers)}; check their state in the console)")
        return 0
    for name, should_be_enabled in sorted(wanted_enabled.items()):
        row = rows.get(name)
        if row is None:
            print(f"  [failed] {name}: not listed after the update")
            failures += 1
            continue
        state = _is_enabled(row)
        if should_be_enabled or state is not True:
            print(f"  {name}: {'enabled' if state else 'disabled' if state is False else 'state not reported'}")
            continue
        row["forceDisable"] = True
        try:
            _post(base, headers, ctx, "/jobs", row)
            again = {r.get("name"): r for r in _all_jobs(base, headers, ctx)}.get(name) or {}
        except SystemExit:
            raise
        except Exception as exc:
            print(f"  [failed] {name}: could not be disabled: {_mask(exc, headers)}")
            failures += 1
            continue
        if _is_enabled(again) is True:
            print(f"  [failed] {name}: is still enabled; disable it in the console (Jobs page) before the model is set up")
            failures += 1
        else:
            print(f"  {name}: disabled")
    return failures


if __name__ == "__main__":
    raise SystemExit(main())
