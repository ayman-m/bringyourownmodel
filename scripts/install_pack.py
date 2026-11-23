#!/usr/bin/env python3
"""Install a Guardian pack zip on Cortex XSOAR 6 or Cortex platform from the command line (standard library only, Python 3.8 or later).

This sends the pack to the same endpoint the console's pack upload uses. Run it instead of uploading by hand.
Guardian packs are custom (unsigned) packs, so the request carries skipVerify=true and skipValidation=true; without them the
platform refuses the zip ("Pack does not have a valid signature").

The server and the API key: DEMISTO_BASE_URL and DEMISTO_API_KEY (a Standard API key) from the environment. When one is missing the
script asks for it: the server as an IP address, a host name or a URL (it becomes https://...), the key at a hidden prompt. The key is
never taken from the command line, printed, logged or stored. On Cortex platform also set XSIAM_AUTH_ID (the key's numeric id).

TLS: a server with a self-signed or an internal certificate needs --skip-certificate-check (DEMISTO_VERIFY_SSL=false does the same).
Behind a TLS-inspecting proxy set SSL_CERT_FILE to your CA bundle instead.

Usage: python3 install_pack.py Guardian-<version>.zip                [--skip-certificate-check]   (XSOAR 6)
       python3 install_pack.py GuardianCortexPlatform-<version>.zip  [--skip-certificate-check]   (Cortex platform)
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path


def _normalise(text):
    """An IP address, a host name or a URL as https://host[:port]."""
    value = (text or "").strip()
    if not value:
        return ""
    if not re.match(r"(?i)^https?://", value):
        value = "https://" + value
    return value.rstrip("/")


def _context(skip_certificate_check=False):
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
    if not (base and key):
        sys.exit("install_pack: the server and the API key are needed (set DEMISTO_BASE_URL and DEMISTO_API_KEY, or type them when asked)")
    verify = os.environ.get("DEMISTO_VERIFY_SSL", "true").lower() in ("true", "1", "yes") and not skip_certificate_check
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    headers = {"Authorization": key, "Accept": "application/json"}
    auth_id = os.environ.get("XSIAM_AUTH_ID")
    if auth_id:
        headers["x-xdr-auth-id"] = auth_id
        base += "/xsoar"
    return base, headers, ctx


def _mask(text, headers):
    key = headers.get("Authorization")
    return text.replace(key, "***") if key else text


def _request(base, headers, ctx, method, path, body=None, content_type=None, timeout=600):
    hdrs = dict(headers)
    if content_type:
        hdrs["Content-Type"] = content_type
    req = urllib.request.Request(base + path, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            status, raw = resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read().decode(errors="replace")
    except (urllib.error.URLError, ssl.SSLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ssl.SSLError) or isinstance(exc, ssl.SSLError):
            sys.exit("install_pack: the TLS certificate of the server was not accepted. If the server uses a self-signed or an internal "
                     "certificate, run again with --skip-certificate-check.")
        sys.exit("install_pack: cannot reach the server: " + _mask(str(reason), headers))
    time.sleep(1.5)
    return status, raw


def main() -> int:
    parser = argparse.ArgumentParser(description="Install a Guardian pack zip with the pack-upload API.",
                                     epilog="The server and the key come from DEMISTO_BASE_URL and DEMISTO_API_KEY, or are asked for. The key is never an argument.")
    parser.add_argument("zip", help="the pack zip, for example Guardian-<version>.zip")
    parser.add_argument("--skip-certificate-check", action="store_true", help="accept the server's TLS certificate whatever it is (a self-signed certificate)")
    args = parser.parse_args()
    zip_path = Path(args.zip)
    if not zip_path.is_file():
        sys.exit(f"install_pack: {zip_path} not found")
    with zipfile.ZipFile(zip_path) as zf:
        meta = json.loads(zf.read("metadata.json"))
    pack_name, version = meta.get("name"), meta.get("currentVersion")
    base, headers, ctx = _context(args.skip_certificate_check)
    on_xsiam = "x-xdr-auth-id" in headers
    boundary = uuid.uuid4().hex
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{zip_path.name}\"\r\n"
            "Content-Type: application/zip\r\n\r\n").encode() + zip_path.read_bytes() + f"\r\n--{boundary}--\r\n".encode()
    print(f"Installing {pack_name} {version} ({zip_path.name}) on {'Cortex platform' if on_xsiam else 'Cortex XSOAR 6'} ...")
    status, raw = _request(base, headers, ctx, "POST", "/contentpacks/installed/upload?skipVerify=true&skipValidation=true",
                           body, f"multipart/form-data; boundary={boundary}")
    if status in (401, 403):
        print("  [failed] the server refused the API key (HTTP %d). Check the key, and that its user is an administrator." % status)
        return 1
    if status != 200:
        print(f"  [failed] upload failed: HTTP {status} {_mask(raw[:300], headers)}")
        return 1
    # the install finishes shortly after the upload call returns
    for _ in range(12):
        time.sleep(5)
        status, raw = _request(base, headers, ctx, "GET", "/contentpacks/metadata/installed")
        try:
            installed = {p.get("name"): p.get("currentVersion") for p in json.loads(raw)}
        except ValueError:
            installed = {}
        if installed.get(pack_name) == version:
            print(f"  [ok] {pack_name} {version} is installed")
            print("  next: create the Jobs (create_jobs.py)" + (" and adopt the playbooks (adopt_playbooks.py)" if on_xsiam else ""))
            return 0
    print(f"  [failed] upload was accepted but {pack_name} {version} is not listed as installed yet; check the console's pack list")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
