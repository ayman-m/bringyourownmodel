"""Tests for the two tools that ship in the release package's tools/ folder: install_pack.py and create_jobs.py (scripts/deploy_jobs.py).

Both are run in-process against a mock server that speaks HTTPS with a self-signed certificate on 127.0.0.1. The tests check that
a missing server or key is asked for (the key hidden), that the key is never an argument or in any output, that a certificate the machine
does not trust stops with the hint for --skip-certificate-check, that the pack goes to the upload route with the unsigned-pack flags, and that
the housekeeping Job is created enabled and the others disabled (forceDisable), a disabled Job is kept disabled when read back, a Job that
already exists keeps the state it has, and the others are enabled only when asked for. The certificate is made with
the openssl command (the tests skip when it is missing).
"""

import ast
import importlib.util
import json
import shutil
import ssl
import subprocess
import sys
import threading
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
OPENSSL = shutil.which("openssl")
needs_cert = pytest.mark.skipif(OPENSSL is None, reason="needs the openssl command to make the test certificate")
KEY = "mock-key-" + "for-the-tools-test-0001"
STDLIB = {"argparse", "getpass", "glob", "json", "os", "re", "ssl", "sys", "time", "urllib", "uuid", "zipfile", "pathlib", "__future__"}


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / file)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


install_pack = load("install_pack_under_test", "install_pack.py")
create_jobs = load("create_jobs_under_test", "deploy_jobs.py")


class Mock:
    """A small XSOAR 6 look-alike: the pack-upload, installed-packs and Jobs routes; it records every request."""

    def __init__(self, cert, key):
        self.requests = []
        self.jobs = {}                 # name -> the Job object as the server holds it
        self.honours_force_disable = True
        self.refuse = None             # a status to answer with on every request
        self.search_status = None      # a status to answer the Job search with (the other routes still work)
        self.search_body = None        # a body to answer the Job search with instead of the rows
        self.installed = []
        mock = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _serve(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                request = {"method": self.command, "path": self.path, "headers": dict(self.headers), "body": body}
                mock.requests.append(request)
                status, payload = mock.answer(request)
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            do_GET = do_POST = _serve

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def answer(self, request):
        path = request["path"]
        if self.refuse:
            return self.refuse, {"error": "refused " + request["headers"].get("Authorization", "")}
        if path.startswith("/contentpacks/installed/upload"):
            self.installed = [{"name": "Guardian for Cortex XSOAR", "currentVersion": "9.9.9"}]
            return 200, {}
        if path == "/contentpacks/metadata/installed":
            return 200, self.installed
        if path == "/jobs/search":
            body = json.loads(request["body"] or b"{}")
            query = body.get("query") or ""
            if self.search_status:
                return self.search_status, {"error": "search failed"}
            if self.search_body is not None and query.startswith("name:"):     # only the look-up of one Job, not the read-back of all
                return 200, self.search_body
            rows = [dict(j) for j in self.jobs.values()]
            if query.startswith("name:"):
                wanted = query.split('"')[1]
                rows = [r for r in rows if r.get("name") == wanted]
            return 200, {"data": rows, "total": len(rows)}
        if path == "/jobs":
            job = json.loads(request["body"])
            stored = dict(job)
            stored.setdefault("id", "job-%d" % (len(self.jobs) + 1))
            stored["version"] = int(job.get("version", -1)) + 2
            if self.honours_force_disable:
                stored["schedulingStatus"] = "disabled" if job.get("forceDisable") else "enabled"
            else:
                stored.pop("forceDisable", None)
                stored["schedulingStatus"] = "enabled"
            self.jobs[job["name"]] = stored
            return 200, {"id": stored["id"]}
        return 404, {"error": "no such route " + path}

    def posted_jobs(self):
        return [json.loads(r["body"]) for r in self.requests if r["path"] == "/jobs"]


@pytest.fixture(scope="module")
def certificate(tmp_path_factory):
    if OPENSSL is None:
        pytest.skip("openssl is missing")
    folder = tmp_path_factory.mktemp("cert")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "2",
                    "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], check=True, capture_output=True)
    return str(cert), str(key)


@pytest.fixture
def mock(certificate):
    server = Mock(*certificate)
    yield server
    server.close()


@pytest.fixture
def quick(monkeypatch):
    """No waiting: the tools sleep between calls, and a test must not."""
    monkeypatch.setattr(install_pack.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(create_jobs, "PAUSE_SECONDS", 0)
    for name in ("DEMISTO_BASE_URL", "DEMISTO_API_KEY", "DEMISTO_VERIFY_SSL", "XSIAM_AUTH_ID", "GUARDIAN_SKIP_JOBS", "SSL_CERT_FILE"):
        monkeypatch.delenv(name, raising=False)
    return monkeypatch


def pack_zip(tmp_path):
    path = tmp_path / "Guardian-9.9.9.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("metadata.json", json.dumps({"name": "Guardian for Cortex XSOAR", "currentVersion": "9.9.9"}))
    return path


def job_folder(tmp_path):
    folder = tmp_path / "jobs"
    folder.mkdir(exist_ok=True)
    for name in ("GuardianHousekeeping", "GuardianIntakeSweep", "GuardianModelAdaptation"):
        (folder / ("job-%s.json" % name.lower())).write_text(json.dumps({"id": name, "version": -1, "name": name, "playbookId": name, "recurrent": True,
                                                                         "humanCron": {"timePeriodType": "hours", "timePeriod": 1}}), encoding="utf-8")
    return folder


def run_jobs(tmp_path, monkeypatch, mock, *args, skip=True):
    monkeypatch.setattr(create_jobs, "JOBS_GLOB", str(job_folder(tmp_path) / "job-*.json"))
    monkeypatch.setenv("DEMISTO_BASE_URL", "127.0.0.1:%d" % mock.port)
    monkeypatch.setenv("DEMISTO_API_KEY", KEY)
    return create_jobs.main((["--skip-certificate-check"] if skip else []) + list(args))


def run_pack(tmp_path, monkeypatch, mock, *args, skip=True):
    monkeypatch.setenv("DEMISTO_BASE_URL", "127.0.0.1:%d" % mock.port)
    monkeypatch.setenv("DEMISTO_API_KEY", KEY)
    monkeypatch.setattr(sys, "argv", ["install_pack.py", str(pack_zip(tmp_path))] + (["--skip-certificate-check"] if skip else []) + list(args))
    return install_pack.main()


# --- both tools: the language level, the key, the address -------------------------------------------------------------------

@pytest.mark.parametrize("name", ["install_pack.py", "deploy_jobs.py"])
def test_the_tools_are_python_3_8_with_the_standard_library_only_and_take_no_key_option(name):
    text = (ROOT / "scripts" / name).read_text(encoding="utf-8")
    tree = ast.parse(text, feature_version=(3, 8))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
    assert imported <= STDLIB, imported - STDLIB
    assert "--skip-certificate-check" in text and "getpass" in text
    assert "--api-key" not in text and "--password" not in text and "--token" not in text
    assert "✓" not in text and "✗" not in text                 # a Windows console cannot always print them


@pytest.mark.parametrize("text, expected", [("10.0.0.5", "https://10.0.0.5"), (" xsoar.example.org:8443/ ", "https://xsoar.example.org:8443"),
                                            ("https://xsoar.example.org/", "https://xsoar.example.org"), ("", "")])
def test_the_server_is_made_into_an_https_address(text, expected):
    assert install_pack._normalise(text) == expected == create_jobs._normalise(text)


@needs_cert
@pytest.mark.parametrize("tool", ["pack", "jobs"])
def test_a_missing_server_and_key_are_asked_for_and_the_key_is_hidden_and_never_shown(tool, mock, tmp_path, quick, capsys):
    asked = []
    quick.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "127.0.0.1:%d" % mock.port)
    quick.setattr("getpass.getpass", lambda prompt="": asked.append(prompt) or KEY)
    if tool == "pack":
        quick.setattr(sys, "argv", ["install_pack.py", str(pack_zip(tmp_path)), "--skip-certificate-check"])
        assert install_pack.main() == 0
    else:
        quick.setattr(create_jobs, "JOBS_GLOB", str(job_folder(tmp_path) / "job-*.json"))
        assert create_jobs.main(["--skip-certificate-check"]) == 0
    assert any("Server" in a for a in asked) and any("API key" in a for a in asked)
    assert mock.requests and all(r["headers"]["Authorization"] == KEY for r in mock.requests)       # the raw key, as XSOAR 6 wants it
    out = capsys.readouterr()
    assert KEY not in out.out + out.err


@pytest.mark.parametrize("tool", ["pack", "jobs"])
def test_nothing_is_sent_without_a_server_or_a_key(tool, tmp_path, quick):
    quick.setattr("builtins.input", lambda prompt="": "")
    quick.setattr("getpass.getpass", lambda prompt="": "")
    if tool == "pack":
        quick.setattr(sys, "argv", ["install_pack.py", str(pack_zip(tmp_path))])
        with pytest.raises(SystemExit) as stop:
            install_pack.main()
    else:
        quick.setattr(create_jobs, "JOBS_GLOB", str(job_folder(tmp_path) / "job-*.json"))
        with pytest.raises(SystemExit) as stop:
            create_jobs.main([])
    assert "needed" in str(stop.value)


@needs_cert
@pytest.mark.parametrize("tool", ["pack", "jobs"])
def test_a_certificate_the_machine_does_not_trust_stops_with_the_hint(tool, mock, tmp_path, quick):
    with pytest.raises(SystemExit) as stop:
        (run_pack if tool == "pack" else run_jobs)(tmp_path, quick, mock, skip=False)
    assert "--skip-certificate-check" in str(stop.value) and KEY not in str(stop.value)
    assert mock.requests == []


@needs_cert
def test_the_environment_switch_for_a_self_signed_certificate_still_works(mock, tmp_path, quick):
    quick.setenv("DEMISTO_VERIFY_SSL", "false")
    assert run_pack(tmp_path, quick, mock, skip=False) == 0


# --- install_pack.py ------------------------------------------------------------------------------------------------------------

@needs_cert
def test_the_pack_goes_to_the_upload_route_as_an_unsigned_pack_and_is_found_installed(mock, tmp_path, quick, capsys):
    assert run_pack(tmp_path, quick, mock) == 0
    upload = mock.requests[0]
    assert upload["method"] == "POST" and upload["path"] == "/contentpacks/installed/upload?skipVerify=true&skipValidation=true"
    assert upload["headers"]["Content-Type"].startswith("multipart/form-data; boundary=") and b"metadata.json" in upload["body"]
    assert mock.requests[1]["path"] == "/contentpacks/metadata/installed"
    out = capsys.readouterr().out
    assert "is installed" in out and KEY not in out


@needs_cert
@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_key_is_reported_and_the_key_is_not_echoed(status, mock, tmp_path, quick, capsys):
    mock.refuse = status
    assert run_pack(tmp_path, quick, mock) == 1
    out = capsys.readouterr()
    assert "refused the API key" in out.out and KEY not in out.out + out.err


@needs_cert
def test_a_server_message_that_echoes_the_key_is_masked(mock, tmp_path, quick, capsys):
    mock.refuse = 400
    assert run_pack(tmp_path, quick, mock) == 1
    out = capsys.readouterr().out
    assert "upload failed" in out and "***" in out and KEY not in out


# --- create_jobs.py (scripts/deploy_jobs.py) -----------------------------------------------------------------------------------

@needs_cert
def test_housekeeping_is_created_enabled_and_the_other_jobs_disabled_by_default(mock, tmp_path, quick, capsys):
    assert run_jobs(tmp_path, quick, mock) == 0
    posted = mock.posted_jobs()
    assert [j["name"] for j in posted] == ["GuardianHousekeeping", "GuardianIntakeSweep", "GuardianModelAdaptation"]
    assert {j["name"]: j["forceDisable"] for j in posted} == {"GuardianHousekeeping": False, "GuardianIntakeSweep": True, "GuardianModelAdaptation": True}
    assert all(j["version"] == -1 and j["startDate"] for j in posted)
    assert {n: j["schedulingStatus"] for n, j in mock.jobs.items()} == {
        "GuardianHousekeeping": "enabled", "GuardianIntakeSweep": "disabled", "GuardianModelAdaptation": "disabled"}
    out = capsys.readouterr().out
    assert "GuardianHousekeeping is enabled" in out and "--no-housekeeping" in out
    assert "Disabled: GuardianIntakeSweep, GuardianModelAdaptation" in out and "GuardianIntakeSweep last" in out and KEY not in out


@needs_cert
def test_no_housekeeping_creates_it_disabled_too(mock, tmp_path, quick, capsys):
    assert run_jobs(tmp_path, quick, mock, "--no-housekeeping") == 0
    assert {j["forceDisable"] for j in mock.posted_jobs()} == {True}
    assert {j["schedulingStatus"] for j in mock.jobs.values()} == {"disabled"}
    out = capsys.readouterr().out
    assert "GuardianHousekeeping is enabled" not in out and "Disabled: GuardianHousekeeping, GuardianIntakeSweep, GuardianModelAdaptation" in out


@needs_cert
def test_enable_does_not_override_no_housekeeping(mock, tmp_path, quick):
    assert run_jobs(tmp_path, quick, mock, "--enable", "--no-housekeeping") == 0
    flags = {j["name"]: j["forceDisable"] for j in mock.posted_jobs()}
    assert flags == {"GuardianHousekeeping": True, "GuardianIntakeSweep": True, "GuardianModelAdaptation": False}


@needs_cert
def test_a_housekeeping_job_the_operator_disabled_is_not_switched_back_on(mock, tmp_path, quick, capsys):
    mock.jobs["GuardianHousekeeping"] = {"id": "job-7", "version": 4, "name": "GuardianHousekeeping", "forceDisable": True, "schedulingStatus": "disabled"}
    assert run_jobs(tmp_path, quick, mock) == 0
    posted = {j["name"]: j for j in mock.posted_jobs()}
    assert posted["GuardianHousekeeping"]["id"] == "job-7" and posted["GuardianHousekeeping"]["forceDisable"] is True
    assert mock.jobs["GuardianHousekeeping"]["schedulingStatus"] == "disabled"
    assert "GuardianHousekeeping is enabled" not in capsys.readouterr().out
    assert run_jobs(tmp_path, quick, mock, "--no-housekeeping") == 0
    assert mock.jobs["GuardianHousekeeping"]["schedulingStatus"] == "disabled"
    assert run_jobs(tmp_path, quick, mock, "--enable") == 0                    # only a flag that asks for it switches it on
    assert mock.jobs["GuardianHousekeeping"]["schedulingStatus"] == "enabled"


def test_the_help_says_that_housekeeping_is_enabled_unless_told_otherwise(capsys):
    with pytest.raises(SystemExit):
        create_jobs.main(["--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "--no-housekeeping" in out and "GuardianHousekeeping is created enabled" in out and "other Jobs are created disabled" in out


@needs_cert
def test_enable_creates_the_jobs_enabled_except_the_intake_sweep(mock, tmp_path, quick):
    assert run_jobs(tmp_path, quick, mock, "--enable") == 0
    flags = {j["name"]: j["forceDisable"] for j in mock.posted_jobs()}
    assert flags == {"GuardianHousekeeping": False, "GuardianIntakeSweep": True, "GuardianModelAdaptation": False}
    assert mock.jobs["GuardianIntakeSweep"]["schedulingStatus"] == "disabled"


@needs_cert
def test_the_intake_sweep_is_enabled_only_when_asked_for_by_name(mock, tmp_path, quick):
    assert run_jobs(tmp_path, quick, mock, "--enable", "--enable-intake-sweep") == 0
    assert {j["forceDisable"] for j in mock.posted_jobs()} == {False}


@needs_cert
def test_a_job_that_exists_is_updated_not_duplicated_and_keeps_its_state(mock, tmp_path, quick):
    mock.jobs["GuardianHousekeeping"] = {"id": "job-7", "version": 4, "name": "GuardianHousekeeping", "forceDisable": False, "schedulingStatus": "enabled"}
    assert run_jobs(tmp_path, quick, mock) == 0
    posted = {j["name"]: j for j in mock.posted_jobs()}
    assert posted["GuardianHousekeeping"]["id"] == "job-7" and posted["GuardianHousekeeping"]["version"] == 4
    assert posted["GuardianHousekeeping"]["forceDisable"] is False             # the operator's choice is kept
    assert posted["GuardianIntakeSweep"]["forceDisable"] is True
    assert len(mock.jobs) == 3                                                  # no duplicate
    assert run_jobs(tmp_path, quick, mock, "--enable") == 0
    assert {j["name"]: j["forceDisable"] for j in mock.posted_jobs()[-3:]}["GuardianHousekeeping"] is False


@needs_cert
def test_a_job_the_operator_enabled_stays_enabled_when_the_script_runs_without_flags(mock, tmp_path, quick):
    for name in ("GuardianIntakeSweep", "GuardianModelAdaptation"):
        mock.jobs[name] = {"id": "job-" + name, "version": 2, "name": name, "forceDisable": False, "schedulingStatus": "enabled"}
    assert run_jobs(tmp_path, quick, mock) == 0
    posted = {j["name"]: j for j in mock.posted_jobs()}
    assert posted["GuardianIntakeSweep"]["forceDisable"] is False and posted["GuardianModelAdaptation"]["forceDisable"] is False
    assert {n: j["schedulingStatus"] for n, j in mock.jobs.items()}["GuardianIntakeSweep"] == "enabled"
    assert mock.jobs["GuardianModelAdaptation"]["schedulingStatus"] == "enabled" and mock.jobs["GuardianHousekeeping"]["schedulingStatus"] == "enabled"


@pytest.mark.parametrize("status, body", [(500, None), (None, {"unexpected": "shape"}), (None, ["not", "an", "object"])])
@needs_cert
def test_a_search_that_fails_creates_nothing_and_is_reported_as_a_failure(status, body, mock, tmp_path, quick, capsys):
    mock.search_status, mock.search_body = status, body
    assert run_jobs(tmp_path, quick, mock) == 1
    assert mock.posted_jobs() == [] and mock.jobs == {}
    out = capsys.readouterr().out
    for name in ("GuardianHousekeeping", "GuardianIntakeSweep", "GuardianModelAdaptation"):
        assert "[failed] {}: could not look up whether it exists".format(name) in out
    assert "nothing was created or changed" in out and KEY not in out


@needs_cert
def test_a_search_that_works_and_finds_nothing_creates_the_job_including_one_with_total_zero_and_no_rows(mock, tmp_path, quick):
    mock.search_body = {"total": 0}
    assert run_jobs(tmp_path, quick, mock) == 0
    assert [j["name"] for j in mock.posted_jobs()] == ["GuardianHousekeeping", "GuardianIntakeSweep", "GuardianModelAdaptation"]


@needs_cert
def test_the_state_of_an_existing_job_without_forcedisable_comes_from_schedulingstatus(mock, tmp_path, quick, capsys):
    mock.jobs["GuardianHousekeeping"] = {"id": "job-1", "version": 1, "name": "GuardianHousekeeping", "schedulingStatus": "disabled"}
    mock.jobs["GuardianIntakeSweep"] = {"id": "job-2", "version": 1, "name": "GuardianIntakeSweep", "schedulingStatus": "enabled"}
    assert run_jobs(tmp_path, quick, mock) == 0
    posted = {j["name"]: j for j in mock.posted_jobs()}
    assert posted["GuardianHousekeeping"]["forceDisable"] is True and posted["GuardianIntakeSweep"]["forceDisable"] is False
    assert mock.jobs["GuardianHousekeeping"]["schedulingStatus"] == "disabled" and mock.jobs["GuardianIntakeSweep"]["schedulingStatus"] == "enabled"


@needs_cert
def test_a_job_whose_state_the_server_does_not_report_is_left_as_found(mock, tmp_path, quick, capsys):
    mock.jobs["GuardianHousekeeping"] = {"id": "job-1", "version": 1, "name": "GuardianHousekeeping"}
    assert run_jobs(tmp_path, quick, mock) == 0
    assert "GuardianHousekeeping" not in [j["name"] for j in mock.posted_jobs()]
    assert "left as found, nothing was sent" in capsys.readouterr().out
    assert run_jobs(tmp_path, quick, mock, "--enable") == 0                    # a flag that asks for it still applies
    assert {j["name"]: j["forceDisable"] for j in mock.posted_jobs()}["GuardianHousekeeping"] is False


def test_a_development_deploy_uses_the_defaults_of_an_install():
    lines = [l for l in (ROOT / "scripts" / "deploy.sh").read_text().splitlines() if "deploy_jobs.py" in l and not l.lstrip().startswith("#")]
    assert lines == ["python3 scripts/deploy_jobs.py"]


@needs_cert
def test_a_server_that_ignores_forcedisable_is_noticed_and_reported(mock, tmp_path, quick, capsys):
    mock.honours_force_disable = False
    assert run_jobs(tmp_path, quick, mock) == 1
    out = capsys.readouterr().out
    assert "is still enabled" in out and "disable it in the console" in out
    assert len(mock.posted_jobs()) > 3                                          # one more update was tried for each


@needs_cert
def test_a_job_named_in_the_skip_list_is_left_out(mock, tmp_path, quick):
    quick.setattr(create_jobs, "SKIP_JOBS", {"GuardianIntakeSweep"})     # read from GUARDIAN_SKIP_JOBS when the tool starts
    assert run_jobs(tmp_path, quick, mock) == 0
    assert "GuardianIntakeSweep" not in [j["name"] for j in mock.posted_jobs()]


@needs_cert
@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_key_stops_the_jobs_tool_with_a_message(status, mock, tmp_path, quick):
    mock.refuse = status
    with pytest.raises(SystemExit) as stop:
        run_jobs(tmp_path, quick, mock)
    assert "refused the API key" in str(stop.value) and KEY not in str(stop.value)
