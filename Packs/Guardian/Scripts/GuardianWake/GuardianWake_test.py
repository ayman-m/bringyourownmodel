import json

import pytest

import GuardianWake as wake

NOW = 1_800_000_000  # 2027-01-15T08:00:00Z


def _header(kind="approval", deadline=NOW + 100, status="running", token="tok-1", **state_extra):
    state = {"status": status, "session_id": "s1", "tick": 4}
    if kind == "approval":
        state["pending"] = {"approval_id": "a-1", "since_epoch": NOW - 500, "deadline_epoch": deadline}
    elif kind == "analyst":
        state["awaiting_analyst"] = {"question": "q", "since_epoch": NOW - 500, "deadline_epoch": deadline}
    state.update(state_extra)
    return wake.guardian_loopstate_pack(state, {"token": token, "driver": "loop", "begun_at": "2027-01-15T07:00:00Z", "passes": 3} if token else {})


class Server(object):
    """The commands the wake-up uses: the List, taskComplete (replies in order, the last one repeating) and scheduleEntry."""
    def __init__(self, monkeypatch, header, now=NOW, task_replies=None, schedule_ok=True):
        self.header, self.now = header, now
        self.calls, self.task_calls, self.schedules, self.results, self.errors = [], [], [], [], []
        self.task_replies = list(task_replies or [[{"Type": 1, "Contents": '{"id":["7"]}'}]])
        self.schedule_ok = schedule_ok
        monkeypatch.setattr(wake.demisto, "executeCommand", self.execute)
        monkeypatch.setattr(wake.demisto, "incident", lambda: {"id": "77"})
        monkeypatch.setattr(wake.demisto, "error", self.errors.append)
        monkeypatch.setattr(wake.demisto, "results", self.results.append)
        monkeypatch.setattr(wake, "guardian_wake_now", lambda: self.now)
        import time
        monkeypatch.setattr(time, "sleep", lambda seconds: None)

    def execute(self, command, args):
        self.calls.append(command)
        if command == "getList":
            if self.header is None:
                return [{"Type": 4, "Contents": "Item not found (9)"}]
            return [{"Type": 1, "Contents": self.header}]
        if command == "taskComplete":
            self.task_calls.append(dict(args))
            return self.task_replies.pop(0) if len(self.task_replies) > 1 else self.task_replies[0]
        if command == "scheduleEntry":
            self.schedules.append(dict(args))
            if not self.schedule_ok:
                return [{"Type": 4, "Contents": "no scheduling here"}]
            return [{"Type": 1, "Contents": {"id": "entry-{}@77".format(len(self.schedules))}}]
        raise AssertionError("unexpected command {}".format(command))


def _run(monkeypatch, server, args):
    import CommonServerPython as csp

    csp.RESULTS.clear()
    monkeypatch.setattr(wake.demisto, "args", lambda: args)
    wake.main()
    return csp.RESULTS, server.results


ARGS = {"wait": "approval:a-1", "deadline": str(NOW + 100), "minute": "1"}


# -- the four cases ------------------------------------------------------------------------------------------------------------------

def test_at_the_deadline_it_completes_the_wait_task_and_says_so_in_one_line(monkeypatch):
    server = Server(monkeypatch, _header(deadline=NOW - 40), now=NOW + 20)
    results, raw = _run(monkeypatch, server, dict(ARGS, deadline=str(NOW - 40)))
    assert server.task_calls == [{"id": "guardian-wait"}] and len(raw) == 1
    assert len(results) == 1 and results[0].readable_output == "Guardian: the wait ended at its deadline; the session continues."
    assert results[0].ignore_auto_extract is True


def test_five_seconds_before_the_deadline_is_late_enough_and_six_is_early(monkeypatch):
    server = Server(monkeypatch, _header(deadline=NOW + 100), now=NOW + 95)
    results, _raw = _run(monkeypatch, server, ARGS)
    assert len(results) == 1 and server.schedules == []
    server = Server(monkeypatch, _header(deadline=NOW + 100), now=NOW + 94)
    results, _raw = _run(monkeypatch, server, ARGS)
    assert results == [] and server.task_calls == [] and len(server.schedules) == 1


def test_a_wait_that_could_not_be_completed_says_nothing_after_three_attempts(monkeypatch):
    nothing = [{"Type": 1, "Contents": '{"id":null}'}]
    server = Server(monkeypatch, _header(deadline=NOW - 10), now=NOW + 30, task_replies=[nothing])
    results, raw = _run(monkeypatch, server, dict(ARGS, deadline=str(NOW - 10)))
    assert results == [] and raw == [] and len(server.task_calls) == 3 and server.schedules == []


def test_an_analyst_wait_is_named_by_its_start_and_completed_the_same_way(monkeypatch):
    server = Server(monkeypatch, _header("analyst", deadline=NOW - 5), now=NOW + 10)
    results, _raw = _run(monkeypatch, server, {"wait": "analyst:{}".format(NOW - 500), "deadline": str(NOW - 5), "minute": "3"})
    assert len(results) == 1 and server.task_calls == [{"id": "guardian-wait"}]


def test_an_early_wake_up_schedules_itself_once_more_for_the_minute_after_the_deadline_and_returns_nothing(monkeypatch):
    deadline = NOW + 3 * 3600 + 30   # a wait of three hours: 11:00:30
    server = Server(monkeypatch, _header(deadline=deadline), now=NOW + 1)
    results, raw = _run(monkeypatch, server, {"wait": "approval:a-1", "deadline": str(deadline), "minute": "1"})
    assert results == [] and raw == [] and server.task_calls == []
    # asked for minute 1 and ran at UTC minute 0: no offset; the next minute is the one after the deadline, 11:01
    assert server.schedules == [{"command": "!guardian-wake wait=approval:a-1 deadline={} minute=1".format(deadline), "cron": "1 * * * *", "times": 1}]


# -- the offset of the server's clock --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("asked, ran_at_minute, offset", [
    (1, 0, 0),      # asked for minute 1, ran at 0: one minute off is no offset
    (0, 0, 0), (2, 0, 0), (3, 0, 3), (30, 0, 30), (45, 0, 45),
    (59, 0, 0),     # 59 ahead is one behind: no offset
    (0, 1, 0), (15, 17, 0),
    (15, 20, 55),   # 55 ahead, which is five minutes behind UTC
])
def test_the_offset_of_the_servers_clock(asked, ran_at_minute, offset):
    assert wake.guardian_wake_offset_minutes(asked, NOW + ran_at_minute * 60) == offset


@pytest.mark.parametrize("offset", [0, 30, 45])
def test_the_next_cron_minute_follows_the_offset_of_the_clock(monkeypatch, offset):
    deadline = NOW + 3 * 3600 + 30  # the UTC minute of deadline + 60 s is 01
    utc_minute = wake.guardian_wake_utc_minute(deadline + 60)
    assert utc_minute == 1
    asked = (5 + offset) % 60   # the minute the schedule carried
    ran_at = NOW + 5 * 60       # it ran at UTC minute 5: the cron clock is `offset` minutes ahead of UTC
    server = Server(monkeypatch, _header(deadline=deadline), now=ran_at)
    _run(monkeypatch, server, {"wait": "approval:a-1", "deadline": str(deadline), "minute": str(asked)})
    expected = (utc_minute + offset) % 60
    assert [(s["cron"], s["command"].rsplit("minute=", 1)[1]) for s in server.schedules] == [("{} * * * *".format(expected), str(expected))]


def test_a_wait_of_three_hours_is_scheduled_again_each_time_it_runs_early_until_it_is_late_enough(monkeypatch):
    deadline = NOW + 3 * 3600 + 30   # 11:00:30
    now, minute, early = NOW + 1, 1, 0
    while True:
        server = Server(monkeypatch, _header(deadline=deadline), now=now)
        results, _raw = _run(monkeypatch, server, {"wait": "approval:a-1", "deadline": str(deadline), "minute": str(minute)})
        if now >= deadline - 5:
            assert len(results) == 1 and server.schedules == []
            break
        early += 1
        assert early < 10 and len(server.schedules) == 1 and results == []
        minute = int(server.schedules[0]["command"].rsplit("minute=", 1)[1])
        now = (now // 3600) * 3600 + minute * 60   # the next time the server's clock shows that minute
        if now <= server.now:
            now += 3600
    assert early == 4 and now == NOW + 3 * 3600 + 60   # 08:00:01, 08:01, 09:01, 10:01 are early; 11:01 ends the wait


# -- nothing ---------------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, header, args", [
    ("no list", None, ARGS),
    ("no owner", _header(token=None), ARGS),
    ("not running", _header(status="done"), ARGS),
    ("not waiting", _header(None), ARGS),
    ("another approval", _header(), dict(ARGS, wait="approval:other")),
    ("another kind", _header("analyst"), ARGS),
    ("no wait named", _header(), dict(ARGS, wait="")),
])
def test_a_wake_up_that_has_nothing_to_do_returns_nothing_at_all(monkeypatch, name, header, args):
    server = Server(monkeypatch, header, now=NOW + 1000)
    results, raw = _run(monkeypatch, server, args)
    assert results == [] and raw == [] and server.task_calls == [] and server.schedules == [] and server.errors == [], name


def test_a_failure_is_logged_and_ends_with_nothing_and_never_an_error_entry(monkeypatch):
    server = Server(monkeypatch, _header(deadline=NOW + 3600), now=NOW, schedule_ok=False)
    results, raw = _run(monkeypatch, server, dict(ARGS, deadline=str(NOW + 3600)))
    assert results == [] and raw == [] and any("could not schedule" in e for e in server.errors)
    monkeypatch.setattr(wake, "guardian_loopstate_read_record", lambda incident_id: (_ for _ in ()).throw(RuntimeError("the List fell over")))
    server = Server(monkeypatch, _header())
    monkeypatch.setattr(wake, "guardian_loopstate_read_record", lambda incident_id: (_ for _ in ()).throw(RuntimeError("the List fell over")))
    results, raw = _run(monkeypatch, server, ARGS)
    assert results == [] and raw == [] and any("GuardianWake failed" in e for e in server.errors)


def test_the_script_is_well_formed():
    import pathlib
    import yaml
    path = pathlib.Path(wake.__file__)
    doc = yaml.safe_load(path.with_suffix(".yml").read_text())
    assert doc["name"] == doc["commonfields"]["id"] == "guardian-wake" and [a["name"] for a in doc["args"]] == ["wait", "deadline", "minute"]
    assert doc["marketplaces"] == ["xsoar"] and doc["outputs"] == []
    source = path.read_text().split("# </GUARDIAN_COMMON_INJECT>")[1]
    for word in ("return_error", "setList", "createList", "addToList", "setIncident"):
        assert word not in source, word
