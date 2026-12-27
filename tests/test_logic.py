"""The decisions behind the pages and alerts, without a server."""

import pytest

import app
from conftest import hdd


def issues(before=None, *, kind="hdd", **now):
    return app.find_issues(now, before, kind, app.merge_thresholds(None, None))


def test_parse_hard_drive():
    drive = app.parse_smart(hdd(reallocated=3, temp=41)["smartctl"])
    assert (drive["kind"], drive["rpm"], drive["temp"], drive["reallocated"], drive["pending"]) == (
        "hdd", 7200, 41, 3, 0)


@pytest.mark.parametrize("raw", [None, [], "x", {}, {"device": "x"}, {"device": {"name": 5}}])
def test_parse_unusable_data(raw):
    assert app.parse_smart(raw) is None


def test_sleeping_drive():
    drive = app.parse_smart({"device": {"name": "/dev/sda"}, "smartctl": {
        "messages": [{"string": "Device is in STANDBY mode", "severity": "information"}]}})
    assert drive["standby"] and not drive["serial"]


@pytest.mark.parametrize(("before", "now", "status"), [
    (None, {"reallocated": 0}, "healthy"),
    (None, {"reallocated": 1}, "watch"),
    ({"reallocated": 1}, {"reallocated": 1}, "watch"),
    ({"reallocated": 1}, {"reallocated": 2}, "failing"),
    (None, {"crc_errors": 9}, "healthy"),
    ({"crc_errors": 9}, {"crc_errors": 10}, "watch"),
    (None, {"temp": 49}, "healthy"),
    (None, {"temp": 50}, "watch"),
    (None, {"temp": 55}, "failing"),
    (None, {"smart_passed": 0}, "failing"),
    (None, {"critical_warning": 2}, "watch"),
    (None, {"critical_warning": 4}, "failing"),
    (None, {"wear": 95}, "failing"),
])
def test_drive_status(before, now, status):
    assert app.status_of(issues(before, **now)) == status


def test_transitions():
    warn, crit = issues(pending=1), issues({"pending": 1}, pending=2)
    assert [t["kind"] for t in app.transitions({}, warn)] == ["new_issue"]
    assert app.transitions(warn, warn) == []
    assert [t["kind"] for t in app.transitions(warn, crit)] == ["worsened"]
    assert [t["kind"] for t in app.transitions(crit, {})] == ["resolved"]


@pytest.mark.parametrize(("older", "newer"), [
    ("1.2.3-1", "1.2.3-2"), ("1.9", "1.10"), ("9.0", "1:1.0"), ("1.0~rc1", "1.0"),
    ("1.0", "1.0a"), ("2.36-9+deb12u3", "2.36-9+deb12u10")])
def test_package_versions(older, newer):
    assert app.version_compare(older, newer) < 0 < app.version_compare(newer, older)
    assert app.version_compare(older, older) == 0


@pytest.mark.parametrize(("current", "track", "expected"), [
    ("1.27.2", "stable", ["2.0.0", "1.28.0", "1.27.3"]),
    ("1.27.2", "major", ["1.28.0", "1.27.3"]),
    ("1.27.2", "beta", ["2.1.0-beta.1", "2.0.0", "1.28.0", "1.27.3"]),
    ("1.27.2-alpine", "stable", ["1.27.3-alpine"]),
    ("latest", "stable", []),
])
def test_newer_images(current, track, expected):
    tags = ["latest", "1.27", "1.27.1", "1.27.2", "1.27.3", "1.28.0", "2.0.0", "2.1.0-beta.1",
            "1.27.3-alpine", None]
    assert app.newer_versions(current, tags, track) == expected


@pytest.mark.parametrize(("address", "allowed"), [
    ("192.168.1.10", True), ("93.184.215.14", True), ("127.0.0.1", False), ("::1", False),
    ("169.254.169.254", False), ("::ffff:127.0.0.1", False), ("64:ff9b::7f00:1", False),
    ("0.0.0.0", False), ("224.0.0.1", False)])
def test_addresses_the_status_checks_may_reach(address, allowed):
    assert app.address_allowed(address) is allowed


@pytest.mark.parametrize("url", ["ftp://example.com/", "https://user:pw@example.com/",
                                 "https://example.com:99999/", "example.com", ""])
def test_refused_urls(url):
    with pytest.raises(ValueError):
        app.check_url(url)


def test_expected_status_codes():
    expect = app.parse_expect("200-299, 301")
    assert [app.code_expected(c, expect) for c in (200, 299, 300, 301)] == [True, True, False, True]
    with pytest.raises(ValueError):
        app.parse_expect("20-700")


def test_filesystem_percent_rounds_up_like_df():
    assert app.fs_percent({"used": 1, "free": 999}) == 1
    assert app.fs_percent({"used": 0, "free": 0}) == 0


def test_example_password_is_refused(monkeypatch):
    monkeypatch.setenv("ADMIN_USER", "x")
    monkeypatch.setenv("ADMIN_PASSWORD", app.EXAMPLE_PASSWORD)
    with pytest.raises(SystemExit):
        app.load_config()
