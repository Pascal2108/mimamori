"""The agent against a running server, over HTTP as in real use."""

from __future__ import annotations

import http.client
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

import agent as current
from conftest import hdd

ROOT = Path(__file__).resolve().parent.parent


def released_versions() -> list[str]:
    try:
        out = subprocess.run(["git", "tag", "--list", "v*.*.*", "--sort=v:refname"], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return [tag for tag in out.split() if "-" not in tag]


RELEASED = released_versions()


def report(*devices) -> dict:
    return {"version": "test", "hostname": "nas", "devices": list(devices)}


def test_heartbeat_and_report(signed_in, agent):
    answer = agent.post("heartbeat", {"version": "v1", "hostname": "nas"})
    assert answer["scan_interval"] >= 300 and answer["heartbeat_interval"] > 0
    assert agent.post("report", report(hdd())) == {"ok": True, "drives": 1}
    drive = signed_in.db.one("SELECT * FROM drives")
    assert (drive["serial"], drive["kind"], drive["status"]) == ("TESTHDD001", "hdd", "healthy")
    for path in ("/", "/drives", "/systems", f"/drive/{drive['id']}", f"/host/{agent.agent_id}"):
        page = signed_in.get(path)
        assert page.status_code == 200, path
    assert "TestCorp HD4000" in signed_in.get("/drives").text


def test_growing_sectors_and_missing_drive_alert(signed_in, agent):
    def next_report(*devices):
        signed_in.allow_next_report()
        agent.post("report", report(*devices))
        return signed_in.db.one("SELECT status FROM drives")["status"]

    assert next_report(hdd()) == "healthy"
    assert next_report(hdd(reallocated=8)) == "failing"
    assert next_report() == "missing"
    kinds = {row["kind"] for row in signed_in.db.all("SELECT kind FROM alerts")}
    assert {"new_issue", "missing"} <= kinds
    assert signed_in.get("/alerts").status_code == 200


def test_check_now_reaches_the_agent(signed_in, agent):
    beat = {"version": "v1", "hostname": "nas"}
    assert agent.post("heartbeat", beat)["scan_now"] is False
    assert signed_in.post("/check-now").status_code == 302
    assert agent.post("heartbeat", beat)["scan_now"] is True
    assert agent.post("heartbeat", beat)["scan_now"] is False


def test_reports_too_close_together(agent):
    agent.post("report", report())
    with pytest.raises(RuntimeError, match="429"):
        agent.post("report", report())


def test_replayed_message_is_refused(agent):
    ts = agent._timestamp()
    body, _ = current.seal_request(agent.agent_id, agent.sign, agent.server_kx, "heartbeat", ts,
                                   {"version": "v1", "hostname": "nas"})

    def send() -> int:
        conn = http.client.HTTPConnection(agent.host, agent.port, timeout=10)
        try:
            conn.request("POST", "/api/agent/v1/heartbeat", json.dumps(body), {
                "X-Mimamori-Agent": agent.agent_id, "Content-Type": "application/json"})
            return conn.getresponse().status
        finally:
            conn.close()

    assert send() == 200
    assert send() == 401


def test_wrong_clock_is_reported(agent):
    agent._last_ts = current.MAX_CLOCK_SKEW_MS * 2 + 4_000_000_000_000
    with pytest.raises(RuntimeError, match="clocks"):
        agent.post("heartbeat", {})


def test_new_key_and_removal_lock_the_old_key_out(signed_in, agent):
    signed_in.post(f"/agents/{agent.agent_id}/token")
    with pytest.raises(PermissionError):
        agent.post("heartbeat", {})
    signed_in.post(f"/agents/{agent.agent_id}/delete")
    with pytest.raises(PermissionError):
        agent.post("heartbeat", {})


def test_releases_are_known():
    """Without the tags, the test below would silently check nothing."""
    if not RELEASED and not os.environ.get("CI"):
        pytest.skip("no version tags in this copy (git fetch --tags)")
    assert RELEASED


# docs/updating.md promises that every newer server works with every older agent
@pytest.mark.parametrize("tag", RELEASED)
def test_released_agent_still_works(signed_in, server_url, tmp_path, tag):
    source = tmp_path / "old_agent.py"
    source.write_bytes(subprocess.run(["git", "show", f"{tag}:agent.py"], cwd=ROOT,
                                      capture_output=True, check=True).stdout)
    spec = importlib.util.spec_from_file_location("old_agent", source)
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    client = old.AgentClient(server_url, signed_in.add_agent())
    assert "scan_interval" in client.post("heartbeat", {"version": tag, "hostname": "nas"})
    assert client.post("report", report(hdd()))["drives"] == 1


def test_package_lists(tmp_path):
    dpkg = tmp_path / "status"
    dpkg.write_text("Package: bash\nStatus: install ok installed\nVersion: 5.2-1\n"
                    "Description: a shell\n Version: not this\n\nPackage: zlib1g\nVersion: 1:1.3\n"
                    "Source: zlib\nArchitecture: amd64\n")
    assert current._read_dpkg(dpkg) == [
        ["bash", "5.2-1", "", "", "install ok installed"], ["zlib1g", "1:1.3", "zlib", "amd64", ""]]
    apk = tmp_path / "installed"
    apk.write_text("P:musl\nV:1.2.5-r0\nA:x86_64\no:musl\n\nP:zlib\nV:1.3-r2\n")
    assert current._read_apk(apk) == [["musl", "1.2.5-r0", "musl", "x86_64"],
                                      ["zlib", "1.3-r2", "", ""]]


def test_configured_devices(monkeypatch):
    monkeypatch.setenv("DEVICES", "/dev/sda, /dev/sdb:sat, --help, /dev/sdc:;rm")
    assert current.find_devices() == [("/dev/sda", ""), ("/dev/sdb", "sat")]
