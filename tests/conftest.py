"""A server of its own for each test: a temporary data folder, no background jobs, no network."""

from __future__ import annotations

import re
import threading

import pytest
from werkzeug.serving import make_server

import app as server
from agent import AgentClient

USER, PASSWORD = "tester", "a-password-only-for-tests"
CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')
AGENT_KEY = re.compile(r"AGENT_KEY=(\S+?)</pre>")


class Site:
    """The server together with a browser, over the test client."""

    def __init__(self, data_dir):
        self.cfg = server.Config(admin_user=USER, admin_password=PASSWORD, data_dir=data_dir,
                                 behind_proxy=False)
        self.db = server.Database(data_dir / "mimamori.db")
        self.monitor = server.Monitor(self.db, self.cfg, server.Notifier(self.cfg))
        self.app = server.create_app(self.cfg, self.db, self.monitor)
        self.browser = self.new_browser()

    def new_browser(self):
        client = self.app.test_client()
        client.environ_base["wsgi.url_scheme"] = "https"
        return client

    def get(self, path, **kwargs):
        return self.browser.get(path, base_url="https://mimamori.test", **kwargs)

    def post(self, path, data=None, *, csrf=True, **kwargs):
        data = dict(data or {})
        if csrf:
            with self.browser.session_transaction(base_url="https://mimamori.test") as session:
                data["csrf_token"] = session.get("csrf", "")
        return self.browser.post(path, data=data, base_url="https://mimamori.test", **kwargs)

    def login(self, user=USER, password=PASSWORD, path="/login"):
        self.get("/login")
        return self.post(path, {"username": user, "password": password})

    def add_agent(self, name="nas") -> str:
        """Adds an agent on the settings page and returns its AGENT_KEY."""
        page = self.post("/agents", {"name": name, "location": ""})
        assert page.status_code == 200
        return AGENT_KEY.search(page.text)[1]

    def allow_next_report(self) -> None:
        """Lifts the pause between two reports of an agent."""
        self.db.execute("UPDATE agents SET last_report = 1")


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


@pytest.fixture
def signed_in(site):
    assert site.login().status_code == 302
    return site


@pytest.fixture
def server_url(signed_in):
    """The same server on a real port of this computer, for the agent's own HTTP client."""
    http = make_server("127.0.0.1", 0, signed_in.app, threaded=True)
    thread = threading.Thread(target=http.serve_forever, args=(0.02,), daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{http.server_port}"
    http.shutdown()
    thread.join(5)
    http.server_close()


@pytest.fixture
def agent(signed_in, server_url):
    return AgentClient(server_url, signed_in.add_agent())


def hdd(*, reallocated=0, pending=0, temp=35, serial="TESTHDD001", passed=True) -> dict:
    """What an agent sends for a hard drive: smartctl's JSON, cut to what the server reads."""
    def attr(number, name, raw):
        return {"id": number, "name": name, "value": 100, "worst": 100, "thresh": 10,
                "raw": {"value": raw}}
    return {"device": "/dev/sda", "smartctl": {
        "device": {"name": "/dev/sda", "protocol": "ATA"}, "model_name": "TestCorp HD4000",
        "serial_number": serial, "firmware_version": "1.0", "rotation_rate": 7200,
        "user_capacity": {"bytes": 4_000_000_000_000}, "smart_status": {"passed": passed},
        "temperature": {"current": temp}, "power_on_time": {"hours": 1234},
        "ata_smart_attributes": {"table": [attr(5, "Reallocated_Sector_Ct", reallocated),
                                           attr(197, "Current_Pending_Sector", pending)]}}}
