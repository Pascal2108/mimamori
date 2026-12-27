"""Login, access rules and pages of the server."""

import re

import pytest

from conftest import PASSWORD, USER

PUBLIC = {"login", "static", "health", "favicon"}
OWN_CHECK = {"agent_heartbeat", "agent_report", "push_success", "push_action", "api_summary"}


def rules(site, method):
    """(endpoint, path) of every route; the numbers in the paths need not exist."""
    values = {"int": 1, "default": "0123456789ab"}
    with site.app.test_request_context(base_url="https://mimamori.test"):
        adapter = site.app.url_map.bind("mimamori.test")
        for rule in site.app.url_map.iter_rules():
            if method in rule.methods and rule.endpoint not in PUBLIC | OWN_CHECK:
                args = {name: values["int" if "Integer" in type(conv).__name__ else "default"]
                        for name, conv in rule._converters.items()}
                yield rule, adapter.build(rule.endpoint, args, method=method)


def test_login(site):
    assert site.get("/").headers["Location"] == "/login?next=/"
    answer = site.login()
    assert (answer.status_code, answer.headers["Location"]) == (302, "/")
    cookie = answer.headers["Set-Cookie"]
    assert cookie.startswith("__Host-mimamori=")
    assert all(flag in cookie for flag in ("Secure", "HttpOnly", "SameSite=Strict"))
    assert site.get("/").status_code == 200


@pytest.mark.parametrize(("user", "password"), [(USER, "wrong"), ("wrong", PASSWORD), ("", "")])
def test_wrong_login(site, user, password):
    assert "Wrong user name or password" in site.login(user, password).text
    assert site.get("/").status_code == 302


def test_lockout_after_five_tries(site):
    for _ in range(5):
        site.login(password="wrong")
    assert "Too many failed attempts" in site.login().text
    assert site.get("/").status_code == 302


@pytest.mark.parametrize(("target", "location"), [
    ("/drives", "/drives"), ("//evil.example", "/"), ("https://evil.example", "/"),
    ("/\\evil.example", "/")])
def test_login_only_redirects_within_the_site(site, target, location):
    assert site.login(path=f"/login?next={target}").headers["Location"] == location


def test_logout_ends_copied_sessions(signed_in):
    old = signed_in.browser.get_cookie("__Host-mimamori", domain="mimamori.test").value
    signed_in.post("/logout")
    signed_in.browser.set_cookie("__Host-mimamori", old, domain="mimamori.test", secure=True)
    assert signed_in.get("/").status_code == 302


def test_every_page_needs_a_login(site):
    pages = list(rules(site, "GET"))
    assert len(pages) > 10
    for rule, path in pages:
        answer = site.get(path)
        assert answer.status_code == 302, rule
        assert answer.headers["Location"].startswith("/login"), rule


def test_every_action_needs_a_login_and_the_form_token(site):
    actions = list(rules(site, "POST"))
    assert len(actions) > 20
    for rule, path in actions:
        assert site.post(path, csrf=False).status_code == 401, rule
    site.login()
    for rule, path in actions:
        assert site.post(path, csrf=False).status_code == 400, rule


def test_every_page_without_arguments_renders(signed_in):
    for rule, path in rules(signed_in, "GET"):
        if not rule.arguments:
            assert signed_in.get(path).status_code == 200, rule


def test_security_headers(site):
    headers = site.get("/login").headers
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Cache-Control"] == "no-store"
    assert "Strict-Transport-Security" in headers


def test_health(site):
    assert site.get("/health").text == "ok"


def test_api_token(signed_in):
    page = signed_in.post("/settings/api-tokens", {"name": "test"}).text
    token = re.search(r"mmr_[A-Za-z0-9_-]{43}", page)[0]
    signed_in.browser = signed_in.new_browser()  # the token has to do without a session

    def summary(value):
        return signed_in.get("/api/v1/summary", headers={"Authorization": f"Bearer {value}"})

    assert summary(token).json["api_version"] == 1
    assert summary("mmr_" + "x" * 43).status_code == 401
    assert signed_in.get("/api/v1/summary").status_code == 401
    signed_in.db.execute("DELETE FROM api_tokens")
    assert summary(token).status_code == 401


def test_push_check(signed_in):
    page = signed_in.post("/status/push/new", {"name": "backup", "interval": "86400",
                                               "grace_minutes": "120"}).text
    path = re.search(r"/api/push/v1/[A-Za-z0-9_-]{43}", page)[0]
    signed_in.browser = signed_in.new_browser()
    assert signed_in.post(path, csrf=False).status_code == 200
    assert signed_in.db.one("SELECT last_success FROM heartbeats")["last_success"]
    assert signed_in.get(path).status_code == 405
    assert signed_in.post("/api/push/v1/" + "x" * 43, csrf=False).status_code == 404


def test_data_survives_a_restart(signed_in, tmp_path):
    from conftest import Site
    signed_in.add_agent("nas-of-the-test")
    again = Site(tmp_path)
    again.browser.set_cookie(
        "__Host-mimamori", signed_in.browser.get_cookie(
            "__Host-mimamori", domain="mimamori.test").value, domain="mimamori.test", secure=True)
    assert "nas-of-the-test" in again.get("/settings").text
