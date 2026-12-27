"""The encrypted agent protocol: what is accepted, and above all what is not."""

import copy

import pytest

import agent as protocol
from agent import ProtocolError

ID = "0123456789ab"
TS = 1_767_225_600_000

# Recorded messages of protocol v1, made with SEED and agent key KEY. Never regenerate them to
# make a test pass: if they no longer open, agents that are already installed cannot connect.
SEED = bytes(range(32))
KEY = ("0123456789ab.GQ3tMMirxTUMYVbBAyw6u4y0sHl4NaKxmxKXXefqnMqnxBaHe_nQyLxjjTuTAyBMjS5"
       "ryA8jiizJ5m_sOyxzfrdCS7LST5N4RqUKDLPL9qcWiyo_O6kc16bELFfAA0VM")
REQUEST = {
    "ts": 1767225600000,
    "e": "Nh9O2ryikK2iMHLK63NTBNRd1CNWG6tR0EAhP5ux_Qc",
    "n": "nGU-IyN9U5ArkMTO",
    "c": "b7R2utbjWs7R4uE9u5HmNyf9ml34mvUWxl8bqNziFMKqae60T5s94afv3K45L5ygv8Y",
    "s": ("JMid2O6QdKQI4WNzkRoREJsI1ZRKUDH--2P_w8XcxYYZE98wQn3p_2mJiNCBmBG_W6qkLRk93cqhxUwv"
          "k5HYDg"),
}


@pytest.fixture
def pair():
    server = protocol.ServerKeys(SEED)
    key, public = server.new_agent_key(ID)
    return server, protocol.parse_agent_key(key), protocol.b64d(public)


def seal(parsed, payload, kind="report", ts=TS):
    return protocol.seal_request(ID, parsed[1], parsed[3], kind, ts, payload)


def test_request_and_answer(pair):
    server, parsed, public = pair
    body, once = seal(parsed, {"devices": ["ä"]})
    ts, e, data = protocol.open_request(server, public, ID, "report", body)
    assert (ts, data) == (TS, {"devices": ["ä"]})
    box = protocol.seal_response(server, ID, "report", ts, e, {"ok": True})
    assert protocol.open_response(once, parsed[2], ID, "report", TS, box) == {"ok": True}


def test_recorded_request_still_opens():
    server = protocol.ServerKeys(SEED)
    _, sign, server_sign, server_kx = protocol.parse_agent_key(KEY)
    assert protocol.raw_public(server.kx) == server_kx.public_bytes_raw()
    assert server.sign_public == server_sign.public_bytes_raw()
    ts, _, data = protocol.open_request(server, protocol.raw_public(sign), ID, "report", REQUEST)
    assert (ts, data) == (TS, {"version": "v0.3.10", "devices": []})


@pytest.mark.parametrize("field", ["ts", "e", "n", "c", "s"])
def test_changed_request_is_refused(pair, field):
    server, parsed, public = pair
    body, _ = seal(parsed, {"a": 1})
    other, _ = seal(parsed, {"a": 2}, ts=TS + 1)
    with pytest.raises(ProtocolError):
        protocol.open_request(server, public, ID, "report", {**body, field: other[field]})
    with pytest.raises(ProtocolError):
        protocol.open_request(server, public, ID, "report",
                              {k: v for k, v in body.items() if k != field})


def test_request_is_bound_to_agent_kind_and_key(pair):
    server, parsed, public = pair
    body, _ = seal(parsed, {})
    other_public = protocol.b64d(server.new_agent_key(ID)[1])
    for args in ((public, "ba9876543210", "report"), (public, ID, "heartbeat"),
                 (other_public, ID, "report")):
        with pytest.raises(ProtocolError):
            protocol.open_request(server, *args, body)


def test_answer_is_bound_to_request_and_server(pair):
    server, parsed, public = pair
    body, once = seal(parsed, {})
    _, e, _ = protocol.open_request(server, public, ID, "report", body)
    good = protocol.seal_response(server, ID, "report", TS, e, {})
    forged = protocol.seal_response(protocol.ServerKeys(bytes(32)), ID, "report", TS, e, {})
    _, other_once = seal(parsed, {})
    changed = copy.deepcopy(good) | {"n": forged["n"]}
    for key, box in ((once, forged), (other_once, good), (once, changed)):
        with pytest.raises(ProtocolError):
            protocol.open_response(key, parsed[2], ID, "report", TS, box)


@pytest.mark.parametrize("body", [None, [], "x", {}, {"ts": True}, {"ts": "1"}, {"ts": 1},
                                  {"ts": 1, "e": 5, "n": "", "c": "", "s": ""}])
def test_malformed_request_is_refused(pair, body):
    server, _, public = pair
    with pytest.raises(ProtocolError):
        protocol.open_request(server, public, ID, "report", body)


@pytest.mark.parametrize("key", ["", "abc", ID, f"{ID}.", f"{ID}.AAAA", "NOT-AN-ID.AAAA"])
def test_incomplete_agent_key(key):
    with pytest.raises(ProtocolError, match="AGENT_KEY is incomplete"):
        protocol.parse_agent_key(key)
