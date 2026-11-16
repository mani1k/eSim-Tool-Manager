"""Tests for the local API security guard."""

from __future__ import annotations

import pytest

from core import security


class FakeSession(dict):
    pass


def evaluate(**overrides):
    base = dict(
        method="POST",
        host_header="127.0.0.1:5050",
        origin=None,
        expected_origin="http://127.0.0.1:5050",
        session=FakeSession(),
        csrf_header=None,
        sec_fetch_site=None,
        content_type="application/json",
        has_body=True,
        enforce=True,
    )
    base.update(overrides)
    return security.evaluate_request(**base)


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1:5000", "localhost", "localhost:8080", "[::1]:5000", "127.0.0.1"],
)
def test_loopback_hosts_are_accepted(host):
    assert security.host_is_allowed(host) is True


@pytest.mark.parametrize(
    "host",
    ["evil.example", "127.0.0.1.evil.example", "192.168.1.10:5000", "", None, "0.0.0.0"],
)
def test_non_loopback_hosts_are_rejected(host):
    assert security.host_is_allowed(host) is False


def test_dns_rebinding_style_host_is_rejected():
    error = evaluate(host_header="attacker.example:5050")
    assert error is not None
    assert error.code == "HOST_REJECTED"


def test_get_requests_do_not_need_a_token():
    assert evaluate(method="GET", has_body=False, content_type=None) is None


def test_post_without_token_is_rejected():
    error = evaluate()
    assert error is not None
    assert error.code == "CSRF_TOKEN_INVALID"


def test_post_with_matching_token_is_allowed():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    assert evaluate(session=session, csrf_header=token) is None


def test_token_is_stable_within_a_session():
    session = FakeSession()
    assert security.issue_csrf_token(session) == security.issue_csrf_token(session)


def test_wrong_token_is_rejected():
    session = FakeSession()
    security.issue_csrf_token(session)
    error = evaluate(session=session, csrf_header="not-the-token")
    assert error is not None
    assert error.code == "CSRF_TOKEN_INVALID"


def test_foreign_origin_is_rejected():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    error = evaluate(session=session, csrf_header=token, origin="http://evil.example")
    assert error is not None
    assert error.code == "ORIGIN_REJECTED"


def test_origin_from_another_port_is_rejected():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    error = evaluate(session=session, csrf_header=token, origin="http://127.0.0.1:6000")
    assert error is not None
    assert error.code == "ORIGIN_REJECTED"


def test_same_origin_with_token_is_allowed():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    assert (
        evaluate(
            session=session,
            csrf_header=token,
            origin="http://127.0.0.1:5050",
            sec_fetch_site="same-origin",
        )
        is None
    )


def test_cross_site_fetch_metadata_is_rejected():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    error = evaluate(session=session, csrf_header=token, sec_fetch_site="cross-site")
    assert error is not None
    assert error.code == "ORIGIN_REJECTED"


def test_non_json_body_is_rejected():
    session = FakeSession()
    token = security.issue_csrf_token(session)
    error = evaluate(session=session, csrf_header=token, content_type="application/x-www-form-urlencoded")
    assert error is not None
    assert error.code == "CONTENT_TYPE_REJECTED"
    assert error.status == 415


def test_unsupported_method_is_rejected():
    error = evaluate(method="TRACE")
    assert error is not None
    assert error.status == 405


def test_api_rejects_foreign_host(raw_client):
    response = raw_client.get("/api/system", headers={"Host": "evil.example"})
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "HOST_REJECTED"


def test_api_rejects_missing_csrf(raw_client):
    response = raw_client.post("/api/tools/scan", json={})
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "CSRF_TOKEN_INVALID"


def test_api_rejects_foreign_origin(raw_client):
    token = raw_client.get("/api/session").get_json()["data"]["csrf_token"]
    response = raw_client.post(
        "/api/tools/scan",
        json={},
        headers={"X-CSRF-Token": token, "Origin": "http://evil.example"},
    )
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "ORIGIN_REJECTED"


def test_session_endpoint_exposes_token_and_controls(raw_client):
    response = raw_client.get("/api/session")
    assert response.status_code == 200
    data = response.get_json()["data"]
    assert len(data["csrf_token"]) >= 20
    assert data["header"] == "X-CSRF-Token"
    assert data["enforced"] is True
    assert any(control["control"] == "CSRF" for control in data["security"])


def test_rejected_request_is_logged(raw_client):
    raw_client.post("/api/tools/scan", json={})
    events = raw_client.get("/api/logs?limit=50").get_json()["data"]["events"]
    assert any(event["event"] == "request_rejected" for event in events)
