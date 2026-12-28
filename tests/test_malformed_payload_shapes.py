"""A malformed adapter payload degrades to "no data"; it never raises.

``_safe_dict`` and ``_safe_int`` cover fields that should hold an object or a
count. These tests cover the rest: a field that should hold a list, an entry of
such a list that should be an object, a site name that cannot be hashed, and a
count of infinity (``json.loads`` accepts ``Infinity``).
"""
from __future__ import annotations

from typing import Any

import pytest

from osint_trust_envelope import (
    corroborate_identities,
    validate_envelope,
    wrap_domain,
    wrap_email,
    wrap_ip,
    wrap_metadata,
    wrap_phone,
    wrap_pipeline,
    wrap_username_scan,
)

NOT_A_LIST = ["error: timeout", b"error", 5, 1.5, True, {"error": "timeout"}]
NOT_A_DICT = [None, "error: timeout", 5, True, [], [1]]
FOUND = {"site": "GitHub", "status": "found"}


def _trust(envelope: dict[str, Any]) -> dict[str, Any]:
    assert validate_envelope(envelope) == []
    trust: dict[str, Any] = envelope["trust"]
    return trust


@pytest.mark.parametrize("bad", NOT_A_LIST)
class TestFieldThatShouldBeAList:
    def test_username_results(self, bad: Any) -> None:
        trust = _trust(wrap_username_scan({"results": bad}))
        assert trust["verdict"] == "unverified"
        assert "no_sites_checked" in trust["warnings"]

    def test_email_mx_records(self, bad: Any) -> None:
        trust = _trust(wrap_email({"validation": {
            "format_valid": True, "mx_reachable": True, "mx_records": bad}}))
        assert trust["extra"]["mx_count"] == 0
        assert "mx_records_unreadable" in trust["warnings"]
        assert "mx_inferred_from_a_record_fallback" not in trust["warnings"]

    def test_phone_social_checks(self, bad: Any) -> None:
        trust = _trust(wrap_phone({"parsed": {"valid": True}, "social_checks": bad}))
        assert trust["verdict"] == "heuristic"
        assert trust["extra"]["messengers_checked"] == []

    def test_ip_dnsbl_hits(self, bad: Any) -> None:
        trust = _trust(wrap_ip({"dnsbl": {"listed": True, "hits": bad}}))
        assert trust["extra"]["is_dnsbl_listed"] is True
        assert "dnsbl_listed:unknown" in trust["warnings"]
        assert any("Listed on at least 1 blocklist" in r for r in trust["reasoning"])

    def test_domain_ct_alive(self, bad: Any) -> None:
        trust = _trust(wrap_domain({"ct_alive": {"alive": bad}}))
        assert trust["extra"]["ct_alive_count"] == 0
        assert "ct_alive_unreadable" in trust["warnings"]

    def test_identity_results(self, bad: Any) -> None:
        good = {"result": {"results": [FOUND]}}
        assert corroborate_identities(
            [("a", {"result": {"results": bad}}), ("b", good)],
            min_shared_platforms=1) == {}


@pytest.mark.parametrize("bad", NOT_A_DICT)
class TestEntryThatShouldBeADict:
    """The well-formed neighbour still counts; a blocklist hit is never lost."""

    def test_ip_dnsbl_hit(self, bad: Any) -> None:
        trust = _trust(wrap_ip({"dnsbl": {"listed": True, "hits": [bad, {"name": "zen"}]}}))
        assert trust["extra"]["dnsbl_hits"] == [None, "zen"]
        assert [w for w in trust["warnings"] if w.startswith("dnsbl_listed:")] == [
            "dnsbl_listed:unknown", "dnsbl_listed:zen"]
        assert any("Listed on 2 blocklist(s)" in r for r in trust["reasoning"])

    def test_identity_result(self, bad: Any) -> None:
        env = {"result": {"results": [bad, FOUND]}}
        links = corroborate_identities([("a", env), ("b", env)], min_shared_platforms=1)
        assert links["a"]["links"][0]["shared_platforms"] == ["GitHub"]


@pytest.mark.parametrize("bad", [None, "error: timeout", 5, True, [1], ["email"]])
def test_pipeline_modules_that_are_not_a_dict(bad: Any) -> None:
    trust = _trust(wrap_pipeline({"modules": bad}))
    assert trust["verdict"] == "unverified"
    assert trust["extra"]["module_count"] == 0


@pytest.mark.parametrize("site", [["GitHub"], {"name": "GitHub"}])
@pytest.mark.parametrize("username", [None, "alice"])
def test_site_that_cannot_be_hashed(site: Any, username: str | None) -> None:
    trust = _trust(wrap_username_scan(
        {"results": [{"site": site, "status": "found"}]}, username=username))
    assert trust["verdict"] == "heuristic"
    assert trust["extra"]["sites_found"] == 1
    assert "1_hits_with_unreadable_site" in trust["warnings"]


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_count_that_is_not_finite(bad: float) -> None:
    email = _trust(wrap_email({"services_found": bad, "validation": {"format_valid": True}}))
    assert email["extra"]["services_found"] == 0
    domain = _trust(wrap_domain({"ct_logs": {"count": bad}}))
    assert domain["extra"]["ct_log_count"] == 0
    assert "ct_log_count_unreadable" in domain["warnings"]


@pytest.mark.parametrize("hits", [None, [], [{"name": None}]])
def test_listed_address_without_hits_still_warns(hits: Any) -> None:
    trust = _trust(wrap_ip({"dnsbl": {"listed": True, "hits": hits}}))
    assert "dnsbl_listed:unknown" in trust["warnings"]
    assert not any("Listed on 0" in r for r in trust["reasoning"])


def test_unlisted_address_gets_no_blocklist_warning() -> None:
    trust = _trust(wrap_ip({"dnsbl": {"listed": False, "hits": ["zen"]}}))
    assert not any(w.startswith("dnsbl_listed:") for w in trust["warnings"])
    clean = _trust(wrap_ip({"dnsbl": {"listed": False, "hits": []}}))
    assert clean["extra"]["dnsbl_hits"] == []


def test_well_formed_payloads_get_no_unreadable_warning() -> None:
    envelopes = [
        wrap_username_scan({"results": [FOUND, {"status": "found"}]}),
        wrap_username_scan({"results": [{"site": ["GitHub"], "status": "not_found"}]}),
        wrap_email({"validation": {
            "format_valid": True, "mx_reachable": True, "mx_records": []}}),
        wrap_domain({"ct_logs": {"count": "3"}, "ct_alive": {"alive": []}}),
        wrap_domain({}),
    ]
    for env in envelopes:
        assert not any("unreadable" in w for w in _trust(env)["warnings"])
    assert "mx_inferred_from_a_record_fallback" in envelopes[2]["trust"]["warnings"]


@pytest.mark.parametrize("bad", [5, True, ["timeout"], {"code": 500}])
def test_metadata_error_that_is_not_text(bad: Any) -> None:
    trust = _trust(wrap_metadata({"error": bad}))
    assert trust["verdict"] == "unverified"
    assert trust["errors"] == [str(bad)]


@pytest.mark.parametrize("kind", [list, tuple, set, iter])
def test_any_real_sequence_is_still_read(kind: Any) -> None:
    """The guard rejects wrong types, not a tuple or set a Python caller passes."""
    trust = _trust(wrap_email({"validation": {
        "format_valid": True, "mx_reachable": True, "mx_records": kind(["mx1", "mx2"])}}))
    assert trust["extra"]["mx_count"] == 2


BREACH = {"password_check": {"checked": True}, "email_check": {"checked": True}}
MISS = {"site": "GitLab", "status": "not_found"}


@pytest.mark.parametrize("bad", ["error: timeout", "", 5, False, [], [1]])
def test_pipeline_module_that_is_not_a_dict_is_the_weakest_link(bad: Any) -> None:
    trust = _trust(wrap_pipeline({"modules": {"breach": BREACH, "ip": bad}}))
    assert trust["verdict"] == "unverified"
    assert trust["extra"]["weakest_module"] == "ip"
    assert "pipeline_malformed_modules:ip" in trust["warnings"]
    assert any("(ip)" in r and "not an object" in r for r in trust["reasoning"])


def test_pipeline_malformed_module_with_an_unknown_name_is_reported_once() -> None:
    trust = _trust(wrap_pipeline({"modules": {"zeta": 1, "alpha": "x"}}))
    assert "pipeline_malformed_modules:alpha,zeta" in trust["warnings"]
    assert not any(w.startswith("pipeline_unmapped_modules") for w in trust["warnings"])


def test_pipeline_module_that_did_not_run_is_not_a_link() -> None:
    absent = wrap_pipeline({"modules": {"breach": BREACH}})["trust"]
    assert absent["verdict"] == "verified"
    assert _trust(wrap_pipeline({"modules": {"breach": BREACH, "ip": None}})) == absent


@pytest.mark.parametrize("bad", NOT_A_DICT)
def test_unreadable_scan_rows_count_as_sites_that_failed(bad: Any) -> None:
    trust = _trust(wrap_username_scan({"results": [MISS] + [bad] * 9}))
    assert trust["verdict"] == "unverified"
    assert "majority_sites_errored" in trust["warnings"]
    assert "9_unreadable_result_rows" in trust["warnings"]
    assert trust["extra"]["sites_errored"] == 9
    assert trust["extra"]["sites_checked"] == 10


def test_unreadable_scan_row_weighs_the_same_as_an_error_row() -> None:
    junk = _trust(wrap_username_scan({"results": [FOUND, MISS, MISS, "x", "x"]}))
    failed = {"status": "error"}
    error = _trust(wrap_username_scan({"results": [FOUND, MISS, MISS, failed, failed]}))
    assert (junk["verdict"], junk["confidence"]) == (error["verdict"], error["confidence"])
    assert junk["extra"] == error["extra"]
    assert not any("unreadable" in w for w in error["warnings"])


def test_unreadable_scan_row_is_not_said_to_have_responded() -> None:
    trust = _trust(wrap_username_scan({"results": [MISS, MISS, MISS, "error"]}))
    assert trust["reasoning"][0].startswith("3 sites responded cleanly")
