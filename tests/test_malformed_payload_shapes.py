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

    def test_phone_social_checks(self, bad: Any) -> None:
        trust = _trust(wrap_phone({"parsed": {"valid": True}, "social_checks": bad}))
        assert trust["verdict"] == "heuristic"
        assert trust["extra"]["messengers_checked"] == []

    def test_ip_dnsbl_hits(self, bad: Any) -> None:
        trust = _trust(wrap_ip({"dnsbl": {"listed": True, "hits": bad}}))
        assert trust["extra"]["dnsbl_hits"] == []
        assert trust["extra"]["is_dnsbl_listed"] is True

    def test_domain_ct_alive(self, bad: Any) -> None:
        trust = _trust(wrap_domain({"ct_alive": {"alive": bad}}))
        assert trust["extra"]["ct_alive_count"] == 0

    def test_identity_results(self, bad: Any) -> None:
        good = {"result": {"results": [FOUND]}}
        assert corroborate_identities(
            [("a", {"result": {"results": bad}}), ("b", good)],
            min_shared_platforms=1) == {}


@pytest.mark.parametrize("bad", NOT_A_DICT)
class TestEntryThatShouldBeADict:
    """The malformed entry is skipped; its well-formed neighbour still counts."""

    def test_ip_dnsbl_hit(self, bad: Any) -> None:
        trust = _trust(wrap_ip({"dnsbl": {"listed": True, "hits": [bad, {"name": "zen"}]}}))
        assert trust["extra"]["dnsbl_hits"] == ["zen"]
        assert [w for w in trust["warnings"] if w.startswith("dnsbl_listed:")] == [
            "dnsbl_listed:zen"]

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


@pytest.mark.parametrize("bad", [float("inf"), float("-inf"), float("nan")])
def test_count_that_is_not_finite(bad: float) -> None:
    email = _trust(wrap_email({"services_found": bad, "validation": {"format_valid": True}}))
    assert email["extra"]["services_found"] == 0
    assert _trust(wrap_domain({"ct_logs": {"count": bad}}))["extra"]["ct_log_count"] == 0


@pytest.mark.parametrize("kind", [list, tuple, set, iter])
def test_any_real_sequence_is_still_read(kind: Any) -> None:
    """The guard rejects wrong types, not a tuple or set a Python caller passes."""
    trust = _trust(wrap_email({"validation": {
        "format_valid": True, "mx_reachable": True, "mx_records": kind(["mx1", "mx2"])}}))
    assert trust["extra"]["mx_count"] == 2
