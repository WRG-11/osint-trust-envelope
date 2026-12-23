"""The README's "Per-source ceilings" table, held against what the wrappers return.

Each wrapper is run over every combination of the inputs its ladder reads; the
strongest verdict and confidence that come out are what the table has to print.
Adding a wrapper, dropping a row, or moving a number on either side fails here.

What it does not check: the "why" prose, and an input key a wrapper starts
reading that is not listed below. Add the key here when you add it to a ladder.
"""
from __future__ import annotations

import itertools
import re
from pathlib import Path

import pytest

from osint_trust_envelope import trust as t

REPO_ROOT = Path(__file__).resolve().parents[1]
RANK = {t.UNVERIFIED: 0, t.HEURISTIC: 1, t.INFERRED: 2, t.VERIFIED: 3}
FLAG = (False, True)


def _combos(**axes):
    for values in itertools.product(*axes.values()):
        yield dict(zip(axes, values, strict=True))


def _strongest(envelopes) -> tuple[str, float]:
    _, confidence, verdict = max(
        (RANK[e["trust"]["verdict"]], e["trust"]["confidence"], e["trust"]["verdict"])
        for e in envelopes
    )
    return verdict, confidence


def _ip(tor=FLAG, sources=(0, 1, 2, 3)):
    for p in _combos(geo=FLAG, rdap=FLAG, rdns=FLAG, tor=tor):
        if p["geo"] + p["rdap"] + p["rdns"] in sources:
            yield t.wrap_ip({
                "geolocation": {"found": p["geo"]}, "rdap": {"found": p["rdap"]},
                "reverse_dns": {"hostname": "a.example" if p["rdns"] else None},
                "tor": {"is_tor": p["tor"]},
            })


def _domain(sources=(0, 1, 2, 3, 4), boosted=FLAG):
    healthy = {"protocol_class": "modern", "cipher_class": "strong", "san_match": True,
               "is_self_signed": False, "expiry_status": "ok"}
    for p in _combos(dns=FLAG, rdap=FLAG, ssl=FLAG, http=FLAG,
                     dnssec=boosted, ct=boosted, deep=boosted):
        if p["dns"] + p["rdap"] + p["ssl"] + p["http"] in sources:
            yield t.wrap_domain({
                "dns": {"a_records": ["192.0.2.1"] if p["dns"] else []},
                "rdap": {"found": p["rdap"]},
                "ssl": {"has_ssl": p["ssl"], **(healthy if p["deep"] else {})},
                "http": {"reachable": p["http"]},
                "dnssec": {"validated": p["dnssec"]},
                "ct_logs": {"count": 3 if p["ct"] else 0},
            })


def _scan(*, history: tuple = (None, 0.0, 0.5, 1.0), emails=(None, "a@example.com"),
          found=(0, 1, 5, 10)):
    """Ten responding sites. ``history`` is the per-site score the seam returns."""
    original = t._get_site_confidences
    try:
        for p in _combos(score=history, email=emails, found=found,
                         strict=FLAG, context=(None, "casual")):
            scores = {} if p["score"] is None else {f"s{i}": p["score"] for i in range(10)}
            t._get_site_confidences = lambda _username, scores=scores: scores
            yield t.wrap_username_scan(
                {"sites_checked": 10, "sites_found": p["found"], "results": [
                    {"site": f"s{i}", "status": "found" if i < p["found"] else "not_found"}
                    for i in range(10)]},
                username="someone", corroborating_email=p["email"],
                strict=p["strict"], context=p["context"],
            )
    finally:
        t._get_site_confidences = original


def _email():
    for p in _combos(fmt=FLAG, mx=FLAG, provider=(None, "Example"), policy=(None, "none", "reject"),
                     services=(0, 2), disposable=FLAG, role=FLAG):
        yield t.wrap_email({"validation": {
            "format_valid": p["fmt"], "mx_reachable": p["mx"], "mx_provider": p["provider"],
            "dmarc": {"present": p["policy"] is not None, "policy": p["policy"]},
            "disposable": p["disposable"], "role_account": {"is_role": p["role"]},
        }, "services_found": p["services"]})


def _phone():
    for p in _combos(valid=FLAG, source=("regex", "libphonenumber"), hits=(0, 1, 2), lookup=FLAG):
        yield t.wrap_phone({
            "parsed": {"valid": p["valid"], "enrichment_source": p["source"]},
            "social_checks": [{"platform": "x", "possible": True}] * p["hits"],
            "reverse_lookup": {"lookup_done": p["lookup"]},
        })


def _breach():
    password = ({}, {"checked": True}, {"checked": False, "error": "x"})
    email = ({}, {"checked": True}, {"skipped": True}, {"checked": False, "error": "y"})
    for p in _combos(pw=password, em=email):
        yield t.wrap_breach({"password_check": p["pw"], "email_check": p["em"]})


# One entry per wrapper with a fixed ceiling. Two wrappers have none and are
# handled by their own tests: wrap_generic and wrap_pipeline.
ENVELOPES = {
    "wrap_username_scan": _scan,
    "wrap_email": _email,
    "wrap_phone": _phone,
    "wrap_ip": _ip,
    "wrap_domain": _domain,
    "wrap_breach": _breach,
    "wrap_avatar": lambda: [t.wrap_avatar({}), t.wrap_avatar({"results": [{"found": True}]})],
    "wrap_company": lambda: [t.wrap_company({}), t.wrap_company({"domain": "example.com"}),
                             t.wrap_company({"github": {"found": True}})],
    "wrap_paste": lambda: [t.wrap_paste({"results": [1] * n}) for n in (0, 1, 5, 50)],
    "wrap_name": lambda: [t.wrap_name({}), t.wrap_name({"name": "A Person"})],
    "wrap_whois": lambda: [t.wrap_whois({}), t.wrap_whois({"found": True})],
    "wrap_ssl": lambda: [t.wrap_ssl({}), t.wrap_ssl({"has_ssl": True})],
    "wrap_metadata": lambda: [t.wrap_metadata({}), t.wrap_metadata({"camera": "x"})],
}


def _table() -> dict[str, tuple[str, str]]:
    """``{wrapper: (max verdict cell, why cell)}`` as the README prints it."""
    text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    section = text.split("## Per-source ceilings", 1)[1].split("\n## ", 1)[0]
    rows: dict[str, tuple[str, str]] = {}
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if line.startswith("|") and cells[0].startswith("`wrap_"):
            for name in re.findall(r"`(wrap_\w+)`", cells[0]):
                assert name not in rows, f"{name} has two rows"
                rows[name] = (cells[1], cells[2])
    return rows


def _bold(cell: str) -> str:
    return re.search(r"\*\*(.+?)\*\*", cell).group(1)


def _verdict(cell: str) -> str:
    return re.match(r"\**(\w+)", cell).group(1)


def _figures(cell: str) -> list[float]:
    return [float(x) for x in re.findall(r"<= (\d\.\d+)", cell)]


def test_every_wrapper_has_a_row_and_every_row_a_wrapper() -> None:
    wrappers = {n for n in dir(t) if n.startswith("wrap_") and callable(getattr(t, n))}
    assert set(_table()) == wrappers
    assert set(ENVELOPES) | {"wrap_generic", "wrap_pipeline"} == wrappers


@pytest.mark.parametrize("name", sorted(ENVELOPES))
def test_the_row_prints_the_strongest_verdict_the_wrapper_returns(name: str) -> None:
    cell, _ = _table()[name]
    strongest, _confidence = _strongest(ENVELOPES[name]())
    promoted = re.search(r"-> (\w+)", cell)
    assert (promoted.group(1) if promoted else _verdict(cell)) == strongest


def test_figures_are_the_strongest_confidence_the_wrapper_returns() -> None:
    expected = {name: [] for name in ENVELOPES}
    expected["wrap_ip"] = [_strongest(_ip(tor=(False,)))[1], _strongest(_ip(tor=(True,)))[1]]
    expected["wrap_domain"] = [_strongest(_domain())[1]]
    expected["wrap_breach"] = [_strongest(_breach())[1]]
    table = _table()
    assert {name: _figures(table[name][0]) for name in ENVELOPES} == expected


def test_username_scan_is_heuristic_until_something_else_agrees() -> None:
    cell, why = _table()["wrap_username_scan"]
    plain = _scan(history=(None,), emails=(None,), found=(1,))
    assert _verdict(cell) == _strongest(plain)[0]
    empty = _strongest(_scan(history=(None,), emails=(None,), found=(0,)))
    assert f"`{empty[0]} {empty[1]:.2f}`" in why


def test_the_partial_verdicts_named_in_the_table() -> None:
    table = _table()
    assert re.findall(r"`(\w+)`", table["wrap_ip"][0]) == [
        _strongest(_ip(tor=(False,), sources=(2,)))[0]]
    assert re.findall(r"`(\w+)`", table["wrap_domain"][0]) == [
        _strongest(_domain(sources=(2,), boosted=(False,)))[0]]
    assert _strongest(_domain(sources=(2,)))[0] == t.VERIFIED  # "two plus corroboration"
    assert f"{t.VERDICT_BANDS[t.VERIFIED][0]} verified floor" in table["wrap_ip"][0]


def test_the_pipeline_row_weakest_submodule() -> None:
    assert _bold(_table()["wrap_pipeline"][0]) == "= weakest sub-module"
    strong = {"found": True, "registrar": "x"}
    weak = {"parsed": {"valid": False}}
    modules = {"domain": {"rdap": strong, "ssl": {"has_ssl": True}, "http": {"reachable": True}},
               "phone": weak}
    alone = [t.wrap_domain(modules["domain"]), t.wrap_phone(weak)]
    combined = t.wrap_pipeline({"modules": modules})["trust"]
    weakest = min(alone, key=lambda e: RANK[e["trust"]["verdict"]])["trust"]
    assert (combined["verdict"], combined["confidence"]) == (
        weakest["verdict"], weakest["confidence"])


def test_the_generic_row_says_the_caller_decides() -> None:
    cell, _ = _table()["wrap_generic"]
    assert cell.startswith("whatever the caller passes")
    assert f"`{t.wrap_generic({})['trust']['verdict']}` by default" in cell
    for verdict in t.VALID_VERDICTS:
        assert t.wrap_generic({}, verdict=verdict)["trust"]["verdict"] == verdict
