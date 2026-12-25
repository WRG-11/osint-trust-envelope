# osint-trust-envelope

[![CI](https://github.com/WRG-11/osint-trust-envelope/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WRG-11/osint-trust-envelope/actions/workflows/ci.yml)
[![CodeQL](https://github.com/WRG-11/osint-trust-envelope/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/WRG-11/osint-trust-envelope/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/WRG-11/osint-trust-envelope)](https://github.com/WRG-11/osint-trust-envelope/blob/main/LICENSE)

A Python library that limits how confident an OSINT result is allowed to look, by source type.

The failure mode: a username "found" on 40 sites and a password confirmed against a
breach corpus get the same green checkmark, although only one of them is strong evidence.

What this does: it wraps each result in a `{"result": ..., "trust": ...}` envelope whose
verdict cannot go above what that source type supports. The limit is in the code, not in
the caller's discipline.

For developers whose tool shows OSINT lookups to someone who will act on them.

```bash
git clone https://github.com/WRG-11/osint-trust-envelope && cd osint-trust-envelope
python demo.py    # Python 3.10 or newer, nothing to install
```

First of the demo's cases, as printed (the `reasoning` lines follow in the full output):

```
[1] Phone (+1, libphonenumber, 1 WhatsApp hit) - capped at inferred
  verdict    : inferred
  confidence : 0.66
  warnings   :
    - number_portability_not_reflected
    - ownership_not_determinable_from_number_alone
    - parsed_via_libphonenumber
    - single_messenger_presence_only
    - messenger_presence_hits=1
```

A phone result does not come back `verified`, whatever input you give it.
[Per-source ceilings](#per-source-ceilings-and-why-they-exist) · [What this is not](#what-this-is-not)

Status: experimental. No runtime dependencies. Not on PyPI yet. The library makes no
network calls; you bring the raw result. The confidence numbers are hand-calibrated
heuristics and have not been validated against a labelled corpus.

## Install

```bash
# Not on PyPI yet. From a checkout of this repository:
pip install .
```

## In code

```python
from osint_trust_envelope import wrap_phone

env = wrap_phone({
    "parsed": {"valid": True, "country_code": "+1", "enrichment_source": "libphonenumber"},
    "social_checks": [{"platform": "WhatsApp", "possible": True}],
})

env["trust"]["verdict"]      # -> "inferred"   (never "verified", by design)
env["trust"]["confidence"]   # -> 0.66
env["trust"]["warnings"]     # -> ["number_portability_not_reflected",
                             #     "ownership_not_determinable_from_number_alone", ...]
```

---

## The verdict ladder

Four levels, most trustworthy to least:

| Verdict | Meaning | Confidence band |
| --- | --- | --- |
| `verified` | A real, authoritative source confirmed it (HIBP k-anonymity, an RDAP/DNS resolve, EXIF parsed from a local file). | 0.85 - 1.00 |
| `inferred` | Real data was retrieved, but the interpretation is indirect (an MX record exists; an avatar URL returned 200). | 0.55 - 0.80 |
| `heuristic` | Pattern/regex/404-scraping. False positives are expected. | 0.25 - 0.55 |
| `unverified` | The check was attempted but nothing came back, or the input was malformed. The honest "we don't know". | 0.00 - 0.20 |

`confidence` is a separate 0-1 number that tracks the verdict but lets you
order results *within* a band.

**These bands are enforced, not advisory.** They live in `VERDICT_BANDS` and
every wrapper funnels through one check, so a verdict label can never be paired
with a confidence its own band cannot hold. The two directions are deliberately
asymmetric:

- a confidence **above** the ceiling is clamped down (`band_cap:<verdict>:<max>`);
- a confidence **below** the floor **demotes the verdict**
  (`band_demoted:<from>-><to>`) rather than raising the number. Inflating a
  confidence to match its label would be the library asserting more than it
  measured, which is the failure this package exists to prevent.

The one exception is a deployment-context cap (below): that lowers the number
as a matter of policy, not evidence, so it never demotes the verdict.

> Note on the word **`verified`**: it is a verdict *label* meaning "an
> authoritative upstream source confirmed this", assigned from the raw data you
> pass in. The library performs no network calls and makes no independent claim
> about your data - it records the ceiling the source type allows.

---

## Per-source ceilings (and why they exist)

This table is the library. Each wrapper enforces a maximum verdict because of a
concrete tradecraft reason the source type can't escape.

| Wrapper | Max verdict | Why it can't go higher |
| --- | --- | --- |
| `wrap_phone` | **inferred** | Number portability (MNP) breaks prefix-to-carrier inference; messenger presence proves *reachability*, not ownership; a paid reverse-lookup gives a *current* carrier, never an identity. |
| `wrap_email` | **inferred** | An MX record proves the domain accepts mail, not that *this* mailbox exists or is read; aliases, forwarders and catch-all rules are invisible from outside; SPF/DMARC describe handling policy, not ownership. |
| `wrap_username_scan` | **heuristic** (-> inferred with cross-platform corroboration, historical track record, or zero hits across N responsive sites) | HTTP-status / 404-based detection is structurally fragile - false positives are expected. Cross-platform agreement or a per-site reliability history earns a promotion. Zero hits across N sites that *responded* is a strong negative and yields `inferred 0.60`. |
| `wrap_company` | **inferred** | A GitHub org is a real API hit, but the social-presence half is 404-scraped. |
| `wrap_avatar` | **inferred** | "A profile image exists at this URL" is not "owned by the target"; correlation is probabilistic. |
| `wrap_paste` | **inferred** | Hits require manual relevance review; the presence of a string is not attribution. |
| `wrap_ip` | **verified** (all 3 base sources, <= 0.92; <= 0.95 for a Tor exit). Two of three lands at `inferred` - it does not clear the 0.85 verified floor. | Geo + RDAP + reverse-DNS can corroborate each other, but geolocation is ISP-level, never user-level. |
| `wrap_domain` | **verified** (<= 0.96). Two of four base sources alone lands at `inferred`; two plus DNSSEC / CT / SSL-deep corroboration clears the floor. | DNS + RDAP + SSL + HTTP are authoritative *for the domain*; registrar/WHOIS data is frequently privacy-redacted. |
| `wrap_breach` | **verified** (<= 0.97) | The HIBP k-anonymity password check is cryptographically real; the email-breach path needs a paid key. |
| `wrap_whois` / `wrap_ssl` / `wrap_metadata` | **verified** | RDAP API, a TLS handshake, and a local binary parse are authoritative for what they measure (EXIF can still be spoofed or stripped). |
| `wrap_name` | heuristic | Nothing is looked up: a name is expanded into candidate handles for a later scan. |
| `wrap_pipeline` | **= weakest sub-module** | A pipeline is only as trustworthy as its least-trustworthy link. |
| `wrap_generic` | whatever the caller passes (`unverified` by default) | The fallback for a source without its own wrapper: it derives no ceiling, so the verdict is your assertion. |

Mandatory honesty disclaimers ride along in `trust.warnings` and are always
present for the relevant source type - e.g. a number that parses always carries
`number_portability_not_reflected`; an email always carries
`mailbox_existence_not_proven`; an IP always carries
`ip_geolocation_is_isp_level_not_user_level`. They cannot be configured off.

---

## What this is **not**

Being honest about the tool is the same discipline the tool encodes:

- **The confidence anchors and ceilings are hand-calibrated tradecraft
  heuristics, not measured precision/recall.** They have **not** been validated
  against a labelled external corpus. The numbers express a *relative epistemic
  ordering* ("an MX record is worth more than a regex match, less than a DNSSEC
  resolve"), not a probability you should bet on. No accuracy figure is claimed.
- **It performs no lookups.** It does not call any API, resolve any DNS, or
  touch the network. You bring the raw result from your own adapters; this
  layer only assigns the trust envelope.
- **It does not make a person-level identity determination.** Every wrapper
  that touches identity caps below `verified` precisely because identity cannot
  be established from these signals.

If you wire this into a product, surface the verdict and the warnings - not a
bare green checkmark.

---

## Checking an envelope

Every result also explains itself. `trust.reasoning` carries a short, ordered
account of *why* the verdict came out that way - which sources answered, which
signal set the ceiling, what held it back:

```python
from osint_trust_envelope import wrap_ip

env = wrap_ip({"geolocation": {"found": True}, "rdap": {"found": True},
               "reverse_dns": {}})

env["trust"]["verdict"]    # -> "inferred"  (2 of 3 does not clear the verified floor)
env["trust"]["reasoning"]  # -> ["2 of 3 base sources answered (geolocation, RDAP).",
                           #     "Geolocation resolves to the ISP, never to a person."]
```

And the contract itself is checkable. `validate_envelope` returns the list of
violations in an envelope - shape, required fields and their types, a known
verdict, and the band invariant - so a consumer can assert on the guarantee
rather than trust it:

```python
from osint_trust_envelope import validate_envelope

validate_envelope(env)          # -> []   (clean)

validate_envelope({"result": {}, "trust": {
    "verdict": "verified", "confidence": 0.40, "method": "m", "source": "s",
    "warnings": [], "errors": [], "reasoning": []}})
# -> ['trust.confidence 0.4 is below the verified floor 0.85 and no
#     context_cap warning explains it']
```

It never raises - malformed input is reported, not thrown - so it is safe on a
payload deserialised from JSON or produced by an older version of this package.

It deliberately does **not** judge whether the verdict is the *right* one for
your data. Nothing outside your own adapters can know that, and a validator
that pretended otherwise would be the same overclaim in a new place.

---

## Two results to read carefully

**Zero hits across N responsive sites is a strong negative (`inferred`, not `unverified`)**

When a scanner checks 100 sites and finds zero hits, and those sites all
responded cleanly, that is evidence of absence — not missing data. The library
returns `inferred 0.60`:

```python
from osint_trust_envelope import wrap_username_scan

env = wrap_username_scan({
    "sites_checked": 100,
    "sites_found": 0,
    "results": [{"status": "not_found"}] * 100,
})
env["trust"]["verdict"]     # "inferred"   (100 sites responded; absence is evidence)
env["trust"]["confidence"]  # 0.60
```

If the scanner could not run at all (binary missing, subprocess timeout),
signal adapter failure with `sites_checked=0` and an empty results list.
This yields `unverified` — the honest "no data" state, distinct from a
negative signal:

```python
env = wrap_username_scan({"sites_checked": 0, "sites_found": 0, "results": []})
env["trust"]["verdict"]     # "unverified"  (no data collected)
```

**RDAP-only domain lookup yields `inferred`, not `verified`**

A keyless RDAP lookup gives one of four authoritative signals (DNS, RDAP,
SSL, HTTP). One signal is enough for `inferred 0.55` but not `verified`:

```python
from osint_trust_envelope import wrap_domain

env = wrap_domain({
    "rdap": {"found": True},
    "dns": {},
    "ssl": {"has_ssl": False},
    "http": {"reachable": False},
})
env["trust"]["verdict"]    # "inferred"   (one source; not verified)
env["trust"]["confidence"] # 0.55
env["trust"]["warnings"]   # ["only_one_source_responded", ...]
```

---

## Optional: historical per-site enrichment

`wrap_username_scan` can lift a verdict from `heuristic` toward `inferred` when
it has a *historical reliability score* per site. That data source is a
pluggable seam, **not bundled** (the core stays zero-dependency):

```python
import osint_trust_envelope.trust as trust

# username -> {site: reliability_score 0..1}
def my_history(username: str) -> dict[str, float]:
    return load_scores_for(username)

trust._get_site_confidences = my_history
# optional: trust._detect_site_anomaly = my_anomaly_detector
```

The shipped defaults are no-ops, so out of the box the scanner uses only the
static ladder. Wiring a provider is entirely opt-in, and it is consulted only
when you pass `username=` to `wrap_username_scan`.

---

## Optional: deployment-context confidence caps

Different operational settings tolerate different amounts of false-positive
risk. A hobbyist ("casual") deployment wants permissive results; a compliance
or threat-intel deployment ("gov") needs every verdict to be defensible even
when the upstream signals are strong. `wrap_username_scan`, `wrap_email`,
`wrap_phone`, `wrap_ip`, and `wrap_domain` accept an optional keyword-only
`context` argument that clamps the final confidence:

```python
from osint_trust_envelope import wrap_domain

env = wrap_domain(raw, context="gov")
env["trust"]["confidence"]  # capped at <= 0.70, regardless of the raw signal strength
env["trust"]["warnings"]    # includes "context:gov" and, if it fired, "context_cap:0.70"
```

| Context | Confidence cap |
| --- | --- |
| `default` / `None` | 1.0 (no cap) |
| `casual` | 1.0 (no cap) |
| `strict` | 0.80 |
| `gov` | 0.70 |

The cap only affects `confidence`, never the `verdict` tier itself — a `gov`
context can still report `verified`, just never above 0.70. Omitting
`context` entirely (the default) is fully backward compatible.

---

## Run the tests

```bash
pip install ".[dev]"
pytest
```

---

## Help

Questions, bugs and wrong ceilings go to the
[issue tracker](https://github.com/WRG-11/osint-trust-envelope/issues). Report a vulnerability
privately, as [SECURITY.md](SECURITY.md) describes.

## License

MIT - see [LICENSE](LICENSE).

## Related projects

- [wrg-sigma-rules](https://github.com/WRG-11/wrg-sigma-rules): Sigma rules for ransomware, threat
  actors and AI/LLM vulnerabilities, with an MCP server that validates and converts them
- [mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab): a vulnerable-by-design MCP
  server for practising object-level authorization bugs, with Semgrep rules that look for them
- [devguard-scan](https://github.com/WRG-11/devguard-scan): a secret scanner for the browser, the
  command line and CI
- [ai-security-toolkit](https://github.com/WRG-11/ai-security-toolkit): a prompt injection detector, an
  LLM scanner and an LLM firewall in standard-library Python, with two vulnerable labs
- [desktop-automation-mcp](https://github.com/WRG-11/desktop-automation-mcp): an MCP server that operates
  only the Windows application windows named in a policy file
