"""The README's Python examples print what their comments say they print.

Every ``python`` block is executed; an expression followed by a ``# -> value``
or ``# value`` comment (which may run over the next comment lines) is compared
with that value. A list ending in ``...`` is compared as a prefix. The context
table is compared with the caps the code applies.

What it does not check: comments written as a sentence ("capped at ...").
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from osint_trust_envelope import trust as t

REPO_ROOT = Path(__file__).resolve().parents[1]
README = (REPO_ROOT / "README.md").read_text(encoding="utf-8")


def _literal_prefix(text: str):
    """The Python literal ``text`` starts with, or ``None`` when it is prose."""
    for end in range(len(text), 0, -1):
        try:
            return ast.literal_eval(text[:end])
        except (SyntaxError, ValueError):
            continue
    return None


def _claims(block: str):
    """``(expression source, claimed value)`` for each commented expression."""
    lines = block.splitlines()
    for node in ast.parse(block).body:
        if not isinstance(node, ast.Expr):
            continue
        parts = [lines[node.end_lineno - 1][node.end_col_offset:].strip()]
        for line in lines[node.end_lineno:]:
            if not line.strip().startswith("#"):
                break
            parts.append(line.strip())
        comment = " ".join(p.lstrip("#").strip() for p in parts if p)
        value = _literal_prefix(comment.removeprefix("->").strip())
        if value is not None:
            yield ast.get_source_segment(block, node), value


def test_readme_examples_print_what_their_comments_say(monkeypatch) -> None:
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.setattr(t, "_get_site_confidences", t._get_site_confidences)
    namespace: dict = {"raw": {"rdap": {"found": True}}}
    checked = 0
    for block in re.findall(r"^```python\n(.*?)^```", README, re.MULTILINE | re.DOTALL):
        tree = ast.parse(block)
        claims = dict(_claims(block))
        for node in tree.body:
            source = ast.get_source_segment(block, node)
            if source not in claims:
                exec(compile(ast.Module([node], []), "README.md", "exec"), namespace)  # noqa: S102
                continue
            actual = eval(source, namespace)
            claimed = claims[source]
            if isinstance(claimed, list) and claimed and claimed[-1] is Ellipsis:
                claimed, actual = claimed[:-1], actual[: len(claimed) - 1]
            assert actual == claimed, f"README says {source} is {claimed!r}, got {actual!r}"
            checked += 1
    assert checked == 13, "an example output was added, removed or turned into prose"


def test_readme_context_table_matches_the_caps() -> None:
    section = README.split("## Optional: deployment-context confidence caps", 1)[1]
    printed = {
        name: float(cap)
        for names, cap in re.findall(r"^\| (`.+?`.*?) \| (\d\.\d+)", section, re.MULTILINE)
        for name in re.findall(r"`(\w+)`", names)
    }
    expected = {name: t._CONTEXT_PROFILES[name]["confidence_cap"] for name in t.VALID_CONTEXTS}
    expected["None"] = t._CONTEXT_PROFILES["default"]["confidence_cap"]
    assert printed == expected


def test_history_is_consulted_only_with_a_username(monkeypatch) -> None:
    asked: list[str] = []
    monkeypatch.setattr(t, "_get_site_confidences", lambda name: asked.append(name) or {})
    scan = {"results": [{"site": "a", "status": "found"}]}
    t.wrap_username_scan(scan)
    assert asked == []
    t.wrap_username_scan(scan, username="someone")
    assert asked == ["someone"]
    assert "only when you pass `username=`" in " ".join(README.split())
