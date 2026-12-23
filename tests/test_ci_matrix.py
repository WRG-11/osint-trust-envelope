"""The Python versions CI runs are the ones ``pyproject.toml`` advertises.

Read with regexes: the package supports Python 3.10, which has no ``tomllib``,
and takes no YAML dependency.
"""
from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _read(path: str) -> str:
    return (REPO_ROOT / path).read_text(encoding="utf-8")


def test_classifiers_list_exactly_the_versions_ci_runs() -> None:
    matrix = re.search(r"python-version: \[(.+?)\]", _read(".github/workflows/ci.yml")).group(1)
    tested = re.findall(r'"(3\.\d+)"', matrix)
    advertised = re.findall(r'"Programming Language :: Python :: (3\.\d+)"',
                            _read("pyproject.toml"))
    assert advertised == tested


def test_requires_python_is_the_oldest_tested_version() -> None:
    floor = re.search(r'requires-python = ">=(3\.\d+)"', _read("pyproject.toml")).group(1)
    assert f'python-version: ["{floor}"' in _read(".github/workflows/ci.yml")
