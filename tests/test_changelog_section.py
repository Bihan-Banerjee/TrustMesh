"""The release-notes extractor used by the release workflow."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts.changelog_section import extract, main

SAMPLE = """# Changelog

## [Unreleased]

## [1.1.0] - 2026-12-20

### Added

- New thing.

## [1.0.0] - 2026-12-12

### Added

- First thing.

[Unreleased]: https://github.com/o/r/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/o/r/compare/v1.0.0...v1.1.0
"""


def test_extracts_middle_section() -> None:
    assert extract(SAMPLE, "1.1.0") == "### Added\n\n- New thing.\n"


def test_accepts_tag_prefix_and_strips_link_footer() -> None:
    notes = extract(SAMPLE, "v1.0.0")
    assert notes == "### Added\n\n- First thing.\n"
    assert "https://" not in notes


def test_missing_or_empty_section_fails() -> None:
    with pytest.raises(LookupError):
        extract(SAMPLE, "9.9.9")
    with pytest.raises(LookupError):
        extract(SAMPLE, "Unreleased")


def test_real_changelog_has_current_version(tmp_path: Path) -> None:
    from trustmesh import __version__

    out = tmp_path / "notes.md"
    assert main([__version__, "-o", str(out)]) == 0
    assert out.read_text("utf-8").strip()
