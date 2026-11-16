from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest

from crypto_radar.model import ScanResult
from crypto_radar.scan import scan_path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"

ScanSource = Callable[..., ScanResult]


@pytest.fixture
def scan_source(tmp_path: Path) -> ScanSource:
    """Escanea un fragmento de código escrito en un fichero temporal."""

    def run(code: str, name: str = "muestra.py") -> ScanResult:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(code, encoding="utf-8")
        return scan_path(target)

    return run


def kb_ids(result: ScanResult) -> list[str]:
    return sorted(a.algorithm_id or a.name for a in result.assets)


def found(result: ScanResult) -> set[tuple[str, int | None, str]]:
    """(fichero, línea, id de la KB) de cada activo."""
    return {(a.location.path, a.location.line, a.algorithm_id or a.name) for a in result.assets}
