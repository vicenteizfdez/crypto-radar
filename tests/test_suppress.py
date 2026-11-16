from __future__ import annotations

from crypto_radar.suppress import find, parse_directives
from tests.conftest import ScanSource

RULE = "PY-HASH-HASHLIB"


def test_misma_linea_con_motivo(scan_source: ScanSource) -> None:
    code = f"import hashlib\nhashlib.md5(b)  # crypto-radar: ignore[{RULE}] huella de caché\n"
    result = scan_source(code)
    assert result.findings == [] and result.assets == []
    (supp,) = result.suppressions
    assert supp.rule_id == RULE and supp.reason == "huella de caché" and supp.location.line == 2


def test_linea_anterior(scan_source: ScanSource) -> None:
    code = f"import hashlib\n# crypto-radar: ignore[{RULE}] identificador, no seguridad\nhashlib.md5(b)\n"
    assert scan_source(code).findings == []


def test_sin_motivo_no_silencia(scan_source: ScanSource) -> None:
    result = scan_source(f"import hashlib\nhashlib.md5(b)  # crypto-radar: ignore[{RULE}]\n")
    assert len(result.findings) == 1 and result.suppressions == []
    assert [loc.line for loc in result.invalid_suppressions] == [2]


def test_motivo_demasiado_corto_no_silencia(scan_source: ScanSource) -> None:
    result = scan_source(f"import hashlib\nhashlib.md5(b)  # crypto-radar: ignore[{RULE}] ok\n")
    assert len(result.findings) == 1 and len(result.invalid_suppressions) == 1


def test_otra_regla_no_silencia(scan_source: ScanSource) -> None:
    result = scan_source(
        "import hashlib\nhashlib.md5(b)  # crypto-radar: ignore[PY-HMAC] no aplica\n"
    )
    assert len(result.findings) == 1 and result.invalid_suppressions == []


def test_no_alcanza_a_dos_lineas(scan_source: ScanSource) -> None:
    code = (
        f"import hashlib\n# crypto-radar: ignore[{RULE}] solo la siguiente\nx = 1\nhashlib.md5(b)\n"
    )
    assert len(scan_source(code).findings) == 1


def test_varias_reglas_y_comentario_js() -> None:
    directives = parse_directives("foo(); // crypto-radar: ignore[A-1, B-2] motivo suficiente\n")
    assert find(directives, 1, "B-2") is not None
    assert find(directives, 1, "C-3") is None
    assert find(directives, None, "A-1") is None


def test_comentario_de_bloque() -> None:
    directives = parse_directives("/* crypto-radar: ignore[A-1] motivo suficiente */\nfoo();\n")
    found = find(directives, 2, "A-1")
    assert found is not None and found.valid and found.reason == "motivo suficiente"
