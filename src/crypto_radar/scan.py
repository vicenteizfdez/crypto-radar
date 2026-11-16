"""Recorre una ruta y aplica el colector que corresponda a cada fichero."""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from pathlib import Path

from crypto_radar import risk, suppress
from crypto_radar.collectors import code_py
from crypto_radar.engine import Event, evaluate, load_rules
from crypto_radar.kb import KnowledgeBase, load_kb
from crypto_radar.model import CryptoAsset, Finding, Location, ScanResult, Suppression

MAX_FILE_BYTES = 1024 * 1024
SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        ".venv",
        "venv",
        "env",
        "site-packages",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".next",
        ".nuxt",
        "dist",
        "build",
        "out",
        "coverage",
        "htmlcov",
        ".idea",
        ".vscode",
    }
)

Handler = Callable[[str, str, KnowledgeBase], ScanResult]
CodeCollector = Callable[[str], list[Event]]


def iter_files(root: Path) -> Iterator[Path]:
    """Ficheros candidatos bajo `root`. No sigue enlaces simbólicos ni entra en SKIP_DIRS."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if not path.is_symlink():
                yield path


def _never_read(name: str) -> bool:
    """Ficheros que pueden contener secretos: no se abren nunca."""
    lower = name.lower()
    return lower.startswith(".env") or lower.endswith((".pem", ".key", ".p12", ".pfx", ".jks"))


def apply_suppressions(
    source: str, rel: str, assets: list[CryptoAsset], findings: list[Finding]
) -> ScanResult:
    """Separa los hallazgos silenciados con motivo; una supresión sin motivo no silencia."""
    result = ScanResult(root="")
    directives = suppress.parse_directives(source)
    by_id = {a.id: a for a in assets}
    dropped: set[str] = set()
    invalid: dict[int, Location] = {}
    for finding in findings:
        asset = by_id[finding.asset_id]
        directive = suppress.find(directives, asset.location.line, finding.rule_id)
        if directive is None or finding.classification == ["ok"]:
            result.findings.append(finding)
        elif directive.valid:
            dropped.add(asset.id)
            result.suppressions.append(
                Suppression(
                    rule_id=finding.rule_id, location=asset.location, reason=directive.reason
                )
            )
        else:
            result.findings.append(finding)
            invalid[directive.line] = Location(path=rel, line=directive.line)
    result.assets = [a for a in assets if a.id not in dropped]
    result.invalid_suppressions = list(invalid.values())
    return result


def _code_handler(language: str, collect: CodeCollector) -> Handler:
    def handle(source: str, rel: str, kb: KnowledgeBase) -> ScanResult:
        try:
            events = collect(source)
        except (SyntaxError, ValueError, RecursionError) as exc:
            result = ScanResult(root="")
            result.errors.append(f"{rel}: no se pudo analizar ({type(exc).__name__})")
            return result
        hits = evaluate(load_rules(language), events)
        assets, findings, unknown = risk.from_hits(kb, hits, rel)
        result = apply_suppressions(source, rel, assets, findings)
        result.errors.extend(unknown)
        return result

    return handle


def _handlers() -> list[tuple[Callable[[Path], bool], Handler]]:
    return [
        (lambda p: p.suffix == ".py", _code_handler("python", code_py.collect)),
    ]


def scan_path(root: Path, kb: KnowledgeBase | None = None) -> ScanResult:
    """Escanea un fichero o un directorio. No ejecuta código ni abre conexiones de red."""
    kb = kb or load_kb()
    root = root.resolve()
    result = ScanResult(root=str(root))
    handlers = _handlers()
    base = root.parent if root.is_file() else root
    for path in iter_files(root):
        if _never_read(path.name):
            continue
        handler = next((h for accepts, h in handlers if accepts(path)), None)
        if handler is None:
            continue
        rel = path.relative_to(base).as_posix()
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                result.errors.append(f"{rel}: omitido por tamaño (más de 1 MiB)")
                continue
            data = path.read_bytes()
        except OSError as exc:
            result.errors.append(f"{rel}: no se pudo leer ({type(exc).__name__})")
            continue
        if b"\0" in data[:2048]:
            continue
        result.files_scanned += 1
        result.extend(handler(data.decode("utf-8", errors="replace"), rel, kb))
    return result
