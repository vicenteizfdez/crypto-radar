"""CLI de crypto-radar."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import cast, get_args

import typer

from crypto_radar.kb import MAX_REVIEW_AGE_DAYS, load_kb
from crypto_radar.model import (
    CLASSIFICATION_ORDER,
    SEVERITY_ORDER,
    Classification,
    ScanResult,
)
from crypto_radar.outputs import cbom
from crypto_radar.scan import scan_path

ETIQUETAS: dict[Classification, str] = {
    "obsolete": "obsoleto",
    "weak_today": "débil hoy",
    "quantum_vulnerable": "cuánticamente vulnerable",
    "ok": "aceptable",
}

app = typer.Typer(
    help="Inventario criptográfico y exposición post-cuántica.",
    no_args_is_help=True,
    add_completion=False,
)
kb_app = typer.Typer(help="Base de conocimiento criptográfica.", no_args_is_help=True)
app.add_typer(kb_app, name="kb")


@kb_app.command("list")
def kb_list() -> None:
    """Lista las entradas de la KB con su clasificación y estado NIST."""
    kb = load_kb()
    for a in kb.algorithms:
        typer.echo(f"{a.id:<24} {','.join(a.classification):<32} {a.nist_status:<13} {a.name}")
    typer.echo(f"\n{len(kb.algorithms)} entradas, {len(kb.sources)} fuentes")


@kb_app.command("check")
def kb_check(
    max_age_days: int = typer.Option(
        MAX_REVIEW_AGE_DAYS, help="Días máximos desde la última revisión de una entrada."
    ),
) -> None:
    """Falla si alguna entrada lleva demasiado sin revisar o cita una fuente no oficial."""
    kb = load_kb()
    stale = kb.stale(dt.date.today(), max_age_days)
    unofficial = kb.unofficial_sources()
    for a in stale:
        typer.echo(f"CADUCADA  {a.id}: revisada el {a.last_reviewed.isoformat()}")
    for key in unofficial:
        typer.echo(f"NO OFICIAL  {key}: {kb.sources[key].url}")
    if stale or unofficial:
        raise typer.Exit(code=1)
    typer.echo(f"KB al día: {len(kb.algorithms)} entradas revisadas en plazo ({max_age_days} días)")


def parse_thresholds(specs: list[str]) -> dict[Classification, int]:
    """`obsolete` o `weak_today=3` → máximo de hallazgos permitido por clasificación."""
    valid = get_args(Classification)
    out: dict[Classification, int] = {}
    for spec in specs:
        for part in spec.split(","):
            name, _, limit = part.strip().partition("=")
            if name not in valid:
                raise typer.BadParameter(f"clasificación desconocida: {name!r} (usa {valid})")
            try:
                out[cast(Classification, name)] = int(limit) if limit else 0
            except ValueError as exc:
                raise typer.BadParameter(f"umbral no numérico en {part!r}") from exc
    return out


def exceeded(
    counts: dict[Classification, int],
    thresholds: dict[Classification, int],
    baseline: dict[Classification, int] | None = None,
) -> list[str]:
    """Clasificaciones cuyo recuento supera el umbral (más la línea base, si la hay)."""
    out: list[str] = []
    for name, limit in thresholds.items():
        allowed = limit + (baseline or {}).get(name, 0)
        if counts[name] > allowed:
            out.append(f"{ETIQUETAS[name]}: {counts[name]} hallazgos, máximo permitido {allowed}")
    return out


def _summary(result: ScanResult, limit: int) -> None:
    counts = result.counts()
    typer.echo(f"Ficheros analizados: {result.files_scanned} · activos: {len(result.assets)}")
    for name in CLASSIFICATION_ORDER:
        typer.echo(f"  {ETIQUETAS[name]:<26} {counts[name]}")
    shown = sorted(
        (f for f in result.findings if f.classification != ["ok"]),
        key=lambda f: -SEVERITY_ORDER.index(f.severity),
    )
    for finding in shown[:limit]:
        asset = result.asset(finding.asset_id)
        labels = ", ".join(ETIQUETAS[c] for c in finding.classification)
        typer.echo(
            f"[{finding.severity:<8}] {asset.location.display()}  {asset.name} "
            f"({labels}) [{finding.rule_id}]"
        )
    if len(shown) > limit:
        typer.echo(f"… y {len(shown) - limit} más (usa --json o --cbom para verlos todos)")
    if result.suppressions:
        typer.echo(f"Silenciados con motivo: {len(result.suppressions)}")
    for loc in result.invalid_suppressions:
        typer.echo(f"AVISO  {loc.display()}: supresión sin motivo, no se aplica")
    if result.errors:
        typer.echo(f"Avisos de análisis: {len(result.errors)} (ver --json)")


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, help="Fichero o directorio a analizar."),
    cbom_out: Path | None = typer.Option(None, "--cbom", help="Escribe el CBOM CycloneDX 1.6."),
    json_out: Path | None = typer.Option(None, "--json", help="Escribe activos y hallazgos."),
    fail_on: list[str] = typer.Option(
        [],
        "--fail-on",
        help="Falla si una clasificación supera su umbral: `obsolete` o `weak_today=3`.",
    ),
    baseline: Path | None = typer.Option(
        None, "--baseline", help="Salida --json anterior; los umbrales se suman a sus recuentos."
    ),
    limit: int = typer.Option(25, help="Hallazgos que se muestran en pantalla."),
) -> None:
    """Analiza código (análisis estático; no ejecuta nada ni abre conexiones)."""
    thresholds = parse_thresholds(fail_on)
    kb = load_kb()
    result = scan_path(path, kb)
    _summary(result, limit)
    if json_out is not None:
        json_out.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if cbom_out is not None:
        document = cbom.build(result, kb)
        errors = cbom.validation_errors(document)
        if errors:
            for error in errors[:10]:
                typer.echo(f"CBOM no válido: {error}", err=True)
            raise typer.Exit(code=2)
        cbom_out.write_text(cbom.dumps(document), encoding="utf-8")
        typer.echo(f"CBOM CycloneDX 1.6 válido: {cbom_out}")
    base_counts = None
    if baseline is not None:
        base_counts = ScanResult.model_validate(json.loads(baseline.read_text("utf-8"))).counts()
    failures = exceeded(result.counts(), thresholds, base_counts)
    for failure in failures:
        typer.echo(f"UMBRAL SUPERADO  {failure}", err=True)
    if failures:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
