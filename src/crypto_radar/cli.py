"""CLI de crypto-radar."""

from __future__ import annotations

import datetime as dt

import typer

from crypto_radar.kb import MAX_REVIEW_AGE_DAYS, load_kb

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


if __name__ == "__main__":
    app()
