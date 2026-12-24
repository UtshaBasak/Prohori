# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""What ``agents session`` and ``story show`` share: writing a page or PDF to a new file, and asking
the model on this PC for a paragraph."""

import sys
from collections.abc import Callable
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING

import typer

from prohori.parsers import sanitize

if TYPE_CHECKING:
    from prohori.llm.explain import Explanation


class ExportFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    HTML = "html"
    PDF = "pdf"

    @property
    def export(self) -> bool:
        return self in (ExportFormat.HTML, ExportFormat.PDF)


def check_export(fmt: ExportFormat, output: Path | None) -> None:
    """Refuse options that cannot work, before anything is read."""
    if not fmt.export:
        if output is not None:
            raise typer.BadParameter("needs --format html or pdf", param_hint="--output")
        return
    from prohori.cli import report
    from prohori.reports import ReportFormat

    if output is not None:
        report._check_output(output, "-")
    report.check_format(ReportFormat(fmt.value))
    report.refuse_binary_terminal(ReportFormat(fmt.value), output)


def write_export(data: bytes, output: Path | None) -> None:
    """Write to a new file, or to the standard output."""
    if output is None:
        # Bytes, not text: the console code page could not encode every character.
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return
    try:
        with output.open("xb") as file:
            file.write(data)
    except FileExistsError:
        msg = f"{output} exists; choose another name"
        raise typer.BadParameter(msg, param_hint="--output") from None
    except OSError as error:
        msg = f"cannot write {output}: {error.strerror or error}"
        raise typer.BadParameter(msg, param_hint="--output") from None
    typer.echo(f"wrote {output}. It shows file names and commands: read it before you share it.")


def ask_model(summarise: "Callable[..., Explanation]") -> "Explanation | None":
    """A paragraph from the model on this PC; ``None``, saying why, when there is none.
    ``summarise`` gets the provider and its limits."""
    from prohori.enrich.cache import EnrichmentCache
    from prohori.enrich.config import ConfigError, EnrichSettings
    from prohori.enrich.ratelimit import DailyBudget
    from prohori.llm.provider import ProviderError
    from prohori.llm.session import local_provider
    from prohori.llm.settings import LLMSettings

    try:
        settings = LLMSettings.load()
        cache = EnrichSettings.load().cache_path
        provider = local_provider(settings)
    except ConfigError as error:
        raise typer.BadParameter(str(error)) from None
    except ProviderError as error:
        typer.echo(f"No summary by a model: {sanitize(str(error))}.", err=True)
        return None
    typer.echo(f"Asking {settings.model} on this PC; nothing leaves it.", err=True)
    found = summarise(
        provider,
        budget=DailyBudget(f"llm:{provider.name}", settings.daily_requests, EnrichmentCache(cache)),
        max_input_tokens=settings.max_input_tokens,
        max_output_tokens=settings.max_output_tokens,
    )
    if not found.text:
        typer.echo(f"No summary by a model: {sanitize(str(found.reason))}.", err=True)
        return None
    return found
