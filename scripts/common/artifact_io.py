"""Small, shared artifact readers and atomic writers for scripts."""

from __future__ import annotations

import csv
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any


def write_text(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{path.name}.tmp")
    temporary.write_text(value, encoding="utf-8")
    os.replace(temporary, path)


def write_json(
    path: Path,
    value: Any,
    *,
    default: Callable[[Any], Any] | None = None,
) -> None:
    write_text(
        path,
        json.dumps(value, ensure_ascii=False, indent=2, default=default) + "\n",
    )


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_diagnostic_json(
    path: Path,
    value: Any,
    failure: BaseException | None,
    *,
    default: Callable[[Any], Any] | None = None,
) -> None:
    """Preserve the original failure when writing its diagnostics also fails."""
    try:
        write_json(path, value, default=default)
    except Exception as diagnostic_error:
        if failure is None:
            raise
        failure.add_note(f"{path.name}: {diagnostic_error}")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = list(dict.fromkeys(key for row in rows for key in row))
    temporary = path.with_name(f"{path.name}.tmp")
    with temporary.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    os.replace(temporary, path)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as source:
        return list(csv.DictReader(source))


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
