"""CSV formula-injection protection for every CSV the app exports.

If a cell starts with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return,
spreadsheet applications may execute it as a formula. Prefix such cells with a
single quote so they are treated as plain text.
"""

from __future__ import annotations

import csv
import io
from typing import Any, Iterable, Mapping, Sequence

_FORMULA_LEADERS = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: Any) -> Any:
    """Prefix a dangerous leading character with a single quote."""
    if isinstance(value, str) and value and value[0] in _FORMULA_LEADERS:
        return "'" + value
    return value


def sanitize_csv_row(row: Iterable[Any]) -> list[Any]:
    return [sanitize_csv_cell(cell) for cell in row]


def write_safe_csv(fieldnames: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> bytes:
    """Serialise dict rows to UTF-8-BOM CSV bytes with formula protection."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(list(fieldnames))
    for row in rows:
        writer.writerow(sanitize_csv_row([row.get(name, "") for name in fieldnames]))
    return buf.getvalue().encode("utf-8-sig")
