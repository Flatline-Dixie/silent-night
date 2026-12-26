"""Terminal, JSON, and CSV output for scan results."""

import csv
import json
import sys
from typing import TextIO

from .scanner import Finding, ScanResult


def write_report(
    result: ScanResult,
    output_format: str,
    stream: TextIO | None = None,
) -> None:
    """Write a report containing only masked candidate values."""
    output_stream = stream
    if output_stream is None:
        default_stream = sys.stdout
        if default_stream is None:
            raise RuntimeError("standard output is unavailable")
        output_stream = default_stream

    if output_format == "json":
        json.dump(
            {
                "findings": [_finding_dict(item) for item in result.findings],
                "skipped_files": result.skipped_files,
                "errors": result.errors,
            },
            output_stream,
            indent=2,
        )
        output_stream.write("\n")
    elif output_format == "csv":
        writer = csv.DictWriter(
            output_stream,
            fieldnames=["filename", "line", "secret_type", "confidence", "masked_value"],
        )
        writer.writeheader()
        writer.writerows(_finding_dict(item) for item in result.findings)
    else:
        if not result.findings:
            output_stream.write("No secrets detected.\n")
        for item in result.findings:
            output_stream.write(
                f"{item.filename}:{item.line}: {item.secret_type} "
                f"(confidence {item.confidence:.2f}) {item.masked_value}\n"
            )
        output_stream.write(
            f"\n{len(result.findings)} finding(s); "
            f"{len(result.skipped_files)} skipped file(s); {len(result.errors)} error(s).\n"
        )


def _finding_dict(finding: Finding) -> dict[str, object]:
    return {
        "filename": finding.filename,
        "line": finding.line,
        "secret_type": finding.secret_type,
        "confidence": round(finding.confidence, 2),
        "masked_value": finding.masked_value,
    }
