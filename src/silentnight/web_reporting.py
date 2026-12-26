"""Masked website-scan report output."""

import csv
import json
from pathlib import Path
import sys
from typing import TextIO

from .web_models import WebFinding, WebScanResult


_FIELDS = [
    "resource_url",
    "line",
    "finding_type",
    "confidence",
    "masked_evidence",
    "remediation",
]


def write_web_report(
    result: WebScanResult,
    output_format: str,
    *,
    stream: TextIO | None = None,
) -> None:
    """Write masked findings and safe resource/error metadata."""
    output_stream = stream
    if output_stream is None:
        default_stream = sys.stdout
        if default_stream is None:
            raise RuntimeError("standard output is unavailable")
        output_stream = default_stream
    if output_format == "json":
        json.dump(
            {
                "findings": [_finding_dict(finding) for finding in result.findings],
                "resources": [
                    {"url": resource.url, "kind": resource.kind}
                    for resource in result.resources
                ],
                "errors": result.errors,
            },
            output_stream,
            indent=2,
        )
        output_stream.write("\n")
    elif output_format == "csv":
        writer = csv.DictWriter(output_stream, fieldnames=_FIELDS)
        writer.writeheader()
        writer.writerows(_finding_dict(finding) for finding in result.findings)
    else:
        if not result.findings:
            output_stream.write("No findings detected.\n")
        for finding in result.findings:
            output_stream.write(
                f"{finding.resource_url}#L{finding.line}: {finding.finding_type} "
                f"(confidence {finding.confidence:.2f}) {finding.masked_evidence}\n"
                f"  Remediation: {finding.remediation}\n"
            )
        output_stream.write(
            f"\n{len(result.findings)} finding(s); {len(result.resources)} resource(s); "
            f"{len(result.errors)} retrieval error(s).\n"
        )


def write_web_report_file(result: WebScanResult, output_format: str, path: Path) -> None:
    """Write a web report to a file without including fetched source text."""
    with path.open("w", encoding="utf-8", newline="") as stream:
        write_web_report(result, output_format, stream=stream)


def _finding_dict(finding: WebFinding) -> dict[str, object]:
    return {
        "resource_url": finding.resource_url,
        "line": finding.line,
        "finding_type": finding.finding_type,
        "confidence": round(finding.confidence, 2),
        "masked_evidence": finding.masked_evidence,
        "remediation": finding.remediation,
    }
