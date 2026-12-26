"""Command-line interface for Silent Night."""

import argparse
from pathlib import Path
import sys

from .config import load_allowed_hosts, load_custom_patterns
from .reporting import write_report
from .scanner import scan_directory
from .source_view import render_findings, render_sources, save_public_sources
from .url_validation import URLScope, URLValidationError
from .web_fetch import SafeFetcher
from .web_reporting import write_web_report, write_web_report_file
from .web_scanner import scan_resources
from .web_models import WebScanResult
from .resource_discovery import retrieve_resources


def _add_local_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("directory", type=Path, help="directory to scan recursively")
    parser.add_argument(
        "--format",
        choices=("terminal", "json", "csv"),
        default="terminal",
        help="report format (default: terminal)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="exclude a directory or relative path pattern (repeatable)",
    )
    parser.add_argument(
        "--min-confidence",
        type=float,
        default=0.0,
        metavar="0..1",
        help="omit findings below this confidence threshold",
    )
    parser.add_argument("--config", type=Path, help="JSON file containing additional detection patterns")
    parser.add_argument("--max-file-size", type=int, default=2 * 1024 * 1024, metavar="BYTES")


def _add_web_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("url", help="website URL to inspect")
    parser.add_argument("--format", choices=("terminal", "json", "csv"))
    parser.add_argument("--output", type=Path, help="write the masked report to this file")
    parser.add_argument("--config", type=Path, help="JSON detection and allowed-host configuration")
    parser.add_argument(
        "--allow-host",
        action="append",
        default=[],
        metavar="HOST",
        help="explicitly authorize an additional host (repeatable)",
    )
    parser.add_argument("--local-lab", action="store_true", help="allow private/loopback destinations")
    parser.add_argument("--timeout", type=float, default=10.0, metavar="SECONDS")
    parser.add_argument("--request-delay", type=float, default=0.2, metavar="SECONDS")
    parser.add_argument("--max-bytes", type=int, default=2 * 1024 * 1024, metavar="BYTES")
    parser.add_argument("--max-resources", type=int, default=50, metavar="COUNT")
    parser.add_argument("--min-confidence", type=float, default=0.0, metavar="0..1")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="silent-night",
        description="Scan local source files or passively inspect authorized website source.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    local = commands.add_parser("scan", help="scan a local directory")
    _add_local_options(local)
    web = commands.add_parser("web", help="passively scan an authorized website")
    _add_web_options(web)
    inspect = commands.add_parser("inspect", help="view public source from an authorized website")
    _add_web_options(inspect)
    inspect.add_argument("--scan", action="store_true", help="include a masked security report")
    inspect.add_argument("--search", metavar="KEYWORD", help="show source lines containing a keyword")
    inspect.add_argument("--save", type=Path, metavar="DIRECTORY", help="save fetched source files unchanged")
    inspect.add_argument(
        "--no-pretty",
        action="store_true",
        help="show minified JavaScript/CSS without the formatted view",
    )
    return parser


def _scan_local(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not 0 <= args.min_confidence <= 1:
        parser.error("--min-confidence must be between 0 and 1")
    if args.max_file_size < 1:
        parser.error("--max-file-size must be a positive number")
    try:
        patterns = load_custom_patterns(args.config)
    except ValueError as exc:
        parser.error(str(exc))

    result = scan_directory(
        args.directory,
        exclusions=set(args.exclude),
        custom_patterns=patterns,
        max_file_bytes=args.max_file_size,
    )
    result.findings = [
        finding for finding in result.findings if finding.confidence >= args.min_confidence
    ]
    write_report(result, args.format)
    if args.format == "terminal":
        for item in result.skipped_files:
            print(f"Skipped {item['path']}: {item['reason']}", file=sys.stderr)
        for item in result.errors:
            print(f"Could not scan {item['path']}: {item['reason']}", file=sys.stderr)
    return 1 if result.errors else 0


def _scan_web(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    output_format = args.format or (
        args.output.suffix.lower().lstrip(".")
        if args.output and args.output.suffix.lower() in {".json", ".csv"}
        else "terminal"
    )
    if not 0 <= args.min_confidence <= 1:
        parser.error("--min-confidence must be between 0 and 1")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.request_delay < 0.05:
        parser.error("--request-delay must be at least 0.05 seconds")
    if args.max_bytes < 1 or args.max_resources < 1:
        parser.error("--max-bytes and --max-resources must be positive")
    try:
        patterns = load_custom_patterns(args.config)
        configured_hosts = load_allowed_hosts(args.config)
        scope = URLScope(
            args.url,
            allowed_hosts=set(args.allow_host) | configured_hosts,
            allow_local_networks=args.local_lab,
        )
    except (ValueError, URLValidationError) as exc:
        parser.error(str(exc))

    fetcher = SafeFetcher(
        scope,
        timeout=args.timeout,
        max_bytes=args.max_bytes,
        request_delay=args.request_delay,
    )
    result = retrieve_resources(args.url, fetcher, max_resources=args.max_resources)
    result.findings = scan_resources(
        result.resources,
        custom_patterns=patterns,
        min_confidence=args.min_confidence,
    )

    if args.command == "inspect":
        if args.save:
            try:
                written = save_public_sources(result.resources, args.save)
            except OSError as exc:
                print(f"Could not save source files: {exc.strerror or type(exc).__name__}", file=sys.stderr)
                return 1
            print(f"Saved {len(written)} public source file(s) to {args.save}", file=sys.stderr)

        if output_format == "terminal":
            if args.output and not _write_report(result, output_format, args.output):
                return 1
            render_sources(
                result.resources,
                search=args.search,
                pretty=not args.no_pretty,
                custom_patterns=patterns,
            )
            if args.scan or args.output:
                render_findings(result.findings)
        elif not _write_report(result, output_format, args.output):
            return 1
    else:
        if not _write_report(result, output_format, args.output):
            return 1

    for error in result.errors:
        print(f"Could not retrieve {error['url']}: {error['reason']}", file=sys.stderr)
    return 1 if result.errors else 0


def _write_report(
    result: WebScanResult,
    output_format: str,
    output_path: Path | None,
) -> bool:
    if output_path:
        try:
            write_web_report_file(result, output_format, output_path)
        except OSError as exc:
            print(f"Could not write report: {exc.strerror or type(exc).__name__}", file=sys.stderr)
            return False
        print(f"Wrote masked report to {output_path}", file=sys.stderr)
    else:
        write_web_report(result, output_format)
    return True


def main(argv: list[str] | None = None) -> int:
    """Run a local scan, passive website scan, or source inspection."""
    values = list(sys.argv[1:] if argv is None else argv)
    if values and values[0] not in {"scan", "web", "inspect", "-h", "--help"}:
        values.insert(0, "scan")
    parser = _parser()
    args = parser.parse_args(values)
    if args.command in {"web", "inspect"}:
        return _scan_web(args, parser)
    return _scan_local(args, parser)


if __name__ == "__main__":
    raise SystemExit(main())
