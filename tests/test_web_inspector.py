from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import re
import threading
import time

import pytest

from silentnight.cli import main
from silentnight.config import DetectionPattern, load_allowed_hosts
from silentnight.resource_discovery import retrieve_resources
from silentnight.source_view import render_sources, save_public_sources
from silentnight.url_validation import URLValidationError, display_url
from silentnight.web_fetch import SafeFetcher, URLScope, WebFetchError
from silentnight.web_models import SourceResource, WebScanResult
from silentnight.web_reporting import write_web_report
from silentnight.web_scanner import scan_resources


@dataclass
class MockSite:
    base_url: str
    routes: dict[str, tuple[int, dict[str, str], bytes, float]] = field(default_factory=dict)
    requests: list[str] = field(default_factory=list)
    request_times: list[float] = field(default_factory=list)


@pytest.fixture
def mock_site():
    site = MockSite("")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            site.requests.append(self.path)
            site.request_times.append(time.monotonic())
            status, headers, body, delay = site.routes.get(
                self.path,
                (404, {"Content-Type": "text/plain"}, b"not found", 0),
            )
            if delay:
                time.sleep(delay)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:
                pass

        def log_message(self, _format: str, *_args: object) -> None:
            del _format, _args
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    site.base_url = f"http://127.0.0.1:{server.server_port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _fetcher(
    url: str,
    *,
    local_lab: bool = True,
    allowed_hosts: set[str] | None = None,
    timeout: float = 1,
    max_bytes: int = 100_000,
) -> SafeFetcher:
    return SafeFetcher(
        URLScope(url, allow_local_networks=local_lab, allowed_hosts=allowed_hosts),
        timeout=timeout,
        max_bytes=max_bytes,
        request_delay=0.05,
    )


def test_scope_blocks_private_networks_without_local_lab(mock_site: MockSite) -> None:
    url = f"{mock_site.base_url}/"
    scope = URLScope(url)

    with pytest.raises(URLValidationError, match="--local-lab"):
        scope.validate(url)
    assert mock_site.requests == []


def test_credential_path_is_not_requested_or_exposed() -> None:
    scope = URLScope("https://example.com/")
    secret_url = "https://example.com/password/PathSecretValue"

    with pytest.raises(URLValidationError, match="credential-like path"):
        scope.validate(secret_url)
    assert "PathSecretValue" not in display_url(secret_url)
    assert "AbCdEf1234" not in display_url("https://example.com/api-key=AbCdEf1234/app.js")


def test_redirects_are_checked_against_authorized_scope(mock_site: MockSite) -> None:
    external = f"http://localhost:{mock_site.base_url.rsplit(':', 1)[1]}/private"
    mock_site.routes["/redirect"] = (
        302,
        {"Location": external},
        b"",
        0,
    )
    url = f"{mock_site.base_url}/redirect"

    with pytest.raises(WebFetchError, match="outside the authorized scope"):
        _fetcher(url).fetch(url)
    assert mock_site.requests == ["/redirect"]


def test_redirect_within_scope_and_additional_host_authorization(mock_site: MockSite) -> None:
    mock_site.routes["/redirect"] = (
        302,
        {"Location": "/page"},
        b"",
        0,
    )
    mock_site.routes["/page"] = (200, {"Content-Type": "text/html"}, b"<html/>", 0)
    initial = f"{mock_site.base_url}/redirect"
    response = _fetcher(initial).fetch(initial)
    assert response.url.endswith("/page")

    mock_site.routes["/index.html"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="http://localhost:'
        + mock_site.base_url.rsplit(":", 1)[1].encode()
        + b'/public.js"></script>',
        0,
    )
    mock_site.routes["/public.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        b"const visible = true;",
        0,
    )
    root_url = f"{mock_site.base_url}/index.html"
    result = retrieve_resources(
        root_url,
        _fetcher(root_url, allowed_hosts={"localhost"}),
    )
    assert not result.errors, result.errors
    assert [resource.kind for resource in result.resources] == ["html", "javascript"]
    assert "/public.js" in mock_site.requests


def test_timeout_and_response_size_limit_are_reported(mock_site: MockSite) -> None:
    mock_site.routes["/slow"] = (
        200,
        {"Content-Type": "text/plain"},
        b"slow",
        0.2,
    )
    mock_site.routes["/large"] = (
        200,
        {"Content-Type": "text/plain"},
        b"x" * 100,
        0,
    )
    slow_url = f"{mock_site.base_url}/slow"
    with pytest.raises(WebFetchError, match="timed out"):
        _fetcher(slow_url, timeout=0.05).fetch(slow_url)

    large_url = f"{mock_site.base_url}/large"
    with pytest.raises(WebFetchError, match="size limit"):
        _fetcher(large_url, max_bytes=20).fetch(large_url)


def test_binary_resources_are_skipped_without_scanning(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/app.js"></script>',
        0,
    )
    mock_site.routes["/app.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        b"\0binary",
        0,
    )
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url))

    assert [resource.kind for resource in result.resources] == ["html"]
    assert result.errors == [
        {"url": mock_site.base_url + "/app.js", "reason": "binary response was not inspected"}
    ]


def test_assets_source_maps_comments_and_deduplicated_masked_findings(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html; charset=utf-8"},
        b"""<!doctype html>
<script src="/app.js"></script>
<link rel="stylesheet" href="/site.css">
<script>const password = "InlineSecret-1234";</script>
""",
        0,
    )
    js = (
        "const password='SuperSecretPassword-48';"
        "const password='SuperSecretPassword-48';"
        + "const label='"
        + ("z" * 180)
        + "';\n"
        "// TODO remove exposed API key from this comment\n"
        "//# sourceMappingURL=/app.js.map\n"
    )
    mock_site.routes["/app.js"] = (
        200,
        {"Content-Type": "application/javascript"},
        js.encode(),
        0,
    )
    mock_site.routes["/site.css"] = (
        200,
        {"Content-Type": "text/css"},
        b".x { color: red; }",
        0,
    )
    source_map = {
        "version": 3,
        "sources": ["src/app.ts"],
        "sourcesContent": ["const API_TOKEN = 'SourceMapSecret-123';\n"],
    }
    mock_site.routes["/app.js.map"] = (
        200,
        {"Content-Type": "application/json"},
        json.dumps(source_map).encode(),
        0,
    )

    root_url = mock_site.base_url + "/"
    result = retrieve_resources(root_url, _fetcher(root_url))
    findings = scan_resources(result.resources)
    assert any(
        item.finding_type == "hardcoded password"
        and item.resource_url.endswith("/")
        and item.line == 4
        for item in findings
    )
    js_findings = [
        item for item in findings
        if item.resource_url.endswith("/app.js") and item.finding_type == "hardcoded password"
    ]
    assert len(js_findings) == 1
    assert js_findings[0].line == 1
    assert any(item.finding_type == "potentially sensitive comment" for item in findings)
    assert any(item.resource_url.endswith("sourcesContent[0]") for item in findings)
    assert "SuperSecretPassword-48" not in repr(findings)
    assert "InlineSecret-1234" not in repr(findings)

    source_view = io.StringIO()
    render_sources(result.resources, stream=source_view)
    assert "formatted view; numbers refer to original response lines" in source_view.getvalue()
    assert "SuperSecretPassword-48" not in source_view.getvalue()
    assert "InlineSecret-1234" not in source_view.getvalue()

    json_report = io.StringIO()
    write_web_report(
        WebScanResult(result.resources, findings),
        "json",
        stream=json_report,
    )
    assert "SuperSecretPassword-48" not in json_report.getvalue()
    assert "SourceMapSecret-123" not in json_report.getvalue()

    csv_report = io.StringIO()
    write_web_report(WebScanResult(result.resources, findings), "csv", stream=csv_report)
    assert "remediation" in csv_report.getvalue().splitlines()[0]
    assert "SuperSecretPassword-48" not in csv_report.getvalue()

    terminal_report = io.StringIO()
    write_web_report(WebScanResult(result.resources, findings), "terminal", stream=terminal_report)
    assert "Remediation:" in terminal_report.getvalue()
    assert "SuperSecretPassword-48" not in terminal_report.getvalue()


def test_multiline_sensitive_comments_keep_original_line_numbers() -> None:
    source = SourceResource(
        "https://example.test/index.html",
        "<!--\nReview the confidential password handling here\nShortSecret\n-->\n",
        "html",
        "text/html",
    )

    findings = scan_resources([source])

    assert [item.line for item in findings] == [2, 3]
    assert all(item.finding_type == "potentially sensitive comment" for item in findings)
    assert "confidential password handling" not in findings[0].masked_evidence
    view = io.StringIO()
    render_sources([source], stream=view)
    assert "ShortSecret" not in view.getvalue()


def test_source_view_search_and_terminal_syntax_highlighting() -> None:
    class TTYBuffer(io.StringIO):
        def isatty(self) -> bool:
            return True

    source = SourceResource(
        "https://example.test/index.html",
        "<h1>Title</h1>\n<p>password='MaskedValue-42'</p>\n",
        "html",
        "text/html",
    )
    output = TTYBuffer()
    render_sources([source], search="password", stream=output)

    assert "Title" not in output.getvalue()
    assert "MaskedValue-42" not in output.getvalue()
    assert "\033[36m" in output.getvalue()


def test_additional_patterns_are_redacted_in_inspector_view(mock_site: MockSite) -> None:
    secret = "ACME-ABCDEF123456"
    resource = SourceResource(
        mock_site.base_url + "/app.js",
        f"const value = '{secret}';",
        "javascript",
        "application/javascript",
    )
    pattern = DetectionPattern(
        "internal-key",
        "internal key",
        re.compile(r"ACME-(?P<secret>[A-Z0-9]{12})"),
        0.9,
        "secret",
    )

    output = io.StringIO()
    render_sources([resource], custom_patterns=[pattern], stream=output)

    assert secret not in output.getvalue()


def test_reports_redact_query_values_and_save_sources_safely(
    mock_site: MockSite,
    tmp_path: Path,
) -> None:
    mock_site.routes["/index.html?version=QuerySecretValue"] = (
        200,
        {"Content-Type": "text/html"},
        b"<p>public source</p>",
        0,
    )
    url = mock_site.base_url + "/index.html?version=QuerySecretValue"
    result = retrieve_resources(url, _fetcher(url))
    assert "QuerySecretValue" not in result.resources[0].url

    saved = save_public_sources(result.resources, tmp_path / "sources")
    assert len(saved) == 1
    assert saved[0].read_text(encoding="utf-8") == "<p>public source</p>"
    assert saved[0].is_relative_to(tmp_path / "sources")

    report = io.StringIO()
    write_web_report(result, "csv", stream=report)
    assert "QuerySecretValue" not in report.getvalue()


def test_discovered_credential_query_is_never_requested(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/app.js?api_key=QuerySecretValue"></script>',
        0,
    )
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url))

    assert mock_site.requests == ["/"]
    assert any("credential-like" in error["reason"] for error in result.errors)


def test_resource_limit_and_request_rate_are_enforced(mock_site: MockSite) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<script src="/a.js"></script><script src="/b.js"></script>',
        0,
    )
    mock_site.routes["/a.js"] = (200, {"Content-Type": "application/javascript"}, b"a()", 0)
    mock_site.routes["/b.js"] = (200, {"Content-Type": "application/javascript"}, b"b()", 0)
    url = mock_site.base_url + "/"

    result = retrieve_resources(url, _fetcher(url), max_resources=2)
    assert mock_site.requests == ["/", "/a.js"]
    assert any("resource limit" in error["reason"] for error in result.errors)

    mock_site.request_times.clear()
    fetcher = _fetcher(url)
    fetcher.fetch(url)
    fetcher.fetch(mock_site.base_url + "/a.js")
    assert mock_site.request_times[1] - mock_site.request_times[0] >= 0.045


def test_custom_configuration_loads_explicit_additional_hosts(tmp_path: Path) -> None:
    config_path = tmp_path / "scanner.json"
    config_path.write_text(
        json.dumps({"allowed_hosts": ["static.example.test"], "patterns": []}),
        encoding="utf-8",
    )

    assert load_allowed_hosts(config_path) == {"static.example.test"}


def test_web_cli_infers_json_for_report_json_output(mock_site: MockSite, tmp_path: Path) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b'<p>password="WebOnlySecret-1234"</p>',
        0,
    )
    report_path = tmp_path / "report.json"
    status = main(
        [
            "web",
            mock_site.base_url + "/",
            "--local-lab",
            "--output",
            str(report_path),
            "--request-delay",
            "0.05",
        ]
    )

    report_text = report_path.read_text(encoding="utf-8")
    report = json.loads(report_text)
    assert status == 0
    assert report["findings"][0]["finding_type"] == "hardcoded password"
    assert "WebOnlySecret-1234" not in report_text


def test_inspect_cli_writes_masked_json_report(mock_site: MockSite, tmp_path: Path) -> None:
    secret = "InlineSecret-1234"
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        f"<p>password='{secret}'</p>".encode(),
        0,
    )
    output = tmp_path / "report.json"
    status = main(
        [
            "inspect",
            mock_site.base_url + "/",
            "--local-lab",
            "--scan",
            "--output",
            str(output),
            "--request-delay",
            "0.05",
        ]
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert status == 0
    assert report["findings"][0]["line"] == 1
    assert secret not in output.read_text(encoding="utf-8")
    assert report["findings"][0]["masked_evidence"] != secret


def test_inspect_cli_search_shows_only_matching_original_lines(
    mock_site: MockSite,
    capsys,
) -> None:
    mock_site.routes["/"] = (
        200,
        {"Content-Type": "text/html"},
        b"<p>public line</p>\n<p>password='SearchSecret-123'</p>\n<p>other line</p>",
        0,
    )
    status = main(
        [
            "inspect",
            mock_site.base_url + "/",
            "--local-lab",
            "--search",
            "password",
            "--request-delay",
            "0.05",
        ]
    )
    output = capsys.readouterr().out

    assert status == 0
    assert "2 |" in output
    assert "public line" not in output
    assert "other line" not in output
    assert "SearchSecret-123" not in output
