"""Discovery of linked public assets and referenced source maps."""

from html.parser import HTMLParser
import json
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from .web_fetch import SafeFetcher, WebFetchError, decode_response
from .web_models import SourceResource, WebScanResult
from .url_validation import display_url


_SOURCE_MAP_REFERENCE = re.compile(
    r"(?://[#@]|/\*[#@])\s*sourceMappingURL\s*=\s*([^\s*]+)"
)


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag.lower() == "script" and attributes.get("src"):
            self.links.append((attributes["src"] or "", "javascript"))
        elif tag.lower() == "link" and attributes.get("href"):
            rel = (attributes.get("rel") or "").lower().split()
            if "stylesheet" in rel:
                self.links.append((attributes["href"] or "", "css"))


def _without_fragment(url: str) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))


def _source_map_links(resource: SourceResource) -> list[str]:
    return [
        _without_fragment(urljoin(resource.fetch_url, match.group(1).strip("\"'")))
        for match in _SOURCE_MAP_REFERENCE.finditer(resource.content)
        if not match.group(1).startswith("data:")
    ]


def _asset_links(resource: SourceResource) -> list[tuple[str, str]]:
    parser = _AssetParser()
    try:
        parser.feed(resource.content)
    except ValueError:
        return []
    return [
        (_without_fragment(urljoin(resource.fetch_url, url.strip())), kind)
        for url, kind in parser.links
        if (
            url.strip()
            and not url.strip().lower().startswith(("data:", "javascript:"))
        )
    ]


def _map_sources(resource: SourceResource) -> list[SourceResource]:
    try:
        source_map = json.loads(resource.content)
    except (json.JSONDecodeError, TypeError):
        return []
    if not isinstance(source_map, dict):
        return []
    sources = source_map.get("sources")
    contents = source_map.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        return []

    embedded: list[SourceResource] = []
    for index, content in enumerate(contents):
        if not isinstance(content, str):
            continue
        embedded.append(
            SourceResource(
                f"{resource.url}#sourcesContent[{index}]",
                content,
                "source-map source",
                "text/plain",
                resource.fetch_url,
                False,
            )
        )
    return embedded


def retrieve_resources(
    page_url: str,
    fetcher: SafeFetcher,
    *,
    max_resources: int = 50,
) -> WebScanResult:
    """Fetch the page, linked JS/CSS, and public source maps without execution."""
    if max_resources < 1:
        raise ValueError("max_resources must be positive")

    result = WebScanResult()
    try:
        page_response = fetcher.fetch(page_url)
    except WebFetchError as exc:
        result.errors.append({"url": display_url(page_url), "reason": str(exc).split(": ", 1)[-1]})
        return result

    try:
        page_content = decode_response(page_response.body, page_response.content_type)
    except ValueError as exc:
        result.errors.append({"url": display_url(page_response.url), "reason": str(exc)})
        return result
    page = SourceResource(
        display_url(page_response.url),
        page_content,
        "html",
        page_response.content_type,
        page_response.url,
        True,
        page_response.body,
    )
    result.resources.append(page)
    queue = _asset_links(page)
    seen = {_without_fragment(page_response.url)}

    while queue:
        requested_url, kind = queue.pop(0)
        requested_url = _without_fragment(requested_url)
        if requested_url in seen:
            continue
        if len(seen) >= max_resources:
            result.errors.append(
                {
                    "url": display_url(requested_url),
                    "reason": "resource limit reached; remaining links were not fetched",
                }
            )
            break
        seen.add(requested_url)
        try:
            response = fetcher.fetch(requested_url)
        except WebFetchError as exc:
            result.errors.append(
                {"url": display_url(requested_url), "reason": str(exc).split(": ", 1)[-1]}
            )
            continue
        try:
            content = decode_response(response.body, response.content_type)
        except ValueError as exc:
            result.errors.append({"url": display_url(response.url), "reason": str(exc)})
            continue
        resource = SourceResource(
            display_url(response.url),
            content,
            kind,
            response.content_type,
            response.url,
            True,
            response.body,
        )
        result.resources.append(resource)
        if kind == "css":
            queue.extend(_css_import_links(resource))
        for source_map_url in _source_map_links(resource):
            if source_map_url not in seen:
                queue.append((source_map_url, "source map"))
        if kind == "source map":
            result.resources.extend(_map_sources(resource))

    return result


_CSS_IMPORT = re.compile(
    r"(?i)@import\s+(?:url\(\s*)?[\"']?([^\"'\s)]+)"
)


def _css_import_links(resource: SourceResource) -> list[tuple[str, str]]:
    return [
        (_without_fragment(urljoin(resource.fetch_url, match.group(1))), "css")
        for match in _CSS_IMPORT.finditer(resource.content)
        if not match.group(1).lower().startswith("data:")
    ]
