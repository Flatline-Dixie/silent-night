"""Website URL, scope, and destination-address validation."""

from dataclasses import dataclass, field
import ipaddress
import re
import socket
from urllib.parse import SplitResult, parse_qsl, quote, unquote, urlsplit, urlunsplit

from .detection import find_candidates, mask_secret
from .entropy import shannon_entropy


_SENSITIVE_PATH_SEGMENT = re.compile(
    r"(?i)(?:password|passwd|secret|token|api[_-]?key|auth|credential)"
)


class URLValidationError(ValueError):
    """Raised when a URL is malformed, out of scope, or resolves unsafely."""


@dataclass(frozen=True)
class ValidatedURL:
    """A scoped URL paired with the vetted addresses used for its connection."""

    url: str = field(repr=False)
    scheme: str
    hostname: str
    port: int
    request_target: str = field(repr=False)
    addresses: tuple[str, ...]


def normalize_host(host: str) -> str:
    """Normalize a configured or URL-derived DNS name."""
    candidate = host.rstrip(".")
    if not candidate:
        raise URLValidationError("host name is empty")
    try:
        return candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("host name is invalid") from exc


def display_url(url: str) -> str:
    """Remove credentials, query values, and fragments from a displayed URL."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parts.port
        except ValueError:
            port = None
        default_port = 443 if parts.scheme.lower() == "https" else 80
        authority = host if port in (None, default_port) else f"{host}:{port}"
        query = "[redacted]" if parts.query else ""
        path_parts = parts.path.split("/")
        redacted_path: list[str] = []
        redact_next = False
        for part in path_parts:
            decoded = unquote(part)
            if redact_next:
                decoded = mask_secret(decoded) if decoded else decoded
                redact_next = False
            elif (match := _SENSITIVE_PATH_SEGMENT.search(decoded)) is not None:
                if match.start() == 0 and match.end() == len(decoded):
                    redact_next = True
                else:
                    decoded = decoded[:match.start()] + mask_secret(decoded[match.start():])
            elif len(decoded) >= 20 and shannon_entropy(decoded) >= 4.2:
                decoded = mask_secret(decoded)
            redacted_path.append(quote(decoded, safe="-._~"))
        safe_path = "/".join(redacted_path)
        return urlunsplit((parts.scheme.lower(), authority, safe_path, query, ""))
    except ValueError:
        return "<invalid URL>"


def has_credential_material(url: str) -> bool:
    """Return whether URL path/query data appears to carry credential material."""
    sensitive_name = re.compile(
        r"(?i)(?:password|passwd|secret|token|api[_-]?key|auth|credential)"
    )
    parts = urlsplit(url)
    if any(
        sensitive_name.search(name)
        or find_candidates(f"{name}={value}", 1)
        or (len(value) >= 12 and shannon_entropy(value) >= 4.2)
        for name, value in parse_qsl(parts.query)
    ):
        return True
    path = unquote(parts.path)
    if find_candidates(path, 1):
        return True
    segments = [segment for segment in path.split("/") if segment]
    return any(
        sensitive_name.fullmatch(key)
        and find_candidates(f"{key}='{value}'", 1)
        for key, value in zip(segments, segments[1:])
    )


class URLScope:
    """Enforce same-origin/allow-listed host scope and public-address policy."""

    def __init__(
        self,
        start_url: str,
        *,
        allowed_hosts: set[str] | None = None,
        allow_local_networks: bool = False,
    ) -> None:
        self._allowed_hosts = {
            normalize_host(host) for host in (allowed_hosts or set())
        }
        self._allow_local_networks = allow_local_networks
        self._origin = self._parse_origin(start_url)

    @staticmethod
    def _parse_origin(url: str) -> tuple[str, str, int]:
        parts = URLScope._parse_url(url)
        host = normalize_host(parts.hostname or "")
        port = parts.port
        return parts.scheme.lower(), host, port if port is not None else (443 if parts.scheme.lower() == "https" else 80)

    @staticmethod
    def _parse_url(url: str) -> SplitResult:
        try:
            parts = urlsplit(url)
            scheme = parts.scheme.lower()
            hostname = parts.hostname
            _ = parts.port
        except ValueError as exc:
            raise URLValidationError("URL is malformed") from exc
        if scheme not in {"http", "https"}:
            raise URLValidationError("only http and https URLs are supported")
        if not hostname or parts.username is not None or parts.password is not None:
            raise URLValidationError("URL must have a host and must not contain credentials")
        if any(ord(character) < 32 for character in url):
            raise URLValidationError("URL contains invalid control characters")
        if has_credential_material(url):
            raise URLValidationError("URLs with credential-like path or query data are not fetched")
        return parts

    def validate(self, url: str) -> ValidatedURL:
        """Check scope, resolve the hostname, and reject blocked IP ranges."""
        parts = self._parse_url(url)
        scheme = parts.scheme.lower()
        hostname = normalize_host(parts.hostname or "")
        explicit_port = parts.port
        port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise URLValidationError("URL port is outside the valid range")

        origin = (scheme, hostname, port)
        if origin != self._origin and hostname not in self._allowed_hosts:
            raise URLValidationError("resource host is outside the authorized scope")

        try:
            literal_address = ipaddress.ip_address(hostname)
        except ValueError:
            try:
                resolved = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise URLValidationError("host name could not be resolved") from exc
            addresses = tuple(
                dict.fromkeys(
                    item[4][0] for item in resolved if isinstance(item[4][0], str)
                )
            )
        else:
            addresses = (str(literal_address),)
        if not addresses:
            raise URLValidationError("host name resolved to no addresses")

        for raw_address in addresses:
            try:
                address = ipaddress.ip_address(raw_address.split("%", 1)[0])
            except ValueError as exc:
                raise URLValidationError("host name resolved to an invalid address") from exc
            if address.is_multicast or address.is_unspecified:
                raise URLValidationError("destination address is blocked")
            local_exception = (
                self._allow_local_networks
                and (address.is_private or address.is_loopback or address.is_link_local)
            )
            if address.is_reserved and not local_exception:
                raise URLValidationError("destination address is blocked")
            if not address.is_global and not local_exception:
                raise URLValidationError(
                    "private, loopback, and link-local destinations require --local-lab"
                )

        netloc_host = f"[{hostname}]" if ":" in hostname else hostname
        default_port = 443 if scheme == "https" else 80
        netloc = netloc_host if port == default_port else f"{netloc_host}:{port}"
        path = parts.path or "/"
        clean_url = urlunsplit((scheme, netloc, path, parts.query, ""))
        target_path = quote(path, safe="/%:@!$&'()*+,;=-._~")
        target_query = quote(parts.query, safe="/?@!$&'()*+,;=:-._~%")
        target = target_path + (f"?{target_query}" if target_query else "")
        return ValidatedURL(clean_url, scheme, hostname, port, target, addresses)
