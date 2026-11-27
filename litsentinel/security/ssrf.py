"""TLS-safe SSRFGuardedBackend (R-03) and hardened hop-by-hop SafeHttpFetcher.

Architectural & security invariants:
- Mounts SSRFGuardedBackend(httpcore.AsyncNetworkBackend) via httpx.AsyncBaseTransport
  wrapping httpcore.AsyncConnectionPool (leaves start_tls(server_hostname=orig_host) intact).
- Explicitly maps ALL httpcore exceptions to httpx exceptions so retry logic works on real networks.
- SafeHttpFetcher owns a persistent httpx.AsyncClient with explicit async aclose() / async context
  manager (safe under concurrent requests; never destroys shared transports mid-flight).
- Blocks loopback, private, link-local, multicast, reserved, unspecified, CGNAT (100.64.0.0/10),
  NAT64 (64:ff9b::/96, 64:ff9b:1::/48), IPv4-compatible IPv6 (::/96), IPv4-mapped IPv6, 6to4, Teredo.
- Validates ALL DNS results, enforces DNS timeout, and tries every validated IP in order (IPv4 fallback!).
- Parses URLs once via httpx.URL; rejects userinfo (@), non-{80,443} ports, and HTTPS->HTTP downgrades;
  strips sensitive headers on cross-origin redirects; defends against gzip decompression bombs.
- trust_env=False so HTTP_PROXY env vars cannot bypass SSRF; keep local Ollama on a separate LLM client!
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Iterator
from contextlib import contextmanager
from typing import Any

import httpcore
import httpx

from litsentinel.security.policy import PolicyDeniedError, PolicyEngine

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
NAT64_LOCAL_USE = ipaddress.ip_network("64:ff9b:1::/48")
IPV4_COMPAT_V6 = ipaddress.ip_network("::/96")

ALLOWED_PORTS: frozenset[int] = frozenset({80, 443})
SENSITIVE_REDIRECT_HEADERS: frozenset[str] = frozenset(
    {"authorization", "cookie", "proxy-authorization", "x-api-key"}
)
MAX_HTTP_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB hard cap
MAX_REDIRECT_HOPS = 3

# Ordered most-specific -> base class so httpx retries catch every httpcore network/timeout failure
_HTTPCORE_EXC_MAP: tuple[tuple[type[BaseException], type[Exception]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


@contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    try:
        yield
    except PolicyDeniedError:
        raise
    except Exception as exc:
        for core_cls, httpx_cls in _HTTPCORE_EXC_MAP:
            if isinstance(exc, core_cls):
                raise httpx_cls(str(exc)) from exc
        raise


def validate_ip_address(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Assert an IP is strictly globally routable (blocks private, CGNAT, NAT64, 6to4, Teredo, v4-compat)."""
    raw_ip = ipaddress.ip_address(ip_str)

    if isinstance(raw_ip, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped IPv6 first (e.g. ::ffff:127.0.0.1, ::ffff:100.64.0.1)
        if raw_ip.ipv4_mapped is not None:
            return validate_ip_address(str(raw_ip.ipv4_mapped))

        # Block IPv6 transition/translation mechanisms that tunnel/embed private IPv4 targets
        if raw_ip in NAT64_WELL_KNOWN or raw_ip in NAT64_LOCAL_USE or raw_ip in IPV4_COMPAT_V6:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Blocked IPv6 transition/NAT64/v4-compat address: {raw_ip}",
            )
        if raw_ip.sixtofour is not None:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Blocked 6to4 tunneled address: {raw_ip}",
            )
        if raw_ip.teredo is not None:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Blocked Teredo tunneled address: {raw_ip}",
            )

    ip = raw_ip
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NETWORK:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DENIED",
            tier=2,
            tool_name="http_fetch",
            reason=f"Blocked CGNAT address (100.64.0.0/10): {ip}",
        )

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DENIED",
            tier=2,
            tool_name="http_fetch",
            reason=f"Blocked non-global IP address: {ip}",
        )
    return ip


def resolve_and_validate_hosts(host: str, port: int) -> list[str]:
    """Resolve DNS once, validate EVERY returned IPv4/IPv6 address, and return all pinned IPs."""
    cleaned_host = (host or "").strip().strip("[]")
    if not cleaned_host:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DENIED",
            tier=2,
            tool_name="http_fetch",
            reason="Empty hostname rejected",
        )

    try:
        ip = validate_ip_address(cleaned_host)
        return [str(ip)]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(cleaned_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DNS_FAILED",
            tier=2,
            tool_name="http_fetch",
            reason=f"DNS resolution failed for '{cleaned_host}': {exc}",
        ) from exc

    if not infos:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DNS_FAILED",
            tier=2,
            tool_name="http_fetch",
            reason=f"No DNS addresses returned for '{cleaned_host}'",
        )

    pinned_ips: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        addr_str = str(sockaddr[0])
        validated = str(validate_ip_address(addr_str))
        if validated not in seen:
            seen.add(validated)
            pinned_ips.append(validated)

    return pinned_ips


def resolve_and_validate_host(host: str, port: int) -> str:
    """Convenience single-IP wrapper returning the first validated pinned IP."""
    return resolve_and_validate_hosts(host, port)[0]


class SSRFGuardedBackend(httpcore.AsyncNetworkBackend):
    """AsyncNetworkBackend that validates DNS (with timeout) and dials validated IPs with fallback."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        deadline = (time.monotonic() + timeout) if timeout is not None else None
        try:
            if timeout is not None:
                pinned_ips = await asyncio.wait_for(
                    asyncio.to_thread(resolve_and_validate_hosts, host, port),
                    timeout=max(0.05, timeout),
                )
            else:
                pinned_ips = await asyncio.to_thread(resolve_and_validate_hosts, host, port)
        except asyncio.TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"DNS lookup timed out for {host}") from exc

        last_exc: Exception | None = None
        for idx, pinned_ip in enumerate(pinned_ips):
            remaining: float | None = None
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise httpcore.ConnectTimeout(f"Connect timeout exhausted dialing {host}")
                # Split remaining budget so unreachable IPv6 AAAA falls back cleanly to IPv4
                left = len(pinned_ips) - idx
                attempt_timeout = remaining / left if left > 1 else remaining
            else:
                attempt_timeout = None

            try:
                return await self._inner.connect_tcp(
                    host=pinned_ip,
                    port=port,
                    timeout=attempt_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                last_exc = exc
                continue

        if last_exc is not None:
            raise last_exc
        raise httpcore.ConnectError(f"Failed to connect to validated IPs for {host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DENIED",
            tier=2,
            tool_name="http_fetch",
            reason="Unix domain sockets are blocked by SSRF policy",
        )

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class _CoreAsyncStream(httpx.AsyncByteStream):
    """Bridges an httpcore response stream into an httpx.AsyncByteStream with exception mapping."""

    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_exceptions():
            async for chunk in self._core_response.aiter_stream():
                yield chunk

    async def aclose(self) -> None:
        with _map_httpcore_exceptions():
            await self._core_response.aclose()


class SSRFAsyncTransport(httpx.AsyncBaseTransport):
    """AsyncBaseTransport mounting httpcore.AsyncConnectionPool with SSRFGuardedBackend & exc mapping."""

    def __init__(
        self,
        *,
        backend: SSRFGuardedBackend | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            network_backend=backend or SSRFGuardedBackend(),
            ssl_context=ssl_context or ssl.create_default_context(),
            max_connections=20,
            max_keepalive_connections=10,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_req = httpcore.Request(
            method=request.method.encode("ascii"),
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions():
            core_resp = await self._pool.handle_async_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreAsyncStream(core_resp),
            extensions=core_resp.extensions,
        )

    async def aclose(self) -> None:
        with _map_httpcore_exceptions():
            await self._pool.aclose()


def _effective_port(url: httpx.URL) -> int:
    if url.port is not None:
        return int(url.port)
    return 443 if url.scheme == "https" else 80


def _origin_key(url: httpx.URL) -> tuple[str, str, int]:
    return (url.scheme.lower(), (url.host or "").lower(), _effective_port(url))


async def _iter_raw_wire_chunks(stream_resp: httpx.Response) -> AsyncIterator[bytes]:
    """Yield raw (pre-decompression) chunks for both live async streams and pre-loaded MockTransport."""
    if stream_resp.is_stream_consumed:
        # In-memory httpx.Response(content=...) from MockTransport: iterate raw wire stream once
        if hasattr(stream_resp.stream, "__iter__"):
            for chunk in stream_resp.stream:  # type: ignore[union-attr]
                if chunk:
                    yield bytes(chunk)
            return
        if stream_resp.content:
            yield stream_resp.content
        return
    async for chunk in stream_resp.aiter_raw():
        yield chunk


async def _read_bounded_body(stream_resp: httpx.Response, max_bytes: int) -> bytes:
    """Stream response enforcing BOTH raw and decompressed byte caps (decompression-bomb proof)."""
    content_length = stream_resp.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length.strip()) > max_bytes:
                raise PolicyDeniedError(
                    rule="POLICY_RESPONSE_TOO_LARGE",
                    tier=2,
                    tool_name="http_fetch",
                    reason=f"Content-Length {content_length} exceeds {max_bytes} byte limit",
                )
        except ValueError:
            pass

    encoding = (stream_resp.headers.get("content-encoding") or "").strip().lower()
    if encoding in {"", "identity"}:
        chunks: list[bytes] = []
        total = 0
        async for chunk in _iter_raw_wire_chunks(stream_resp):
            total += len(chunk)
            if total > max_bytes:
                raise PolicyDeniedError(
                    rule="POLICY_RESPONSE_TOO_LARGE",
                    tier=2,
                    tool_name="http_fetch",
                    reason=f"Response exceeded {max_bytes} byte limit",
                )
            chunks.append(chunk)
        return b"".join(chunks)

    if encoding in {"gzip", "x-gzip", "deflate"}:
        wbits = 16 + zlib.MAX_WBITS if "gzip" in encoding else zlib.MAX_WBITS
        decomp = zlib.decompressobj(wbits)
        raw_total = 0
        out_total = 0
        out_chunks: list[bytes] = []
        try:
            async for raw_chunk in _iter_raw_wire_chunks(stream_resp):
                raw_total += len(raw_chunk)
                if raw_total > max_bytes:
                    raise PolicyDeniedError(
                        rule="POLICY_RESPONSE_TOO_LARGE",
                        tier=2,
                        tool_name="http_fetch",
                        reason=f"Compressed response exceeded {max_bytes} byte limit",
                    )
                remaining = max_bytes - out_total
                piece = decomp.decompress(raw_chunk, remaining + 1)
                out_total += len(piece)
                if out_total > max_bytes or decomp.unconsumed_tail:
                    raise PolicyDeniedError(
                        rule="POLICY_RESPONSE_TOO_LARGE",
                        tier=2,
                        tool_name="http_fetch",
                        reason=f"Decompressed response exceeded {max_bytes} byte limit (decompression bomb)",
                    )
                if piece:
                    out_chunks.append(piece)

            tail = decomp.flush(max_bytes - out_total + 1)
            out_total += len(tail)
            if out_total > max_bytes:
                raise PolicyDeniedError(
                    rule="POLICY_RESPONSE_TOO_LARGE",
                    tier=2,
                    tool_name="http_fetch",
                    reason=f"Decompressed response exceeded {max_bytes} byte limit",
                )
            if tail:
                out_chunks.append(tail)
        except zlib.error as exc:
            raise httpx.DecodingError(f"Invalid {encoding} stream: {exc}") from exc
        return b"".join(out_chunks)

    # Unsupported/chained content encodings rejected rather than risking unbounded amplification
    raise PolicyDeniedError(
        rule="POLICY_UNSUPPORTED_ENCODING",
        tier=2,
        tool_name="http_fetch",
        reason=f"Unsupported Content-Encoding '{encoding}' rejected",
    )


class SafeHttpFetcher:
    """Allowlisted, SSRF-guarded, concurrency-safe HTTP client with persistent connection pooling."""

    def __init__(
        self,
        *,
        policy: PolicyEngine,
        timeout_sec: float = 10.0,
        max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
        max_redirects: int = MAX_REDIRECT_HOPS,
        allowed_ports: frozenset[int] = ALLOWED_PORTS,
        transport: httpx.AsyncBaseTransport | None = None,
        user_agent: str = "LitSentinel/0.1 (Agentware 2026 Research Integrity Agent)",
    ) -> None:
        self.policy = policy
        self.timeout_sec = timeout_sec
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.allowed_ports = allowed_ports
        self.user_agent = user_agent
        self._owns_transport = transport is None
        self._transport = transport or SSRFAsyncTransport()
        self._client = httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(self.timeout_sec),
        )

    async def __aenter__(self) -> "SafeHttpFetcher":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._owns_transport:
            await self._client.aclose()

    def _validate_url(self, raw_url: str | httpx.URL, *, prev_url: httpx.URL | None = None) -> httpx.URL:
        try:
            parsed = raw_url if isinstance(raw_url, httpx.URL) else httpx.URL(raw_url)
        except Exception as exc:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Invalid URL syntax: {exc}",
            ) from exc

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_SCHEME_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Scheme '{scheme}' blocked; only http/https allowed",
            )
        if prev_url is not None and prev_url.scheme.lower() == "https" and scheme == "http":
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DOWNGRADE_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason="Silent HTTPS -> HTTP redirect downgrade blocked",
            )
        if parsed.username or parsed.password:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason="URL userinfo credentials (@) are blocked",
            )
        host = parsed.host
        if not host:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason="URL missing hostname",
            )
        port = _effective_port(parsed)
        if port not in self.allowed_ports:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_PORT_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Port {port} blocked; allowed ports: {sorted(self.allowed_ports)}",
            )
        self.policy.check_domain_allowed(host)
        return parsed

    async def fetch_bytes(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_retries: int = 2,
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """Fetch URL enforcing allowlist on every redirect hop, decompression-safe cap, and jitter retry."""
        req_headers = {
            "User-Agent": self.user_agent,
            "Accept-Encoding": "identity",
        }
        if headers:
            req_headers.update(headers)

        current_url = self._validate_url(url)

        for hop in range(self.max_redirects + 1):
            redirected = False
            for attempt in range(max_retries + 1):
                try:
                    async with self._client.stream("GET", current_url, headers=req_headers) as stream_resp:
                        status = stream_resp.status_code
                        resp_headers = {k.lower(): v for k, v in stream_resp.headers.items()}

                        # Explicit hop-by-hop redirect validation
                        if status in {301, 302, 303, 307, 308} and "location" in resp_headers:
                            if hop >= self.max_redirects:
                                raise PolicyDeniedError(
                                    rule="POLICY_MAX_REDIRECTS",
                                    tier=2,
                                    tool_name="http_fetch",
                                    reason=f"Exceeded max {self.max_redirects} redirect hops",
                                )
                            next_url = self._validate_url(
                                current_url.join(resp_headers["location"]),
                                prev_url=current_url,
                            )
                            if _origin_key(next_url) != _origin_key(current_url):
                                req_headers = {
                                    k: v
                                    for k, v in req_headers.items()
                                    if k.lower() not in SENSITIVE_REDIRECT_HEADERS
                                }
                            current_url = next_url
                            redirected = True
                            break

                        # Bounded retry on transient 429/5xx
                        if status in {429, 500, 502, 503, 504} and attempt < max_retries:
                            await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                            continue

                        body = await _read_bounded_body(stream_resp, self.max_bytes)
                        return status, str(current_url), body, resp_headers
                except PolicyDeniedError:
                    raise
                except (httpx.TimeoutException, httpx.TransportError):
                    if attempt < max_retries:
                        await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                        continue
                    raise

            if redirected:
                continue

        raise PolicyDeniedError(
            rule="POLICY_MAX_REDIRECTS",
            tier=2,
            tool_name="http_fetch",
            reason="Redirect resolution terminated unexpectedly",
        )
