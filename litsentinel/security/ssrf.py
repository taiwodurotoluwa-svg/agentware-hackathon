"""TLS-safe SSRFGuardedBackend (R-03) and hop-by-hop SafeHttpFetcher.

Architectural invariants:
- Mounts SSRFGuardedBackend(httpcore.AsyncNetworkBackend) via a ~40-line httpx.AsyncBaseTransport
  wrapper (with AsyncByteStream + aclose()) around httpcore.AsyncConnectionPool.
- Leaves httpcore's start_tls(server_hostname=original_host) untouched (100% valid TLS SNI & certs).
- Unwraps ip = ip.ipv4_mapped or ip, explicitly blocks CGNAT 100.64.0.0/10, enforces ip.is_global.
- Sets trust_env=False on untrusted AsyncClient so HTTP_PROXY env vars cannot bypass SSRF.
- Keep local Ollama (http://localhost:11434) on a SEPARATE trusted LLM client!
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import ssl
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urljoin, urlparse

import httpcore
import httpx

from litsentinel.security.policy import PolicyDeniedError, PolicyEngine

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
MAX_HTTP_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MB hard cap
MAX_REDIRECT_HOPS = 3


def validate_ip_address(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Assert an IP address is globally routable (blocks loopback, private, link-local, CGNAT, v4-mapped)."""
    raw_ip = ipaddress.ip_address(ip_str)
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address = (
        raw_ip.ipv4_mapped
        if isinstance(raw_ip, ipaddress.IPv6Address) and raw_ip.ipv4_mapped is not None
        else raw_ip
    )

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


def resolve_and_validate_host(host: str, port: int) -> str:
    """Resolve DNS once, validate ALL returned IPv4/IPv6 addresses, and return a pinned IP."""
    cleaned_host = (host or "").strip().strip("[]")
    if not cleaned_host:
        raise PolicyDeniedError(
            rule="POLICY_SSRF_DENIED",
            tier=2,
            tool_name="http_fetch",
            reason="Empty hostname rejected",
        )

    # Fast check if host is already a literal IP
    try:
        ip = validate_ip_address(cleaned_host)
        return str(ip)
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
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        addr_str = str(sockaddr[0])
        validated = validate_ip_address(addr_str)
        pinned_ips.append(str(validated))

    return pinned_ips[0]


class SSRFGuardedBackend(httpcore.AsyncNetworkBackend):
    """AsyncNetworkBackend that validates DNS once and dials the pinned global IP."""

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
        pinned_ip = await asyncio.to_thread(resolve_and_validate_host, host, port)
        return await self._inner.connect_tcp(
            host=pinned_ip,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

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
    """Bridges an httpcore response stream into an httpx.AsyncByteStream with clean aclose()."""

    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._core_response.aiter_stream():
            yield chunk

    async def aclose(self) -> None:
        await self._core_response.aclose()


class SSRFAsyncTransport(httpx.AsyncBaseTransport):
    """~40-line AsyncBaseTransport mounting httpcore.AsyncConnectionPool with SSRFGuardedBackend."""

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
        core_resp = await self._pool.handle_async_request(core_req)
        return httpx.Response(
            status_code=core_resp.status,
            headers=core_resp.headers,
            stream=_CoreAsyncStream(core_resp),
            extensions=core_resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


class SafeHttpFetcher:
    """Allowlisted, SSRF-guarded, hop-by-hop redirect-checked HTTP client (trust_env=False)."""

    def __init__(
        self,
        *,
        policy: PolicyEngine,
        timeout_sec: float = 10.0,
        max_bytes: int = MAX_HTTP_RESPONSE_BYTES,
        max_redirects: int = MAX_REDIRECT_HOPS,
        transport: httpx.AsyncBaseTransport | None = None,
        user_agent: str = "LitSentinel/0.1 (Agentware 2026 Research Integrity Agent)",
    ) -> None:
        self.policy = policy
        self.timeout_sec = timeout_sec
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        self._transport = transport or SSRFAsyncTransport()

    def _validate_url(self, url: str) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_SCHEME_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason=f"Scheme '{parsed.scheme}' blocked; only http/https allowed",
            )
        if not parsed.hostname:
            raise PolicyDeniedError(
                rule="POLICY_SSRF_DENIED",
                tier=2,
                tool_name="http_fetch",
                reason="URL missing hostname",
            )
        self.policy.check_domain_allowed(parsed.hostname)
        return url

    async def fetch_bytes(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        max_retries: int = 2,
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """Fetch URL enforcing allowlist on every redirect hop, 5 MB cap, and bounded jitter retry."""
        req_headers = {"User-Agent": self.user_agent}
        if headers:
            req_headers.update(headers)

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(self.timeout_sec),
        ) as client:
            current_url = self._validate_url(url)

            for hop in range(self.max_redirects + 1):
                resp: httpx.Response | None = None
                last_exc: Exception | None = None

                for attempt in range(max_retries + 1):
                    try:
                        async with client.stream("GET", current_url, headers=req_headers) as stream_resp:
                            status = stream_resp.status_code
                            resp_headers = {k.lower(): v for k, v in stream_resp.headers.items()}

                            # Handle explicit hop-by-hop redirects
                            if status in {301, 302, 303, 307, 308} and "location" in resp_headers:
                                if hop >= self.max_redirects:
                                    raise PolicyDeniedError(
                                        rule="POLICY_MAX_REDIRECTS",
                                        tier=2,
                                        tool_name="http_fetch",
                                        reason=f"Exceeded max {self.max_redirects} redirect hops",
                                    )
                                next_url = urljoin(current_url, resp_headers["location"])
                                current_url = self._validate_url(next_url)
                                resp = None
                                break

                            # Bounded retry on transient 429/5xx
                            if status in {429, 500, 502, 503, 504} and attempt < max_retries:
                                await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                                continue

                            # Enforce max response size while streaming
                            chunks: list[bytes] = []
                            total = 0
                            async for chunk in stream_resp.aiter_bytes():
                                total += len(chunk)
                                if total > self.max_bytes:
                                    raise PolicyDeniedError(
                                        rule="POLICY_RESPONSE_TOO_LARGE",
                                        tier=2,
                                        tool_name="http_fetch",
                                        reason=f"Response exceeded {self.max_bytes} byte limit",
                                    )
                                chunks.append(chunk)

                            return status, current_url, b"".join(chunks), resp_headers
                    except PolicyDeniedError:
                        raise
                    except (httpx.TimeoutException, httpx.TransportError) as exc:
                        last_exc = exc
                        if attempt < max_retries:
                            await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                            continue
                        raise

                if resp is None and last_exc is None:
                    # Followed validated redirect hop
                    continue

            raise PolicyDeniedError(
                rule="POLICY_MAX_REDIRECTS",
                tier=2,
                tool_name="http_fetch",
                reason="Redirect resolution terminated unexpectedly",
            )
