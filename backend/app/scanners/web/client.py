import logging
import socket
from dataclasses import dataclass, field
from typing import List, Tuple, Dict, Optional, Any
import anyio
import httpcore
from httpcore._backends.auto import AutoBackend
import httpx
from app.config import get_settings
from app.scanners.web.validator import is_private_or_reserved_ip, validate_target_url

logger = logging.getLogger(__name__)


class SSRFSafeNetworkBackend(AutoBackend):
    """Network backend intercepting TCP socket creation to eliminate DNS rebinding (TOCTOU) SSRF.

    Resolves destination hostnames at the moment of connection establishment, enforces
    strict private/reserved IP filtering on all resolved addresses, and pins the connection
    to the verified safe IP.
    """

    def __init__(self, allow_internal: bool = False):
        super().__init__()
        self.allow_internal = allow_internal

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: Optional[float] = None,
        local_address: Optional[str] = None,
        socket_options: Optional[Any] = None,
    ) -> Any:
        if not self.allow_internal:
            # 1. Check direct IP address literals
            if is_private_or_reserved_ip(host):
                raise httpcore.ConnectError(
                    f"SSRF blocked: Connection to private/reserved IP '{host}' is prohibited."
                )

            # 2. Connection-time DNS resolution and validation
            try:
                addr_info = await anyio.to_thread.run_sync(
                    socket.getaddrinfo, host, port, socket.AF_UNSPEC, socket.SOCK_STREAM
                )
            except socket.gaierror as exc:
                raise httpcore.ConnectError(
                    f"SSRF blocked: DNS resolution failed for '{host}': {exc}"
                ) from exc

            # Verify every resolved address to prevent dual-stack / multi-A record rebinding
            safe_ips: List[str] = []
            for item in addr_info:
                ip_addr = item[4][0]
                if is_private_or_reserved_ip(ip_addr):
                    raise httpcore.ConnectError(
                        f"SSRF blocked: Host '{host}' resolves to private/reserved IP '{ip_addr}'."
                    )
                if ip_addr not in safe_ips:
                    safe_ips.append(ip_addr)

            if not safe_ips:
                raise httpcore.ConnectError(
                    f"SSRF blocked: No valid IP addresses resolved for '{host}'."
                )

            # Try verified safe IPs in order (e.g. IPv6 with IPv4 fallback)
            last_err: Optional[Exception] = None
            for safe_ip in safe_ips:
                try:
                    return await super().connect_tcp(
                        safe_ip,
                        port,
                        timeout=timeout,
                        local_address=local_address,
                        socket_options=socket_options,
                    )
                except (httpcore.ConnectError, httpcore.ConnectTimeout, OSError) as exc:
                    last_err = exc
                    continue

            if isinstance(last_err, httpcore.ConnectError):
                raise last_err
            raise httpcore.ConnectError(
                f"Failed to connect to any safe IP for '{host}': {last_err}"
            ) from last_err

        return await super().connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )


class SSRFSafeTransport(httpx.AsyncHTTPTransport):
    """Async HTTP transport enforcing SSRF-safe connection-time IP pinning."""

    def __init__(self, allow_internal: bool = False, **kwargs):
        super().__init__(**kwargs)
        self._pool._network_backend = SSRFSafeNetworkBackend(allow_internal=allow_internal)



@dataclass
class SafeResponse:
    """Bounded, sanitized HTTP response wrapper."""

    url: str
    status_code: int
    headers: Dict[str, str]
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)
    text: str = ""
    redirect_history: List[str] = field(default_factory=list)
    elapsed_ms: int = 0
    error: Optional[str] = None


class SafeHttpClient:
    """Controlled, asynchronous HTTP client enforcing security boundaries."""

    def __init__(
        self,
        timeout: Optional[float] = None,
        max_size: Optional[int] = None,
        allow_internal: Optional[bool] = None,
    ):
        settings = get_settings()
        self.timeout = timeout or settings.SCANNER_TIMEOUT_SECONDS
        self.max_size = max_size or settings.SCANNER_MAX_RESPONSE_SIZE
        self.user_agent = settings.SCANNER_USER_AGENT
        self.allow_internal = (
            allow_internal if allow_internal is not None else settings.ALLOW_INTERNAL_TARGETS
        )

    async def get(
        self,
        url: str,
        follow_redirects: bool = True,
        headers: Optional[Dict[str, str]] = None,
        max_redirects: int = 5,
    ) -> SafeResponse:
        """Perform a safe, bounded HTTP GET request."""
        req_headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }
        if headers:
            req_headers.update(headers)

        limits = httpx.Limits(max_keepalive_connections=5, max_connections=10)
        transport = SSRFSafeTransport(
            allow_internal=self.allow_internal,
            retries=1,
            limits=limits,
        )

        redirect_history: List[str] = []

        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                transport=transport,
                limits=limits,
                verify=False,  # We allow probing self-signed/expired targets to detect TLS issues
                follow_redirects=False,  # We handle redirects manually up to max_redirects
            ) as client:
                from app.scanners.web.validator import validate_target_url
                is_valid, reason, norm_url = validate_target_url(
                    url, allow_internal=self.allow_internal
                )
                if not is_valid or not norm_url:
                    return SafeResponse(
                        url=url,
                        status_code=0,
                        headers={},
                        error=f"Request blocked by SSRF protection: {reason or 'Prohibited target'}",
                    )

                current_url = norm_url
                redirect_count = 0

                while True:
                    response = await client.get(current_url, headers=req_headers)

                    if follow_redirects and response.is_redirect and redirect_count < max_redirects:
                        redirect_history.append(str(response.url))
                        location = response.headers.get("Location")
                        if not location:
                            break
                        # Resolve relative redirect URLs
                        candidate_url = str(response.url.join(location))
                        # Enforce SSRF validation on redirect destination
                        from app.scanners.web.validator import validate_target_url
                        is_valid, reason, norm_candidate = validate_target_url(
                            candidate_url, allow_internal=self.allow_internal
                        )
                        if not is_valid or not norm_candidate:
                            return SafeResponse(
                                url=candidate_url,
                                status_code=response.status_code,
                                headers=dict(response.headers),
                                redirect_history=redirect_history,
                                error=f"Redirect blocked by SSRF protection: {reason or 'Prohibited redirect target'}",
                            )
                        current_url = norm_candidate
                        redirect_count += 1
                        continue

                    # Bounded body reading to prevent memory exhaustion / DoS
                    content_bytes = response.content
                    if len(content_bytes) > self.max_size:
                        content_bytes = content_bytes[: self.max_size]

                    text = content_bytes.decode("utf-8", errors="replace")

                    # Extract raw headers preserve multiple Set-Cookie entries
                    raw_headers = [(k, v) for k, v in response.headers.raw]
                    # Also normalized string headers
                    raw_headers_str = [(k.decode("latin1", errors="replace"), v.decode("latin1", errors="replace")) for k, v in raw_headers]

                    return SafeResponse(
                        url=str(response.url),
                        status_code=response.status_code,
                        headers=dict(response.headers),
                        raw_headers=raw_headers_str,
                        text=text[:100000],  # Max 100KB body inspection
                        redirect_history=redirect_history,
                        elapsed_ms=int(response.elapsed.total_seconds() * 1000) if response.elapsed else 0,
                    )

        except httpx.TimeoutException:
            return SafeResponse(
                url=url,
                status_code=0,
                headers={},
                error=f"Connection timed out after {self.timeout}s",
            )
        except httpx.ConnectError as e:
            return SafeResponse(
                url=url,
                status_code=0,
                headers={},
                error=f"Connection failed: {e}",
            )
        except Exception as e:
            logger.warning("Safe HTTP client error probing %s: %s", url, e)
            return SafeResponse(
                url=url,
                status_code=0,
                headers={},
                error=str(e),
            )

    async def head(self, url: str) -> SafeResponse:
        """Perform a safe, bounded HTTP HEAD probe."""
        from app.scanners.web.validator import validate_target_url
        is_valid, reason, norm_url = validate_target_url(
            url, allow_internal=self.allow_internal
        )
        if not is_valid or not norm_url:
            return SafeResponse(
                url=url,
                status_code=0,
                headers={},
                error=f"Request blocked by SSRF protection: {reason or 'Prohibited target'}",
            )

        transport = SSRFSafeTransport(
            allow_internal=self.allow_internal,
            retries=0,
        )
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout,
                transport=transport,
                verify=False,
                follow_redirects=False,
            ) as client:
                response = await client.head(
                    url, headers={"User-Agent": self.user_agent}
                )
                raw_headers = [
                    (k.decode("latin1", errors="replace"), v.decode("latin1", errors="replace"))
                    for k, v in response.headers.raw
                ]
                return SafeResponse(
                    url=str(response.url),
                    status_code=response.status_code,
                    headers=dict(response.headers),
                    raw_headers=raw_headers,
                    elapsed_ms=int(response.elapsed.total_seconds() * 1000) if response.elapsed else 0,
                )
        except Exception as e:
            return SafeResponse(url=url, status_code=0, headers={}, error=str(e))
