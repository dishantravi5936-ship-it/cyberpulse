"""Shared HTTP client with bounded retries, backoff, and rate-limit handling."""

from __future__ import annotations

import logging
import time
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class CollectorAuthError(RuntimeError):
    """Raised when an API requires credentials that are missing or rejected."""


class CollectorHttpError(RuntimeError):
    """Raised when an upstream API fails after bounded retries."""


def request_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    max_retries: int = 3,
    base_backoff_seconds: float = 1.0,
) -> httpx.Response:
    """Execute an HTTP request with bounded retries and 429 rate-limit respect."""
    last_exc: Exception | None = None

    for attempt in range(max_retries + 1):
        try:
            resp = client.request(method, url, headers=headers, json=json_body)
            if resp.status_code in (401, 403):
                raise CollectorAuthError(
                    f"Authentication rejected by {httpx.URL(url).host} (HTTP {resp.status_code})"
                )
            if resp.status_code == 429:
                if attempt >= max_retries:
                    raise CollectorHttpError(f"Rate limited (HTTP 429) by {httpx.URL(url).host}")
                retry_after = resp.headers.get("Retry-After")
                wait_s = float(retry_after) if retry_after and retry_after.isdigit() else base_backoff_seconds * (2**attempt)
                logger.warning("Rate limited by %s; sleeping %.1fs", httpx.URL(url).host, wait_s)
                time.sleep(min(wait_s, 30.0))
                continue
            if resp.status_code >= 500:
                if attempt >= max_retries:
                    raise CollectorHttpError(f"Server error HTTP {resp.status_code} from {httpx.URL(url).host}")
                time.sleep(base_backoff_seconds * (2**attempt))
                continue
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as exc:
                raise CollectorHttpError(
                    f"HTTP {resp.status_code} from {httpx.URL(url).host}"
                ) from exc
            return resp
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise CollectorHttpError(f"Network error contacting {httpx.URL(url).host}: {type(exc).__name__}") from exc
            time.sleep(base_backoff_seconds * (2**attempt))

    raise CollectorHttpError(f"Request failed for {httpx.URL(url).host}: {last_exc}")
