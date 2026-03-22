"""OpenConsent — Audit Middleware"""

import time
import logging
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request

logger = logging.getLogger("openconsent.access")


class AuditMiddleware(BaseHTTPMiddleware):
    """
    Log every inbound request with timing.
    In production, ship these to your SIEM or append to the audit store.
    """

    async def dispatch(self, request: Request, call_next):
        start = time.time()
        response = await call_next(request)
        duration_ms = round((time.time() - start) * 1000, 1)
        logger.info(
            "%s %s → %d  (%.1fms)",
            request.method,
            request.url.path,
            response.status_code,
            duration_ms,
        )
        return response
