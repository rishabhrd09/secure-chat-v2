"""FastAPI ciphertext relay for the Secure Chat Foundation portfolio project.

``create_app`` assembles the relay: shared state, middleware, error handlers and
the routers in ``routers/``. Nothing here handles a request itself.
"""

from __future__ import annotations

import asyncio
import logging
import logging.config
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any

import uvicorn
from fastapi import FastAPI
from sqlalchemy.orm import Session, sessionmaker

from secure_chat_foundation import __version__
from secure_chat_foundation.config import InsecureConfiguration, Settings

from .db import create_database_engine, create_session_factory, initialise_database
from .errors import install_error_handlers
from .logs import logging_config
from .middleware import BodySizeLimit, EdgeMiddleware
from .rate_limit import FixedWindowLimiter
from .retention import PurgeResult, purge_expired
from .routers import devices, health, messages, notifications
from .routers.notifications import WEBSOCKET_MAX_FRAME_BYTES
from .tickets import TicketStore
from .websockets import ConnectionManager

LOGGER = logging.getLogger("secure_chat_foundation.api")


def create_app(settings: Settings | None = None) -> FastAPI:
    chosen = settings or Settings.from_env()
    chosen.require_safe_for_environment()
    engine = create_database_engine(chosen.database_url)
    session_factory = create_session_factory(engine)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        initialise_database(engine, auto_migrate=chosen.migrate_on_startup)
        purger = (
            asyncio.create_task(_purge_periodically(session_factory, chosen))
            if chosen.purge_interval_seconds
            else None
        )
        LOGGER.info("relay started", extra={"event": "startup", "outcome": chosen.environment})
        try:
            yield
        finally:
            if purger is not None:
                purger.cancel()
                with suppress(asyncio.CancelledError):
                    await purger
            engine.dispose()

    app = FastAPI(
        title="Secure Chat Foundation Ciphertext Relay",
        version=__version__,
        description=(
            "A server-blind educational relay: public device bundles, opaque encrypted "
            "envelopes, BOLA-safe inbox access, idempotency, and WebSocket notifications."
        ),
        lifespan=lifespan,
        docs_url="/docs" if chosen.docs_enabled else None,
        redoc_url="/redoc" if chosen.docs_enabled else None,
        openapi_url="/openapi.json" if chosen.docs_enabled else None,
    )
    # Read through the typed accessors in dependencies.py.
    app.state.settings = chosen
    app.state.session_factory = session_factory
    app.state.tickets = TicketStore(chosen.websocket_ticket_ttl_seconds)
    app.state.connections = ConnectionManager()
    app.state.limiter = FixedWindowLimiter(
        requests=chosen.rate_limit_requests,
        window_seconds=chosen.rate_limit_window_seconds,
    )
    app.state.registration_limiter = FixedWindowLimiter(
        requests=chosen.registration_rate_limit,
        window_seconds=chosen.rate_limit_window_seconds,
    )

    # The middleware added last runs first: the edge (request ID, headers, access
    # log) sees every response, including the body limit's 413.
    app.add_middleware(BodySizeLimit, max_bytes=chosen.max_request_bytes)
    app.add_middleware(EdgeMiddleware)
    install_error_handlers(app)
    for module in (health, devices, messages, notifications):
        app.include_router(module.router)
    return app


async def _purge_periodically(session_factory: sessionmaker[Session], settings: Settings) -> None:
    while True:
        try:
            result = await asyncio.to_thread(_purge_once, session_factory, settings)
            LOGGER.info(
                "retention purge finished",
                extra={
                    "event": "retention_purge",
                    "revoked_undelivered": result.revoked_undelivered,
                    "expired_undelivered": result.expired_undelivered,
                    "deleted_tombstones": result.deleted_tombstones,
                },
            )
        except Exception:
            # Keep the loop alive; the next run retries.
            LOGGER.exception("retention purge failed", extra={"event": "retention_purge"})
        await asyncio.sleep(settings.purge_interval_seconds)


def _purge_once(session_factory: sessionmaker[Session], settings: Settings) -> PurgeResult:
    with session_factory() as session:
        return purge_expired(
            session,
            undelivered_ttl_days=settings.undelivered_ttl_days,
            tombstone_ttl_days=settings.tombstone_ttl_days,
        )


def uvicorn_options(settings: Settings) -> dict[str, Any]:
    """How ``secure-chat-api`` runs uvicorn; kept separate so tests can check it."""
    return {
        "host": settings.host,
        "port": settings.port,
        # The client IP used for rate limiting comes from X-Forwarded-For only when
        # the connection comes from a trusted proxy.
        "proxy_headers": True,
        "forwarded_allow_ips": settings.forwarded_allow_ips or "127.0.0.1",
        "server_header": False,
        "access_log": False,
        "log_config": logging_config(log_format=settings.log_format, level=settings.log_level),
        "ws_max_size": WEBSOCKET_MAX_FRAME_BYTES,
        "timeout_graceful_shutdown": 10,
    }


def main() -> None:
    settings = Settings.from_env()
    logging.config.dictConfig(
        logging_config(log_format=settings.log_format, level=settings.log_level)
    )
    try:
        settings.require_safe_for_environment()
    except InsecureConfiguration as exc:
        LOGGER.critical(str(exc), extra={"event": "startup", "outcome": "insecure_configuration"})
        raise SystemExit(2) from exc
    # One process: the rate limiter, tickets and socket registry live in memory.
    uvicorn.run(create_app(settings), **uvicorn_options(settings))
