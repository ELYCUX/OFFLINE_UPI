from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.api.routes import router as api_router
from app.api.ws import ws_router
from app.core.config import get_settings
from app.core.logging_config import configure_logging
from app.db.base import Base
from app.db.seed import seed_database
from app.db.session import SessionLocal, engine
from app.services.ws_hub import ws_hub

APP_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(APP_DIR / "templates"))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    ws_hub.bind_loop(asyncio.get_running_loop())
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    application = FastAPI(
        title="OfflinePay API",
        description=(
            "Offline Payment Request Relay System with Simulated Bluetooth Mesh, "
            "X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519 hybrid cryptography, "
            "persistent replay protection, idempotency, and double-entry ledger settlement."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    application.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
    application.include_router(api_router)
    application.include_router(ws_router)

    pages = [
        ("/", "overview", "Overview", "overview.html"),
        ("/send", "send", "Send Money", "send.html"),
        ("/mesh", "mesh", "Mesh Network", "mesh.html"),
        ("/transactions", "transactions", "Transactions", "transactions.html"),
        ("/security", "security", "Security Lab", "security.html"),
        ("/experiments", "experiments", "Experiments", "experiments.html"),
        ("/logs", "logs", "System Logs", "logs.html"),
    ]

    for route_path, page_key, page_title, template_name in pages:
        def _make_handler(pk: str, pt: str, tn: str):
            async def _page(request: Request) -> HTMLResponse:
                return templates.TemplateResponse(
                    request,
                    tn,
                    {
                        "active_page": pk,
                        "page_title": pt,
                        "db_backend": settings.database_backend_label,
                    },
                )
            return _page

        application.get(route_path, response_class=HTMLResponse, include_in_schema=False)(
            _make_handler(page_key, page_title, template_name)
        )

    return application


app = create_app()
