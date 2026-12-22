import json
import os
import re
import secrets
import sqlite3
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import database as store
from . import providers, workflow
from .models import Decision, Report
from .retrieval import ROOT, SERVICES

load_dotenv(ROOT / ".env")
SCENARIOS = json.loads((ROOT / "data/scenarios.json").read_text(encoding="utf8"))


def seed(path):
    with store.connection(path) as db:
        if store.history(db):
            return
    anchor = datetime.now(UTC)
    for index, minutes in [
        (19, 1380),
        (17, 1170),
        (11, 1000),
        (16, 810),
        (15, 760),
        (14, 720),
        (13, 530),
        (3, 415),
        (10, 330),
        (12, 230),
        (5, 110),
        (2, 75),
        (1, 43),
        (20, 12),
    ]:
        workflow.create(
            path,
            Report(**SCENARIOS[index]["input"]),
            providers.Offline(),
            (anchor - timedelta(minutes=minutes)).isoformat(),
        )


def local_key(path):
    """A local capability separate from all HTTP-readable incident metadata."""
    value = os.getenv("SENTINEL_REVIEW_KEY")
    if not value:
        file = Path(str(path) + ".review-key")
        if file.resolve().is_relative_to((ROOT / "frontend").resolve()):
            raise ValueError("Store the database and reviewer key outside the frontend tree")
        try:
            fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            value = file.read_text(encoding="ascii").strip()
        else:
            with os.fdopen(fd, "w", encoding="ascii") as out:
                value = secrets.token_urlsafe(32)
                out.write(value + "\n")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", value):
        raise ValueError("Expected a URL-safe local reviewer key of 32–128 characters")
    return value


def build(path=None, provider=None, with_seed=None):
    path = path or os.getenv("SENTINEL_DB") or ROOT / "sentinel.sqlite3"
    if provider is None:
        mode = os.getenv("SENTINEL_PROVIDER", "offline")
        provider = {"offline": providers.Offline, "openai": providers.OpenAI}[mode]()

    @asynccontextmanager
    async def lifespan(app):
        app.state.review_key = local_key(path)
        store.init(path)
        workflow.upgrade_pending(path)
        if provider.mode == "offline" and (
            with_seed if with_seed is not None else os.getenv("SENTINEL_SEED", "1") == "1"
        ):
            seed(path)
        yield

    app = FastAPI(title="Sentinel", lifespan=lifespan)
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"]
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Idempotency-Key", "X-Review-Key"],
    )

    @app.middleware("http")
    async def local_browser(request: Request, call_next):
        origin = request.headers.get("origin")
        if (
            request.method == "POST"
            and origin
            and origin
            not in {
                f"http://{request.headers.get('host')}",
                "http://127.0.0.1:5173",
                "http://localhost:5173",
            }
        ):
            return JSONResponse({"detail": "Foreign origin refused"}, 403)
        response = await call_next(request)
        response.headers["X-Frame-Options"] = "DENY"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    def invalid(request, exc):
        # Record malformed attempts against real incidents without copying the body.
        incident = request.path_params.get("incident")
        if incident and request.path_params.get("aid"):
            with store.connection(path, True) as db:
                if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident,)).fetchone():
                    store.log(
                        db,
                        store.get(db, incident),
                        "Authorization denied",
                        {"reason": "Invalid decision payload or operation"},
                    )

        return JSONResponse(
            {"detail": "Invalid input. Check required fields, allowed values and lengths."}, 422
        )

    @app.exception_handler(sqlite3.Error)
    async def storage_error(request, exc):
        return JSONResponse({"detail": "Storage failure. Refresh to verify state."}, 503)

    @app.exception_handler(Exception)
    async def unexpected(request, exc):
        return JSONResponse(
            {"detail": "Workflow failed closed. No new transaction committed."}, 500
        )

    @app.get("/api/health")
    def health():
        with store.connection(path) as db:
            db.execute("SELECT count(*) FROM incidents")
        return dict(
            status="ok",
            provider=provider.mode,
            model=provider.model,
            services={key: m["name"] for key, m in SERVICES.items()},
        )

    @app.get("/api/scenarios")
    def scenarios():
        return SCENARIOS

    def remove_local_secrets(text):
        for value in (app.state.review_key, os.getenv("OPENAI_API_KEY")):
            if value and len(value) >= 8:
                text = text.replace(value, "credential=[REDACTED]")
        return text

    @app.post("/api/incidents", status_code=201)
    def create(
        report: Report,
        idempotency_key: str | None = Header(None, pattern=r"^[A-Za-z0-9_.:-]{1,128}$"),
    ):
        report = report.model_copy(update={"report": remove_local_secrets(report.report)})
        return workflow.create(path, report, provider, request_key=idempotency_key)

    @app.get("/api/incidents")
    def history():
        with store.connection(path) as db:
            return store.history(db)

    @app.get("/api/incidents/{incident}")
    def detail(incident: str):
        with store.connection(path) as db:
            return store.get(db, incident)

    @app.get("/api/incidents/{incident}/evidence")
    def evidence(incident: str):
        return detail(incident)["evidence"]

    @app.get("/api/approvals")
    def pending():
        return [
            dict(incident=i["id"], action=a)
            for i in history()
            for a in i["actions"]
            if a["state"] == "Pending approval"
        ]

    @app.post("/api/incidents/{incident}/actions/{aid}/{operation}")
    def decide(
        incident: str,
        aid: str,
        operation: Literal["approve", "reject"],
        decision: Decision,
        request: Request,
    ):
        supplied = request.headers.getlist("x-review-key")
        if len(supplied) != 1 or not secrets.compare_digest(
            supplied[0].encode(), app.state.review_key.encode()
        ):
            with store.connection(path, True) as db:
                if db.execute("SELECT 1 FROM incidents WHERE id=?", (incident,)).fetchone():
                    store.log(
                        db,
                        store.get(db, incident),
                        "Authorization denied",
                        {"reason": "Reviewer key required", "operation": operation},
                    )
            raise HTTPException(403, "Missing or invalid local reviewer key")
        if remove_local_secrets(decision.operator) != decision.operator:
            raise HTTPException(422, "Invalid operator identifier")
        decision = decision.model_copy(
            update={"justification": remove_local_secrets(decision.justification)}
        )
        return workflow.decide(path, incident, aid, decision, operation == "approve")

    @app.get("/api/audit")
    def audit(incident: str | None = None):
        with store.connection(path) as db:
            return store.timeline(db, incident)

    @app.get("/api/evaluations")
    def results(mode: Literal["offline", "openai"] = "offline"):
        file = ROOT / "evaluations" / f"results-{mode}.json"
        return (
            json.loads(file.read_text(encoding="utf8"))
            if file.exists()
            else {"mode": mode, "cases": []}
        )

    dist = ROOT / "frontend/dist"
    if dist.is_dir():
        app.mount("/", StaticFiles(directory=dist, html=True), name="dashboard")
    return app


app = build()
