from __future__ import annotations

import argparse
import tempfile
import threading
import webbrowser
from pathlib import Path
from typing import Annotated, cast

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool

from .analysis_service import InputFormat, analyse_file
from .dashboard_data import (
    DEFAULT_ARTIFACT,
    build_demo_payload,
    build_live_payload,
    build_session_payload,
    list_demo_scenarios,
    session_bounds,
)
from .replay_sessions import SESSIONS

MAX_UPLOAD_BYTES = 256 * 1024 * 1024
ALLOWED_SUFFIXES = {".csv", ".pcap", ".pcapng", ".cap"}
PACKAGE_WEB_ROOT = Path(__file__).resolve().parent / "web_dist"


def create_app(
    static_directory: str | Path | None = None,
    *,
    public_demo: bool = False,
) -> FastAPI:
    app = FastAPI(
        title="AEGIS Offline Forecast API",
        description="Local-only bridge between the AEGIS interface and world-model inference.",
        version="1.0.0",
        docs_url=None,
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "font-src 'self'; img-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; form-action 'self'"
        )
        if request.url.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        elif response.headers.get("content-type", "").startswith("text/html"):
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/api/health")
    async def health() -> dict[str, object]:
        return {
            "status": "ready",
            "offline": True,
            "mode": "public-demo" if public_demo else "local",
            "uploads_enabled": not public_demo,
            "artifact_available": DEFAULT_ARTIFACT.is_dir(),
            "frontend_available": web_root.is_dir(),
        }

    @app.get("/api/scenarios")
    async def scenarios() -> dict[str, object]:
        return {"scenarios": list_demo_scenarios()}

    @app.get("/api/demo/{scenario}")
    async def demo(scenario: str, steps: int = 5) -> dict[str, object]:
        try:
            payload = await run_in_threadpool(build_demo_payload, scenario, steps)
            return _with_delivery_mode(payload, public_demo=public_demo)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/live/{scenario}")
    async def live(scenario: str, steps: int = 5, cursor: int | None = None) -> dict[str, object]:
        """One monitoring tick: the bundled replay advanced to `cursor`.

        The interface polls this on a timer to stream the replay forward. Omit
        the cursor to get the scenario's own starting window back, which is what
        the monitor uses to learn where the timeline begins.
        """
        if not 1 <= steps <= 20:
            raise HTTPException(status_code=400, detail="Forecast horizon must be 1-20 steps.")
        try:
            payload = await run_in_threadpool(build_live_payload, scenario, steps, cursor)
            return _with_delivery_mode(payload, public_demo=public_demo)
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    if not public_demo:

        @app.post("/api/analyse")
        async def analyse(
            file: Annotated[UploadFile, File()],
            input_format: Annotated[str, Form()] = "auto",
            window_seconds: Annotated[int, Form()] = 60,
            steps: Annotated[int, Form()] = 5,
            top_flows: Annotated[int, Form()] = 20,
        ) -> dict[str, object]:
            if input_format not in {"auto", "state-csv", "flow-csv", "pcap"}:
                raise HTTPException(status_code=400, detail="Unsupported input format.")
            if not 1 <= window_seconds <= 3600:
                raise HTTPException(status_code=400, detail="Window size must be 1–3600 seconds.")
            if not 1 <= steps <= 20:
                raise HTTPException(status_code=400, detail="Forecast horizon must be 1–20 steps.")
            if not 1 <= top_flows <= 100:
                raise HTTPException(status_code=400, detail="Flagged-flow count must be 1–100.")
            suffix = Path(file.filename or "traffic.csv").suffix.casefold()
            if suffix not in ALLOWED_SUFFIXES:
                raise HTTPException(
                    status_code=400,
                    detail="Upload a CSV, PCAP, PCAPNG, or CAP file.",
                )

            with tempfile.TemporaryDirectory(prefix="aegis-analysis-") as temporary:
                source = Path(temporary) / f"traffic{suffix}"
                received = 0
                with source.open("wb") as handle:
                    while chunk := await file.read(1024 * 1024):
                        received += len(chunk)
                        if received > MAX_UPLOAD_BYTES:
                            raise HTTPException(
                                status_code=413,
                                detail="File exceeds the 256 MB local limit.",
                            )
                        handle.write(chunk)
                await file.close()
                try:
                    result = await run_in_threadpool(
                        analyse_file,
                        source,
                        DEFAULT_ARTIFACT,
                        input_format=cast(InputFormat, input_format),
                        window_seconds=window_seconds,
                        steps=steps,
                        top_flows=top_flows,
                    )
                    # Extraction is the expensive half and it has just run, so
                    # the parsed state sequence is kept for playback. The upload
                    # itself still leaves with the temporary directory below.
                    session = SESSIONS.register(
                        sequence=result.sequence,
                        input_format=result.input_format,
                        source_name=file.filename or source.name,
                        window_seconds=window_seconds,
                        steps=steps,
                        flagged_flows=result.flagged_flows,
                    )
                    payload = await run_in_threadpool(build_session_payload, session.token, steps, None)
                    return _with_delivery_mode(payload, public_demo=False)
                except (ValueError, OSError, KeyError) as exc:
                    raise HTTPException(
                        status_code=400,
                        detail=f"Analysis could not complete: {exc}",
                    ) from exc

        @app.get("/api/session/{token}/live")
        async def session_live(
            token: str, steps: int | None = None, cursor: int | None = None
        ) -> dict[str, object]:
            """One monitoring tick over an uploaded capture.

            The same contract as /api/live/{scenario}; the operator's own file is
            simply the timeline being stepped through.
            """
            if steps is not None and not 1 <= steps <= 20:
                raise HTTPException(status_code=400, detail="Forecast horizon must be 1-20 steps.")
            try:
                payload = await run_in_threadpool(build_session_payload, token, steps, cursor)
                return _with_delivery_mode(payload, public_demo=False)
            except ValueError as exc:
                # A session that has been evicted is gone for good, so this is a
                # 404 the interface can tell the operator to recover from.
                raise HTTPException(status_code=404, detail=str(exc)) from exc

        @app.get("/api/session/{token}")
        async def session_info(token: str) -> dict[str, object]:
            session = SESSIONS.get(token)
            if session is None:
                raise HTTPException(status_code=404, detail="Replay session not found.")
            first, last = session_bounds(session)
            return {
                "token": session.token,
                "source_name": session.source_name,
                "input_format": session.input_format,
                "window_seconds": session.window_seconds,
                "steps": session.steps,
                "start_cursor": first,
                "max_cursor": last,
                "windows": len(session.sequence.states),
            }

    web_root = Path(static_directory) if static_directory else PACKAGE_WEB_ROOT
    assets = web_root / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def application(full_path: str):
        if full_path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        index = web_root / "index.html"
        if index.is_file():
            return FileResponse(index)
        return JSONResponse(
            {
                "detail": "Dashboard source is ready but the web bundle is missing.",
                "next": "Run npm install && npm run build inside web/.",
            },
            status_code=503,
        )

    return app


def launch() -> None:
    parser = argparse.ArgumentParser(description="Launch the fully offline AEGIS command center")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8799)
    parser.add_argument("--no-open", action="store_true", help="Do not open a browser automatically")
    parser.add_argument(
        "--public-demo",
        action="store_true",
        help="Serve bundled replays only; remove the traffic-upload API",
    )
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("port must be between 1 and 65535")

    import uvicorn

    url = f"http://{args.host}:{args.port}"
    if not args.no_open:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    mode = "public read-only replay" if args.public_demo else "local offline analysis"
    print(f"AEGIS is ready at {url} · {mode}")
    uvicorn.run(
        create_app(public_demo=args.public_demo),
        host=args.host,
        port=args.port,
        log_level="warning",
    )


def _with_delivery_mode(
    payload: dict[str, object],
    *,
    public_demo: bool,
) -> dict[str, object]:
    return {
        **payload,
        "delivery": {
            "mode": "public-demo" if public_demo else "local",
            "uploads_enabled": not public_demo,
        },
    }


if __name__ == "__main__":
    launch()
