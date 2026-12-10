from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

import uvicorn
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

ENGINE_ROOT = Path(__file__).resolve().parent
if str(ENGINE_ROOT) not in sys.path:
    sys.path.insert(0, str(ENGINE_ROOT))

from config import load_config
from main import create_app

engine_app = None


def mount_dashboard_on_app(app_instance, static_dir: Path) -> None:
    if not static_dir.exists():
        return
    assets_dir = static_dir / "assets"
    if assets_dir.exists():
        app_instance.mount("/assets", StaticFiles(directory=str(assets_dir)), name="dashboard_assets")

    index_file = static_dir / "index.html"

    @app_instance.get("/", include_in_schema=False)
    async def serve_root():
        return FileResponse(str(index_file))

    @app_instance.get("/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str):
        candidate = static_dir / full_path
        if candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(index_file))


async def serve_dual_ports() -> None:
    cfg = load_config()
    app_instance = create_app(cfg)
    engine_port = int(os.getenv("ENGINE_PORT", str(cfg.port)))
    dashboard_port = int(os.getenv("DASHBOARD_PORT", "3001"))
    static_dir = Path(
        os.getenv("DASHBOARD_STATIC_DIR", str(ENGINE_ROOT / "static_dashboard"))
    )
    if not static_dir.exists():
        fallback = ENGINE_ROOT.parent / "dashboard" / "dist"
        if fallback.exists():
            static_dir = fallback

    mount_dashboard_on_app(app_instance, static_dir)

    cfg_api = uvicorn.Config(app_instance, host="0.0.0.0", port=engine_port, log_level="info")
    server_api = uvicorn.Server(cfg_api)

    if dashboard_port and dashboard_port != engine_port:
        cfg_ui = uvicorn.Config(app_instance, host="0.0.0.0", port=dashboard_port, log_level="warning")
        server_ui = uvicorn.Server(cfg_ui)
        cfg_ui.lifespan = "off"
        await asyncio.gather(server_api.serve(), server_ui.serve())
    else:
        await server_api.serve()


if __name__ == "__main__":
    asyncio.run(serve_dual_ports())
