# -*- coding: utf-8 -*-
"""
SecureStego Studio v3.2 — Local Desktop WebApp Backend & Launcher
"""

from __future__ import annotations

import base64
import hmac
import io
import mimetypes
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
import webbrowser
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from stego_core import (
    CryptoEngine,
    FastStegoEngine,
    RateLimiter,
    SecureMemory,
    inspect_zip_bytes,
    pack_files_to_zip,
)

# ---------------------------------------------------------------------------
# Resource Path Helper (supports PyInstaller --onefile)
# ---------------------------------------------------------------------------

def resource_path(relative: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative


WEB_DIR = resource_path("web")
APP_TOKEN = secrets.token_urlsafe(24)

# ---------------------------------------------------------------------------
# In-memory Job & Result Stores (no unencrypted temp files on disk)
# ---------------------------------------------------------------------------

JOBS: Dict[str, Dict[str, Any]] = {}
RESULTS: Dict[str, Dict[str, Any]] = {}
STORE_LOCK = threading.Lock()
RATE_LIMITER = RateLimiter(max_attempts=5, lock_seconds=60)
SERVER_INSTANCE: Optional[uvicorn.Server] = None


def _prune_old_entries(max_age_sec: int = 1800) -> None:
    now = time.time()
    with STORE_LOCK:
        expired_jobs = [k for k, v in JOBS.items() if now - v.get("created_at", now) > max_age_sec]
        for k in expired_jobs:
            JOBS.pop(k, None)
        expired_res = [k for k, v in RESULTS.items() if now - v.get("created_at", now) > max_age_sec]
        for k in expired_res:
            RESULTS.pop(k, None)


def _verify_token(header_token: Optional[str], query_token: Optional[str] = None) -> None:
    provided = header_token or query_token or ""
    if not provided or not hmac.compare_digest(provided, APP_TOKEN):
        raise HTTPException(status_code=403, detail="دسترسی غیرمجاز.")


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------

app = FastAPI(title="SecureStego Studio", docs_url=None, redoc_url=None)

if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/", response_class=HTMLResponse)
async def index(token: Optional[str] = Query(default=None)):
    # Serve index.html; token is embedded or passed via URL
    index_file = WEB_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="UI files not found.")
    return FileResponse(str(index_file))


@app.get("/api/health")
async def health(x_app_token: Optional[str] = Header(default=None)):
    _verify_token(x_app_token)
    return {"status": "ok", "rate_limit": RATE_LIMITER.status()}


@app.post("/api/inspect-image")
async def inspect_image(
    image: UploadFile = File(...),
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token)
    raw = await image.read()
    if not raw:
        raise HTTPException(status_code=400, detail="فایل تصویر خالی است.")
    try:
        info = FastStegoEngine.inspect_image_bytes(raw)
        info["filename"] = image.filename or "image.png"
        info["file_size"] = len(raw)
        return info
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"تصویر نامعتبر است: {e}")


@app.post("/api/embed")
async def start_embed(
    carrier: UploadFile = File(...),
    password: str = Form(...),
    mode: str = Form(...),  # "text" | "files"
    text_content: str = Form(default=""),
    layers: str = Form(default="AES256,CHACHA20"),
    files: List[UploadFile] = File(default=[]),
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token)
    _prune_old_entries()

    if not password:
        raise HTTPException(status_code=400, detail="وارد کردن رمز عبور الزامی است.")

    layer_pool = [x.strip() for x in layers.split(",") if x.strip()]
    if not layer_pool:
        raise HTTPException(status_code=400, detail="حداقل یک الگوریتم رمزنگاری انتخاب کنید.")

    carrier_bytes = await carrier.read()
    if not carrier_bytes:
        raise HTTPException(status_code=400, detail="تصویر پایه انتخاب نشده است.")

    carrier_name = carrier.filename or "image.png"
    carrier_stem = Path(carrier_name).stem or "stego"

    if mode == "text":
        if not text_content.strip():
            raise HTTPException(status_code=400, detail="متن محرمانه خالی است.")
        raw_data = text_content.encode("utf-8")
        data_type = "text"
        ext = ".txt"
    elif mode == "files":
        valid_files: List[tuple[str, bytes]] = []
        for f in files:
            content = await f.read()
            if content:
                valid_files.append((f.filename or "file.bin", content))
        if not valid_files:
            raise HTTPException(status_code=400, detail="حداقل یک فایل برای پنهان‌سازی انتخاب کنید.")
        if len(valid_files) == 1:
            fname, raw_data = valid_files[0]
            data_type = "file"
            ext = Path(fname).suffix or ".bin"
        else:
            raw_data = pack_files_to_zip(valid_files)
            data_type = "file"
            ext = ".zip"
    else:
        raise HTTPException(status_code=400, detail="نوع داده نامعتبر است.")

    job_id = uuid.uuid4().hex
    with STORE_LOCK:
        JOBS[job_id] = {
            "status": "running",
            "progress": 0,
            "message": "در حال آماده‌سازی...",
            "error": None,
            "result": None,
            "created_at": time.time(),
        }

    def worker() -> None:
        pw_buf = bytearray(password.encode("utf-8"))
        try:
            def crypto_cb(pct: int, msg: str) -> None:
                with STORE_LOCK:
                    JOBS[job_id]["progress"] = int(pct * 0.45)
                    JOBS[job_id]["message"] = msg

            encrypted_payload = CryptoEngine.encrypt(
                raw_data, data_type, ext, bytes(pw_buf), layer_pool, progress_cb=crypto_cb
            )

            def stego_cb(pct: int, msg: str) -> None:
                with STORE_LOCK:
                    JOBS[job_id]["progress"] = 45 + int(pct * 0.55)
                    JOBS[job_id]["message"] = msg

            stego_png = FastStegoEngine.embed_bytes(
                carrier_bytes, encrypted_payload, bytes(pw_buf), progress_cb=stego_cb
            )

            result_id = uuid.uuid4().hex
            out_filename = f"{carrier_stem}_secure.png"
            with STORE_LOCK:
                RESULTS[result_id] = {
                    "bytes": stego_png,
                    "filename": out_filename,
                    "mime": "image/png",
                    "created_at": time.time(),
                }
                JOBS[job_id]["status"] = "done"
                JOBS[job_id]["progress"] = 100
                JOBS[job_id]["message"] = "عملیات پنهان‌سازی با موفقیت کامل شد!"
                JOBS[job_id]["result"] = {
                    "result_id": result_id,
                    "filename": out_filename,
                    "output_size": len(stego_png),
                    "payload_size": len(raw_data),
                    "layers_used": len(layer_pool),
                }
        except Exception as e:
            with STORE_LOCK:
                JOBS[job_id]["status"] = "error"
                JOBS[job_id]["error"] = str(e)
                JOBS[job_id]["message"] = str(e)
        finally:
            SecureMemory.wipe(pw_buf)

    threading.Thread(target=worker, daemon=True).start()
    return {"job_id": job_id}


@app.post("/api/extract")
async def start_extract(
    image: UploadFile = File(...),
    password: str = Form(...),
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token)
    _prune_old_entries()

    try:
        RATE_LIMITER.check()
    except ValueError as e:
        raise HTTPException(status_code=429, detail=str(e))

    if not password:
        raise HTTPException(status_code=400, detail="رمز عبور را وارد کنید.")

    image_bytes = await image.read()
    if not image_bytes:
        raise HTTPException(status_code=400, detail="تصویر انتخاب نشده است.")

    job_id = uuid.uuid4().hex
    with STORE_LOCK:
        JOBS[job_id] = {
            "status": "running",
            "progress": 0,
            "message": "در حال آماده‌سازی استخراج...",
            "error": None,
            "result": None,
            "created_at": time.time(),
        }

    def worker() -> None:
        pw_buf = bytearray(password.encode("utf-8"))
        try:
            def stego_cb(pct: int, msg: str) -> None:
                with STORE_LOCK:
                    JOBS[job_id]["progress"] = int(pct * 0.50)
                    JOBS[job_id]["message"] = msg

            encrypted_payload = FastStegoEngine.extract_bytes(
                image_bytes, bytes(pw_buf), progress_cb=stego_cb
            )

            def crypto_cb(pct: int, msg: str) -> None:
                with STORE_LOCK:
                    JOBS[job_id]["progress"] = 50 + int(pct * 0.50)
                    JOBS[job_id]["message"] = msg

            raw_data, dtype, ext = CryptoEngine.decrypt(
                encrypted_payload, bytes(pw_buf), progress_cb=crypto_cb
            )
            RATE_LIMITER.success()

            result_id = uuid.uuid4().hex
            ext_clean = ext if ext.startswith(".") else (f".{ext}" if ext else "")
            out_filename = f"extracted{ext_clean or '.bin'}"
            mime, _ = mimetypes.guess_type(out_filename)
            mime = mime or "application/octet-stream"

            preview_text: Optional[str] = None
            preview_image_b64: Optional[str] = None
            zip_entries: Optional[List[Dict[str, Any]]] = None

            if dtype == "text":
                preview_text = raw_data.decode("utf-8", errors="replace")
                out_filename = "secret_message.txt"
                mime = "text/plain; charset=utf-8"
            elif ext_clean.lower() in {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp"}:
                preview_image_b64 = f"data:{mime};base64,{base64.b64encode(raw_data).decode('ascii')}"
            elif ext_clean.lower() == ".zip":
                try:
                    zip_entries = inspect_zip_bytes(raw_data)
                except Exception:
                    zip_entries = None

            with STORE_LOCK:
                RESULTS[result_id] = {
                    "bytes": raw_data,
                    "filename": out_filename,
                    "mime": mime,
                    "created_at": time.time(),
                }
                JOBS[job_id]["status"] = "done"
                JOBS[job_id]["progress"] = 100
                JOBS[job_id]["message"] = "اطلاعات با موفقیت رمزگشایی و استخراج شد!"
                JOBS[job_id]["result"] = {
                    "result_id": result_id,
                    "data_type": dtype,
                    "ext": ext_clean,
                    "filename": out_filename,
                    "size": len(raw_data),
                    "preview_text": preview_text,
                    "preview_image": preview_image_b64,
                    "zip_entries": zip_entries,
                    "rate_limit": RATE_LIMITER.status(),
                }
        except Exception as e:
            RATE_LIMITER.fail()
            with STORE_LOCK:
                JOBS[job_id]["status"] = "error"
                JOBS[job_id]["error"] = str(e)
                JOBS[job_id]["message"] = str(e)
                JOBS[job_id]["result"] = {"rate_limit": RATE_LIMITER.status()}
        finally:
            SecureMemory.wipe(pw_buf)

    threading.Thread(target=worker, daemon=True).start()
    return {"job_id": job_id}


@app.get("/api/progress/{job_id}")
async def job_progress(
    job_id: str,
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token)
    with STORE_LOCK:
        job = JOBS.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")
        return {
            "status": job["status"],
            "progress": job["progress"],
            "message": job["message"],
            "error": job["error"],
            "result": job["result"],
        }


@app.get("/api/download/{result_id}")
async def download_result(
    result_id: str,
    token: Optional[str] = Query(default=None),
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token, token)
    with STORE_LOCK:
        item = RESULTS.get(result_id)
        if not item:
            raise HTTPException(status_code=404, detail="فایل منقضی شده یا یافت نشد.")
        data = item["bytes"]
        filename = item["filename"]
        mime = item["mime"]

    ascii_fallback = filename.encode("ascii", errors="ignore").decode("ascii").strip()
    if not ascii_fallback or ascii_fallback.startswith("."):
        ext = Path(filename).suffix or ".bin"
        ascii_fallback = f"secure_output{ext}"
    encoded_name = urllib.parse.quote(filename, safe="")
    headers = {
        "Content-Disposition": f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded_name}',
        "Cache-Control": "no-store",
    }
    return Response(content=data, media_type=mime, headers=headers)


@app.post("/api/shutdown")
async def shutdown(
    token: Optional[str] = Query(default=None),
    x_app_token: Optional[str] = Header(default=None),
):
    _verify_token(x_app_token, token)
    if SERVER_INSTANCE is not None:
        SERVER_INSTANCE.should_exit = True
    return {"status": "shutting_down"}


# ---------------------------------------------------------------------------
# Desktop App Window Launcher
# ---------------------------------------------------------------------------

def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_chromium_app_browser() -> Optional[str]:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    for name in ("msedge", "chrome", "google-chrome", "chromium"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _launch_ui(url: str) -> None:
    time.sleep(0.6)
    browser = _find_chromium_app_browser()
    if browser:
        try:
            subprocess.Popen(
                [
                    browser,
                    f"--app={url}",
                    "--window-size=1160,820",
                    "--disable-extensions",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return
        except Exception:
            pass
    webbrowser.open(url)


def main() -> None:
    global SERVER_INSTANCE
    # PyInstaller --noconsole sets stdout/stderr to None on Windows, which
    # breaks uvicorn's logging formatter (isatty check). Redirect to devnull.
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")

    headless = "--headless" in sys.argv
    port = _find_free_port()
    url = f"http://127.0.0.1:{port}/?token={APP_TOKEN}"

    if not headless:
        threading.Thread(target=_launch_ui, args=(url,), daemon=True).start()
    else:
        print(f"HEADLESS_URL={url}", flush=True)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_config=None,
        access_log=False,
    )
    SERVER_INSTANCE = uvicorn.Server(config)
    SERVER_INSTANCE.run()


if __name__ == "__main__":
    main()
