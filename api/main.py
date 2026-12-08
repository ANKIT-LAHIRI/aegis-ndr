"""
api/main.py — a small FastAPI service around the Aegis pipeline.

Endpoints:
  GET  /          the dashboard (api/static/index.html): upload a pcap in
                  the browser and see the flows table and counts
  GET  /health    is the service up, and is a trained model loaded?
  POST /analyze   upload a .pcap; get every flow with the rule result,
                  the model's prediction, and the alerts, as JSON

The upload goes through exactly the same code as the offline scripts:
flows.extract_flows() -> baseline.classify() + the model saved by
train_and_save.py. Nothing is reimplemented for the API.

The model is loaded once, when the service starts, from the path in the
AEGIS_MODEL environment variable (default models/flow_model.joblib). If
that file does not exist the service still runs on the rules alone and
/health says so, rather than refusing to start.

Run it (from the repo root):
    python train_and_save.py               # once, writes models/flow_model.joblib
    uvicorn api.main:app --reload
    curl -F "file=@capture.pcap" http://127.0.0.1:8000/analyze
Dashboard: http://127.0.0.1:8000/   Interactive docs: http://127.0.0.1:8000/docs
"""

import os
import tempfile
from contextlib import asynccontextmanager

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

import flows
from api.detector import analyze_rows
from train_and_save import DEFAULT_MODEL_PATH, load_bundle

# Bigger uploads are refused: rdpcap() loads the whole capture into memory.
MAX_UPLOAD_BYTES = 50 * 1024 * 1024
CHUNK = 1024 * 1024

# The dashboard files, found relative to this file so the service works
# no matter which folder uvicorn is started from.
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")


def model_path():
    return os.environ.get("AEGIS_MODEL", DEFAULT_MODEL_PATH)


@asynccontextmanager
async def lifespan(app):
    app.state.bundle = load_bundle(model_path())
    yield


app = FastAPI(title="Aegis-NDR", version="0.1.0", lifespan=lifespan)

# /static/app.js and anything else in api/static/ is served as plain files.
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


def model_info(bundle):
    if bundle is None:
        return None
    return {key: bundle[key] for key in ("features", "classes", "trained_on", "rows")}


@app.get("/health")
def health():
    bundle = app.state.bundle
    return {
        "status": "ok",
        "model_loaded": bundle is not None,
        "model_path": model_path(),
        "model": model_info(bundle),
    }


def save_upload(upload, folder):
    """Copy the upload to a temp file in chunks, refusing anything over
    MAX_UPLOAD_BYTES without reading the rest. Returns the file path."""
    path = os.path.join(folder, "upload.pcap")
    size = 0
    with open(path, "wb") as out:
        while chunk := upload.file.read(CHUNK):
            size += len(chunk)
            if size > MAX_UPLOAD_BYTES:
                raise HTTPException(413, f"capture is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB")
            out.write(chunk)
    if size == 0:
        raise HTTPException(400, "uploaded file is empty")
    return path


# A plain "def" (not "async def"): flow extraction is slow, CPU-bound work,
# and FastAPI runs plain functions in a worker thread so one big upload
# does not freeze every other request.
@app.post("/analyze")
def analyze(file: UploadFile = File(...)):
    with tempfile.TemporaryDirectory() as folder:
        path = save_upload(file, folder)
        try:
            rows = flows.extract_flows(path, label="unknown")
        except Exception as error:   # scapy raises several types for bad input
            raise HTTPException(400, f"could not read this file as a pcap: {error}")

    bundle = app.state.bundle
    flow_rows, alerts, summary = analyze_rows(rows, bundle)
    for row in flow_rows:
        row.pop("label")   # always "unknown" here; the predictions are what matter

    return {
        "filename": file.filename,
        "model": model_info(bundle),
        "summary": summary,
        "alerts": alerts,
        "flows": flow_rows,
    }
