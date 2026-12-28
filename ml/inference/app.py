"""Internal HTTP inference service for Model v3 (FastAPI with stdlib HTTP fallback)."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ml.inference.predictor import DEFAULT_MODEL_DIR, FrozenModelV3Predictor

MODEL_DIR = Path(os.getenv("ASG_ML_MODEL_DIR", str(DEFAULT_MODEL_DIR)))
EXPECTED_FREEZE_SHA = os.getenv("ASG_ML_EXPECTED_FREEZE_SHA256") or None
_PREDICTOR: FrozenModelV3Predictor | None = None


def get_predictor() -> FrozenModelV3Predictor:
    global _PREDICTOR
    if _PREDICTOR is None:
        _PREDICTOR = FrozenModelV3Predictor(MODEL_DIR, expected_freeze_sha256=EXPECTED_FREEZE_SHA)
    return _PREDICTOR


def health_payload() -> dict:
    p = get_predictor()
    return {
        "status": "ok",
        "model_version": "p3-benign-run-v3",
        "feature_schema": "behavioral-v1",
        "freeze_sha256": p.freeze_sha256,
    }


try:
    from fastapi import FastAPI, HTTPException, Request

    app = FastAPI(title="ASG ML Inference Service (v3)", docs_url=None, redoc_url=None)

    @app.on_event("startup")
    def _startup() -> None:
        get_predictor()

    @app.get("/health")
    def health() -> dict:
        return health_payload()

    @app.post("/predict")
    async def predict(request: Request) -> dict:
        try:
            body = await request.json()
        except Exception as exc:
            raise HTTPException(status_code=400, detail="invalid_json") from exc
        if not isinstance(body, dict):
            raise HTTPException(status_code=400, detail="payload_must_be_object")
        return get_predictor().predict(body)

except ImportError:
    app = None


class _StdlibHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send_json(self, code: int, data: dict) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        if self.path == "/health":
            self._send_json(200, health_payload())
        else:
            self._send_json(404, {"detail": "not_found"})

    def do_POST(self) -> None:
        if self.path != "/predict":
            self._send_json(404, {"detail": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                self._send_json(400, {"detail": "invalid_content_length"})
                return
            body = json.loads(self.rfile.read(length))
        except Exception:
            self._send_json(400, {"detail": "invalid_json"})
            return
        if not isinstance(body, dict):
            self._send_json(400, {"detail": "payload_must_be_object"})
            return
        self._send_json(200, get_predictor().predict(body))


def serve_stdlib(host: str = "127.0.0.1", port: int = 8090) -> ThreadingHTTPServer:
    get_predictor()
    return ThreadingHTTPServer((host, port), _StdlibHandler)


if __name__ == "__main__":
    host = os.getenv("ASG_ML_HOST", "0.0.0.0")
    port = int(os.getenv("ASG_ML_PORT", "8090"))
    if app is not None:
        import uvicorn

        uvicorn.run(app, host=host, port=port, access_log=False)
    else:
        server = serve_stdlib(host, port)
        server.serve_forever()
