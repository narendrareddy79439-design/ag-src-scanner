import io
import tarfile
import time
import zipfile
from pathlib import Path
from typing import List

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from .config import Thresholds
from .scorer import reconcile_verdict
from .stage1_ast import scan_stage1
from .stage2_sandbox import docker_available, run_docker_dual_probe
from .storage import export_csv, init_db, list_scans, save_scan

app = FastAPI(
    title="AG-SRC + CE-TWP Malicious Package Analyzer",
    version="2.0.0",
    description="Production-ready Hybrid AST + Ephemeral Docker Sandbox + CE-TWP API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

FRONTEND_HTML = Path(__file__).resolve().parent.parent / "frontend" / "index.html"
init_db()


class ScanRequest(BaseModel):
    package: str = "sample-pkg"
    ecosystem: str = "pypi"
    code: str
    run_docker: bool = False
    c_dyn: List[str] = []
    s_dns: int = 0
    r_chain: int = 0
    canary_seeded: bool = True
    time_warp: bool = True
    fired_only_in_run_b: bool = False
    tau_H: float = 0.55
    tau_D: float = 0.50
    alpha: float = 0.45
    beta: float = 0.55
    gamma: float = 0.60


@app.get("/")
def serve_ui():
    return FileResponse(FRONTEND_HTML)


@app.get("/api/health")
def health():
    return {
        "status": "ok",
        "version": "2.0.0",
        "docker_available": docker_available(),
        "sqlite_ready": True,
        "schema": "AG-SRC/v1.0",
    }


@app.get("/api/history")
def api_history(limit: int = 50):
    return {"scans": list_scans(limit=min(500, max(1, limit)))}


@app.get("/api/history/export.csv")
def api_history_csv(limit: int = 500):
    return PlainTextResponse(
        export_csv(limit=min(500, max(1, limit))),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=ag_src_history.csv"},
    )


@app.post("/api/scan")
def api_scan(req: ScanRequest):
    t0 = time.perf_counter()
    cfg = Thresholds(
        tau_H=req.tau_H, tau_D=req.tau_D, alpha=req.alpha, beta=req.beta, gamma=req.gamma
    )
    contract = scan_stage1(req.code, req.ecosystem, req.package, cfg)

    sandbox_trace = None
    if contract["routing"]["escalate_to_sandbox"] and req.run_docker and docker_available():
        sb = run_docker_dual_probe(req.code, req.ecosystem, cfg)
        sandbox_trace = sb
        c_dyn, s_dns, r_chain = sb["c_dyn"], sb["s_dns"], sb["r_chain"]
        fired_only_b = sb["fired_only_in_run_b"]
        canary, warp = True, True
    else:
        c_dyn, s_dns, r_chain = req.c_dyn, req.s_dns, req.r_chain
        fired_only_b = req.fired_only_in_run_b
        canary, warp = req.canary_seeded, req.time_warp

    result = reconcile_verdict(
        contract, c_dyn, s_dns, r_chain, canary, warp, fired_only_b, cfg
    )
    result["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    if sandbox_trace:
        result["sandbox_trace"] = sandbox_trace
    result["scan_id"] = save_scan(result)
    return result


@app.post("/api/scan-archive")
async def api_scan_archive(
    file: UploadFile = File(...),
    ecosystem: str = Form("pypi"),
    run_docker: bool = Form(False),
):
    t0 = time.perf_counter()
    raw = await file.read()
    collected_code: List[str] = []
    name = file.filename or "uploaded_pkg"

    def _wanted(member: str) -> bool:
        return member.endswith((".py", "package.json", ".js")) and len(collected_code) < 30

    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for m in zf.namelist():
                if _wanted(m):
                    collected_code.append(zf.read(m).decode("utf-8", errors="ignore"))
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for m in tf.getmembers():
                if m.isfile() and _wanted(m.name):
                    f = tf.extractfile(m)
                    if f:
                        collected_code.append(f.read().decode("utf-8", errors="ignore"))
    else:
        collected_code.append(raw.decode("utf-8", errors="ignore"))

    combined = "\n".join(collected_code)
    cfg = Thresholds()
    contract = scan_stage1(combined, ecosystem, name, cfg)

    sandbox_trace = None
    if contract["routing"]["escalate_to_sandbox"] and run_docker and docker_available():
        sb = run_docker_dual_probe(combined, ecosystem, cfg)
        sandbox_trace = sb
        res = reconcile_verdict(
            contract, sb["c_dyn"], sb["s_dns"], sb["r_chain"],
            True, True, sb["fired_only_in_run_b"], cfg,
        )
    else:
        res = reconcile_verdict(contract, [], 0, 0, False, False, False, cfg)

    res["latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
    if sandbox_trace:
        res["sandbox_trace"] = sandbox_trace
    res["scan_id"] = save_scan(res)
    return res
