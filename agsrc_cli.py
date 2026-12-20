"""AG-SRC + CE-TWP CLI for Developers and CI/CD Pipelines.

Exit codes:
  0 = FAST-PASS BENIGN or CLEARED BENIGN
  1 = MALICIOUS (blocks CI/CD merge/install)
"""
import argparse
import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path

from backend.config import Thresholds
from backend.scorer import reconcile_verdict
from backend.stage1_ast import scan_stage1
from backend.stage2_sandbox import docker_available, run_docker_dual_probe
from backend.storage import save_scan


def read_archive_code(path: Path) -> str:
    raw = path.read_bytes()
    chunks = []
    name = path.name
    want = lambda m: m.endswith((".py", "package.json", ".js")) and len(chunks) < 30
    if name.endswith((".whl", ".zip")):
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for m in zf.namelist():
                if want(m):
                    chunks.append(zf.read(m).decode("utf-8", errors="ignore"))
    elif name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for m in tf.getmembers():
                if m.isfile() and want(m.name):
                    f = tf.extractfile(m)
                    if f:
                        chunks.append(f.read().decode("utf-8", errors="ignore"))
    else:
        chunks.append(raw.decode("utf-8", errors="ignore"))
    return "\n".join(chunks)


def main() -> int:
    parser = argparse.ArgumentParser(description="AG-SRC + CE-TWP Malicious Package Scanner")
    parser.add_argument("target", help="Path to .py, .js, package.json, .whl, .tgz, .tar.gz, or .zip")
    parser.add_argument("--eco", choices=["pypi", "npm"], default="pypi", help="Package ecosystem")
    parser.add_argument("--docker", action="store_true", help="Run real Stage 2 Docker + CE-TWP dual-run")
    parser.add_argument("--save", action="store_true", help="Save scan report to SQLite history DB")
    args = parser.parse_args()

    target = Path(args.target)
    if not target.exists():
        print(f"ERROR: file not found: {target}", file=sys.stderr)
        return 2

    code = read_archive_code(target)
    cfg = Thresholds()
    contract = scan_stage1(code, args.eco, target.name, cfg)

    if contract["routing"]["escalate_to_sandbox"] and args.docker and docker_available():
        sb = run_docker_dual_probe(code, args.eco, cfg)
        report = reconcile_verdict(
            contract, sb["c_dyn"], sb["s_dns"], sb["r_chain"],
            True, True, sb["fired_only_in_run_b"], cfg,
        )
    else:
        c_dyn = []
        report = reconcile_verdict(contract, c_dyn, 0, 0, False, False, False, cfg)

    if args.save:
        save_scan(report)

    print(json.dumps(report, indent=2))
    verdict = report["stage2_reconciliation"]["verdict"]
    return 1 if verdict == "MALICIOUS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
