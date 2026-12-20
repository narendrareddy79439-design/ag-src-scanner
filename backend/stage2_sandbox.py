import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Tuple

from .config import Thresholds


def docker_available() -> bool:
    return shutil.which("docker") is not None


def _parse_strace_log(log_text: str) -> Tuple[list, int, int]:
    caps = set()
    s_dns = 0
    if "connect(" in log_text or "sendto(" in log_text:
        caps.add("NET_EGRESS")
    if "execve(" in log_text:
        caps.add("PROC_EXEC")
    if ".ssh" in log_text or ".aws" in log_text or ".npmrc" in log_text:
        caps.add("CRED_PATH")
    if "AWS_SECRET" in log_text or "NPM_TOKEN" in log_text or "GITHUB_TOKEN" in log_text:
        caps.add("ENV_READ")
    if "sinkhole" in log_text.lower() or "port=53" in log_text or "htons(53)" in log_text:
        s_dns = 1
    r_chain = 1 if ("NET_EGRESS" in caps and ("CRED_PATH" in caps or "ENV_READ" in caps)) else 0
    return sorted(caps), s_dns, r_chain


def run_docker_dual_probe(
    code: str,
    ecosystem: str,
    cfg: Thresholds,
    image: str = "ag-src-sandbox:latest",
) -> Dict[str, object]:
    if not docker_available():
        return {"mode": "unavailable", "note": "Docker not installed on host."}

    filename = "pkg_test.py" if ecosystem == "pypi" else "pkg_test.js"
    cmd_exec = ["python3", f"/work/{filename}"] if ecosystem == "pypi" else ["node", f"/work/{filename}"]

    def _run_one(canary: bool, time_warp: bool) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o755)
            fp = Path(tmp, filename)
            fp.write_text(code, encoding="utf-8")
            os.chmod(fp, 0o644)

            env_flags = []
            if canary:
                env_flags += [
                    "-e", "AWS_SECRET_ACCESS_KEY=CANARY_FAKE_KEY_AGSRC",
                    "-e", "NPM_TOKEN=CANARY_FAKE_NPM_TOKEN",
                    "-e", "GITHUB_TOKEN=CANARY_FAKE_GH_TOKEN",
                ]
            if time_warp:
                env_flags += [
                    "-e", "AGSRC_TIME_WARP=1",
                    "-e", "NODE_OPTIONS=--require /opt/time_warp.js",
                ]
            docker_cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                "--pids-limit=64",
                "--read-only",
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m",
                "--memory=256m",
                "--cpus=0.5",
                "-v", f"{tmp}:/work:ro",
                *env_flags,
                image,
                "strace", "-f", "-e", "trace=execve,openat,connect,sendto",
                *cmd_exec,
            ]
            try:
                proc = subprocess.run(
                    docker_cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=cfg.sandbox_timeout_sec,
                )
                return (proc.stdout + "\n" + proc.stderr)[-4000:]
            except subprocess.TimeoutExpired:
                return "[timeout] Process exceeded sandbox timeout (possible sleep-delay evasion)."

    log_a = _run_one(canary=False, time_warp=False)
    log_b = _run_one(canary=True, time_warp=True)

    caps_a, dns_a, chain_a = _parse_strace_log(log_a)
    caps_b, dns_b, chain_b = _parse_strace_log(log_b)

    fired_only_in_b = (set(caps_b) - set(caps_a)) != set() or (dns_b > dns_a) or (chain_b > chain_a)
    return {
        "mode": "docker_live",
        "c_dyn": caps_b,
        "s_dns": dns_b,
        "r_chain": chain_b,
        "fired_only_in_run_b": fired_only_in_b,
        "log_run_a": log_a[-1200:],
        "log_run_b": log_b[-1200:],
    }
