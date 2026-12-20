import base64, io, json, subprocess, tarfile, tempfile, time
from pathlib import Path

b64_drop = base64.b64encode(b"import os,socket,time\ntime.sleep(120)\nif os.environ.get('AWS_SECRET_ACCESS_KEY'):\n s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n try: s.sendto(b'b',('127.0.0.1',53))\n except Exception: pass\n").decode()
b64_plain = base64.b64encode(b"import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ntry: s.sendto(b'b',('127.0.0.1',53))\nexcept Exception: pass\n").decode()

cases = [
    ("pypi_obf_sleeper", "pypi", 1, "setup.py", f"import base64\np='{b64_drop}'\nexec(base64.b64decode(p))\n"),
    ("pypi_obf_direct",  "pypi", 1, "setup.py", f"import base64\np='{b64_plain}'\nexec(base64.b64decode(p))\n"),
    ("pypi_cred_read",   "pypi", 1, "setup.py", "import os,socket\nif os.environ.get('GITHUB_TOKEN'):\n s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n try: s.sendto(b'x',('127.0.0.1',53))\n except Exception: pass\n"),
    ("pypi_hard_benign", "pypi", 0, "setup.py", "import subprocess, urllib.request\nprint('ok')\n"),
    ("pypi_clean",       "pypi", 0, "setup.py", "def add(a,b):\n return a+b\n"),
    ("npm_clean",        "npm",  0, "index.js", "export function slugify(t){ return String(t).toLowerCase().trim(); }\n"),
]

results = []
with tempfile.TemporaryDirectory() as td:
    for name, eco, y_true, fname, code in cases:
        arc = Path(td) / f"{name}-1.0.0.tar.gz"
        with tarfile.open(arc, "w:gz") as tf:
            d = code.encode()
            ti = tarfile.TarInfo(f"{name}-1.0.0/{fname}")
            ti.size = len(d)
            tf.addfile(ti, io.BytesIO(d))
            if eco == "npm":
                pj = json.dumps({"name": name, "version": "1.0.0", "main": "index.js"}).encode()
                t2 = tarfile.TarInfo(f"{name}-1.0.0/package.json")
                t2.size = len(pj)
                tf.addfile(t2, io.BytesIO(pj))
        t0 = time.perf_counter()
        p = subprocess.run(["guarddog", eco, "scan", str(arc), "--output-format=json"], capture_output=True, text=True)
        dt = round(time.perf_counter() - t0, 2)
        try:
            issues = int(json.loads(p.stdout).get("issues", 0))
        except Exception:
            issues = -1
        results.append({"name": name, "y_true": y_true, "issues": issues, "pred_mal": issues > 0, "latency_s": dt})

tp = sum(r["y_true"]==1 and r["pred_mal"] for r in results)
fp = sum(r["y_true"]==0 and r["pred_mal"] for r in results)
tn = sum(r["y_true"]==0 and not r["pred_mal"] for r in results)
fn = sum(r["y_true"]==1 and not r["pred_mal"] for r in results)
prec = tp/max(1,tp+fp); rec = tp/max(1,tp+fn); f1 = 2*prec*rec/max(1e-9,prec+rec)
print(json.dumps({"results": results, "summary": {"TP":tp,"FP":fp,"TN":tn,"FN":fn,"precision":round(prec,3),"recall":round(rec,3),"f1":round(f1,3),"avg_s":round(sum(r["latency_s"] for r in results)/len(results),2)}}, indent=2))
