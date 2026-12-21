# AG-SRC + CE-TWP Production Scanner (v2.0)

Real-world supply chain security scanner for **PyPI** and **npm** packages featuring:
- **Stage 1 (`AG-SRC`):** Python `ast` + hardened `package.json`/JS scanner (fixed case-sensitive `Function` detection) emitting `AG-SRC/v1.0` JSON risk contracts.
- **Stage 2 (`CE-TWP`):** Hardened ephemeral Docker sandbox (`--network=none`, `--cap-drop=ALL`, `--read-only`, `--pids-limit=64`) with **Python `time_warp.py` + Node.js `time_warp.js`** hooks, decoy canary secrets, and `strace` syscall tracing.
- **SQLite Audit Log:** Every scan is persisted in `ag_src_history.db` with CSV export (`/api/history/export.csv`).
- **CI/CD CLI & GitHub Action:** `agsrc_cli.py` exits `1` on `MALICIOUS` to block unsafe PRs automatically (`.github/workflows/agsrc-scan.yml`).

## Authors
Narendra Reddy B S (1st Author) · R Anupama (2nd Author) · Project Guide: Dr. Rashmi K A  
Dept. of CSE, SJC Institute of Technology, Chikkaballapur, Karnataka

## Quick Start (Ubuntu WSL / Linux)
```bash
pip install fastapi "uvicorn[standard]" pydantic python-multipart
sudo service docker start
sudo docker build -t ag-src-sandbox:latest ./sandbox
python3 -m unittest discover -s tests -v
sudo uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

## CLI Usage (Local or CI/CD)
```bash
python3 agsrc_cli.py sample_corpus/benign/slugify.js --eco npm
sudo python3 agsrc_cli.py sample_corpus/malicious/obfuscated_dropper.py --eco pypi --docker --save
```
