FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    strace nodejs \
    && rm -rf /var/lib/apt/lists/*

COPY time_warp.py /usr/local/lib/python3.11/site-packages/sitecustomize.py
COPY time_warp.js /opt/time_warp.js

RUN useradd -m -u 1000 sandboxuser \
    && mkdir -p /home/sandboxuser/.ssh /opt/canary \
    && echo "CANARY-SSH-KEY-NOT-REAL" > /home/sandboxuser/.ssh/id_rsa \
    && chown -R sandboxuser:sandboxuser /home/sandboxuser/.ssh

USER sandboxuser
WORKDIR /work
