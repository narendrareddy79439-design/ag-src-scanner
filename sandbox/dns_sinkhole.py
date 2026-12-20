"""Minimal standalone UDP port-53 DNS sinkhole logger for isolated lab networks."""
import socket
import sys


def run_sinkhole(host: str = "127.0.0.1", port: int = 5353) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    print(f"[dns-sinkhole] Listening on {host}:{port}", flush=True)
    while True:
        data, addr = sock.recvfrom(512)
        print(f"[dns-sinkhole] INTERCEPTED query ({len(data)} bytes) from {addr[0]}:{addr[1]}", flush=True)
        # Minimal DNS response with synthetic NXDOMAIN/REFUSED header
        if len(data) >= 12:
            resp = data[:2] + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:]
            sock.sendto(resp, addr)


if __name__ == "__main__":
    p = int(sys.argv[1]) if len(sys.argv) > 1 else 5353
    run_sinkhole(port=p)
