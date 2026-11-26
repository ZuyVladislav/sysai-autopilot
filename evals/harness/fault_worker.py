"""Безопасный изолированный воркер поломок для воспроизводимых eval-кейсов SysAI v2.

Поддерживает режимы:
- `port_hog`: открывает TCP-сокет на заданном локальном порту `127.0.0.1:<port>` и держит его;
- `cpu_hog`: создаёт контролируемую нагрузку CPU/памяти.
Всегда самозавершается через `--ttl` секунд, чтобы не оставлять висящих процессов.
"""

from __future__ import annotations

import argparse
import socket
import time


def main() -> None:
    parser = argparse.ArgumentParser(description="sysai_fault_worker")
    parser.add_argument("--mode", choices=["port_hog", "cpu_hog"], required=True)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--ttl", type=float, default=60.0)
    parser.add_argument("--tag", default="sysai_fault_worker")
    args = parser.parse_args()

    deadline = time.monotonic() + args.ttl

    if args.mode == "port_hog":
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", args.port))
        sock.listen(5)
        bound_port = sock.getsockname()[1]
        print(f"READY port={bound_port}", flush=True)
        try:
            while time.monotonic() < deadline:
                time.sleep(0.2)
        finally:
            sock.close()
        return

    # cpu_hog: умеренная нагрузка с короткими паузами, безопасная для CI
    buf = bytearray(8 * 1024 * 1024)
    print("READY cpu_hog", flush=True)
    acc = 0
    while time.monotonic() < deadline:
        for i in range(0, 50_000):
            acc = (acc + i) & 0xFFFF
        buf[acc % len(buf)] = acc & 0xFF
        time.sleep(0.01)


if __name__ == "__main__":
    main()
