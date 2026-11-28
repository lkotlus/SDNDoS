"""
Benign HTTP client.

Sends GET requests to random targets with exponential gaps around the configured rate, opening
new TCP connections for all requests. Request are sent on schedule, even if prior requests are
not yet finished; slow servers will appear as latency and failures as a result. Every request
is logged as a JSON line.
"""

import json
import random
import signal
import socket
import sys
import threading
import time


def _on_term(signum, frame):
    raise SystemExit(0)


def rate_at(cfg: dict, elapsed: float) -> float:
    """Requests per second at the given point in the run."""
    for burst in cfg.get("bursts", []):
        if burst["start"] <= elapsed < burst["start"] + burst["duration"]:
            return burst["rate"]
    return cfg["rate"]


def request(target: str, port: int, timeout: float) -> dict:
    """One GET request on a fresh connection."""
    start = time.perf_counter()
    result = {"ok": False, "status": None, "connect_ms": None, "total_ms": None, "bytes": 0, "error": None}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target, port))
        result["connect_ms"] = (time.perf_counter() - start) * 1000
        sock.sendall(f"GET / HTTP/1.0\r\nHost: {target}\r\n\r\n".encode())

        chunks = []
        while True:
            remaining = timeout - (time.perf_counter() - start)
            if remaining <= 0:
                raise socket.timeout()
            sock.settimeout(remaining)
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        body = b"".join(chunks)

        result["total_ms"] = (time.perf_counter() - start) * 1000
        result["bytes"] = len(body)
        status_line = body.split(b"\r\n", 1)[0].split()
        result["status"] = int(status_line[1]) if len(status_line) > 1 and status_line[1].isdigit() else None
        result["ok"] = result["status"] == 200
        if not result["ok"]:
            result["error"] = "bad_response"
    except socket.timeout:
        result["error"] = "timeout"
    except ConnectionRefusedError:
        result["error"] = "refused"
    except ConnectionResetError:
        result["error"] = "reset"
    except OSError as e:
        result["error"] = f"oserror:{e.errno}"
    finally:
        sock.close()
    return result


def main(config_path: str):
    with open(config_path) as f:
        cfg = json.load(f)

    rng = random.Random(cfg.get("seed"))
    lock = threading.Lock()
    inflight = threading.BoundedSemaphore(cfg.get("max_inflight", 200))
    log = open(cfg["log"], "a", buffering=1)

    def write(entry: dict):
        with lock:
            log.write(json.dumps(entry) + "\n")

    def worker(target: str, sent_at: float):
        try:
            result = request(target, cfg["port"], cfg["timeout"])
            write({"t": sent_at, "host": cfg["host"], "target": target, **result})
        finally:
            inflight.release()

    signal.signal(signal.SIGTERM, _on_term)
    try:
        delay = cfg["start_at"] - time.time()
        if delay > 0:
            time.sleep(delay)
    except SystemExit:
        log.close()
        return
    write({"event": "start", "t": time.time(), "host": cfg["host"]})
    try:
        _send_loop(cfg, rng, inflight, write, worker)
    except SystemExit:
        write({"event": "stop", "t": time.time(), "host": cfg["host"], "interrupted": True})
    else:
        write({"event": "stop", "t": time.time(), "host": cfg["host"], "interrupted": False})
    log.close()


def _send_loop(cfg: dict, rng: random.Random, inflight, write, worker):
    """Send requests on schedule until the duration is up."""
    started = time.monotonic()
    next_send = started
    threads = []
    while True:
        elapsed = next_send - started
        if elapsed >= cfg["duration"]:
            break
        pause = next_send - time.monotonic()
        if pause > 0:
            time.sleep(pause)

        target = rng.choice(cfg["targets"])
        sent_at = time.time()
        if inflight.acquire(blocking=False):
            thread = threading.Thread(target=worker, args=(target, sent_at), daemon=True)
            thread.start()
            threads.append(thread)
        else:
            write({"t": sent_at, "host": cfg["host"], "target": target, "ok": False, "status": None,
                   "connect_ms": None, "total_ms": None, "bytes": 0, "error": "client_overloaded"})

        next_send += rng.expovariate(rate_at(cfg, elapsed))
        threads = [t for t in threads if t.is_alive()]

    for thread in threads:
        thread.join(cfg["timeout"] + 1)


if __name__ == "__main__":
    main(sys.argv[1])
