"""
heartbeat_sender.py — Loop-Traffic Heartbeat Generator (Part 3)
================================================================
Periodically dispatches authenticated opaque heartbeat messages through the
untrusted proxy (:9001) using ordinary user pseudonyms (`bob`, `carol`, ...),
and notifies the mix's internal control port (:9002) that each heartbeat was
launched ("did my heartbeat arrive?").

Under normal conditions (even with slow honest senders), heartbeats arrive at
the mix within milliseconds. Under an N-1 attack, the proxy/attack_server
drops non-victim traffic, causing heartbeats to go missing and triggering
attack detection in the mix.

Usage:
    python heartbeat_sender.py --interval 0.5 --proxy-port 9001 --control-port 9002
"""

import argparse
import json
import random
import socket
import time
import uuid

from envelope import DEFAULT_HB_SECRET, seal_heartbeat


def _register_expected(mix_host: str, control_port: int, hb_id: str, sent_at: float) -> None:
    req = {"type": "hb_expect", "hb_id": hb_id, "sent_at": sent_at}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(2.0)
        sock.connect((mix_host, control_port))
        sock.sendall((json.dumps(req) + "\n").encode())
        sock.recv(1024)


def _send_via_proxy(
    proxy_host: str, proxy_port: int, sender: str, recipient: str, body: str
) -> None:
    payload = {"type": "send", "from": sender, "to": recipient, "body": body}
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(3.0)
        sock.connect((proxy_host, proxy_port))
        sock.sendall((json.dumps(payload) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk


def run_heartbeat_loop(
    proxy_host: str,
    proxy_port: int,
    mix_host: str,
    control_port: int,
    interval: float,
    senders: list[str],
    hb_secret: str,
    jitter_max: float = 0.0,
    seed: int = 42,
) -> None:
    rng = random.Random(seed)
    seq = 0
    print(
        f"[HB-SENDER] Starting heartbeat loop every {interval:.2f}s via "
        f"{proxy_host}:{proxy_port} (control={mix_host}:{control_port}, jitter_max={jitter_max:.2f}s)"
    )

    while True:
        seq += 1
        hb_id = uuid.uuid4().hex[:10]
        src = rng.choice(senders)
        dst = rng.choice(senders)
        body = seal_heartbeat(hb_id, seq, hb_secret=hb_secret)

        if jitter_max > 0.0:
            time.sleep(rng.uniform(0.0, jitter_max))

        sent_at = time.time()
        try:
            _register_expected(mix_host, control_port, hb_id, sent_at)
            _send_via_proxy(proxy_host, proxy_port, src, dst, body)
            print(f"[HB-SENDER] seq={seq} id={hb_id} dispatched ({src} -> {dst})")
        except OSError as exc:
            print(f"[HB-SENDER] seq={seq} transport error: {exc}")

        time.sleep(interval)


def main() -> None:
    parser = argparse.ArgumentParser(description="Mixnet heartbeat loop sender")
    parser.add_argument("--proxy-host", default="127.0.0.1")
    parser.add_argument("--proxy-port", type=int, default=9001)
    parser.add_argument("--mix-host", default="127.0.0.1")
    parser.add_argument("--control-port", type=int, default=9002)
    parser.add_argument("--interval", type=float, default=0.5)
    parser.add_argument("--senders", default="bob,carol,dave,eve",
                        help="Cover pseudonyms drawn from honest user pool")
    parser.add_argument("--hb-secret", default=DEFAULT_HB_SECRET)
    parser.add_argument("--jitter-max", type=float, default=0.0,
                        help="Simulated random network delay before sending (for slow/jitter tests)")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    senders = [s.strip() for s in args.senders.split(",") if s.strip()]
    run_heartbeat_loop(
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        mix_host=args.mix_host,
        control_port=args.control_port,
        interval=args.interval,
        senders=senders,
        hb_secret=args.hb_secret,
        jitter_max=args.jitter_max,
        seed=args.seed,
    )


if __name__ == "__main__":
    main()
