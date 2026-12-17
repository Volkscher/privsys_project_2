"""
mix_server.py — Defended Mix Server (Part 3: N-1 Attack Defenses)
=================================================================
Supports four modes:
  baseline  : Undefended Lab 8 ThresholdMix (for comparison).
  mix_dummy : Family 1 — Pool-Mix + Mix-Generated Cover Dummies + sender redaction.
  heartbeat : Family 2 — Authenticated Heartbeat Loop verification + pre-flush gate.
  combined  : Both Family 1 and Family 2 together.

Usage:
    python mix_server.py --mode mix_dummy --threshold 5 --mix-dummies 3 --pool-keep 0
    python mix_server.py --mode heartbeat --threshold 5 --hb-grace 1.0 --hb-misses 2
"""

import argparse
import json
import logging
import random
import socket
import threading
import time
import uuid
from typing import Optional

from envelope import (
    DEFAULT_HB_SECRET,
    make_mix_dummy_body,
    unseal_heartbeat,
)

logging.basicConfig(
    format="%(asctime)s  [MIX]  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.INFO,
)
log = logging.getLogger("mix")


class DefendedMix:
    """Thread-safe mix supporting baseline, mix-dummy, heartbeat, and combined modes."""

    def __init__(
        self,
        threshold: int = 5,
        mode: str = "mix_dummy",
        mix_dummies: int = 3,
        pool_keep: int = 0,
        recipients: Optional[list[str]] = None,
        hb_secret: str = DEFAULT_HB_SECRET,
        hb_grace: float = 1.0,
        hb_misses: int = 2,
        hb_stale_sec: float = 1.2,
        hb_action: str = "halt",
        verbose: bool = False,
    ):
        if pool_keep >= threshold:
            raise ValueError("pool_keep must be strictly less than threshold")

        self.threshold = threshold
        self.mode = mode
        self.mix_dummies = mix_dummies
        self.pool_keep = pool_keep
        self.recipients = recipients or ["alice", "bob", "carol", "dave", "eve"]
        self.hb_secret = hb_secret
        self.hb_grace = hb_grace
        self.hb_misses = hb_misses
        self.hb_stale_sec = hb_stale_sec
        self.hb_action = hb_action
        self.verbose = verbose

        self.pool: list[dict] = []
        self.pool_lock = threading.Lock()
        self.waiting_clients: list[tuple[socket.socket, str]] = []
        self.batch_index = 0

        # Metrics
        self.batches_fired = 0
        self.batches_blocked = 0
        self.mix_dummies_sent = 0
        self.real_messages_flushed = 0
        self.honest_latencies: list[float] = []

        # Heartbeat state
        self.pending_hbs: dict[str, float] = {}
        self.hb_expected = 0
        self.hb_received = 0
        self.hb_missed_total = 0
        self.consecutive_misses = 0
        self.first_miss_sent_at: Optional[float] = None
        self.last_hb_arrived_at: Optional[float] = None
        self.attack_detected = False
        self.alert_count = 0
        self.detection_time_sec: Optional[float] = None
        self.blocked_this_round = False

    def uses_mix_dummies(self) -> bool:
        return self.mode in ("mix_dummy", "combined")

    def uses_heartbeat(self) -> bool:
        return self.mode in ("heartbeat", "combined")

    def register_expected_heartbeat(self, hb_id: str, sent_at: float) -> None:
        with self.pool_lock:
            self.pending_hbs[hb_id] = sent_at
            self.hb_expected += 1

    def submit(self, message: dict) -> str:
        """Accept one message (real user, attacker dummy, or heartbeat) into the mix."""
        now = time.time()

        # Check if this message is an authenticated heartbeat loop packet
        if self.uses_heartbeat():
            hb_info = unseal_heartbeat(message.get("body", ""), self.hb_secret)
            if hb_info is not None:
                hb_id = str(hb_info["hb"])
                with self.pool_lock:
                    self.pending_hbs.pop(hb_id, None)
                    self.hb_received += 1
                    self.consecutive_misses = 0
                    self.first_miss_sent_at = None
                    self.last_hb_arrived_at = now
                    log.info(
                        "Heartbeat ARRIVED (hb_id=%s, seq=%s, total_rx=%d/%d)",
                        hb_id, hb_info.get("seq"), self.hb_received, self.hb_expected,
                    )
                    # If a batch was held awaiting heartbeat confirmation, flush now
                    if (
                        not self.attack_detected
                        and len(self.pool) >= self.threshold
                    ):
                        self._maybe_flush_locked(now)
                return "heartbeat"

        msg_id = str(uuid.uuid4())[:8]
        stored = {**message, "id": msg_id, "_enqueued_at": now}

        with self.pool_lock:
            self.pool.append(stored)
            pool_size = len(self.pool)
            log.info(
                "Pool: %d/%d  (new msg id=%s from=%s to=%s)",
                pool_size, self.threshold, msg_id,
                message.get("from", "?"), message.get("to", "?"),
            )
            if pool_size >= self.threshold:
                self._maybe_flush_locked(now)
        return "queued"

    def register_waiter(self, sock: socket.socket, recipient: str) -> None:
        with self.pool_lock:
            self.waiting_clients.append((sock, recipient))
            log.info("Waiter registered for recipient=%s (%d total waiters)",
                     recipient, len(self.waiting_clients))

    def get_stats(self) -> dict:
        with self.pool_lock:
            lat = self.honest_latencies
            return {
                "mode": self.mode,
                "threshold": self.threshold,
                "mix_dummies": self.mix_dummies,
                "pool_keep": self.pool_keep,
                "pool_remaining": len(self.pool),
                "batches_fired": self.batches_fired,
                "batches_blocked": self.batches_blocked,
                "mix_dummies_sent": self.mix_dummies_sent,
                "real_messages_flushed": self.real_messages_flushed,
                "mean_latency_sec": (sum(lat) / len(lat)) if lat else 0.0,
                "max_latency_sec": max(lat) if lat else 0.0,
                "hb_expected": self.hb_expected,
                "hb_received": self.hb_received,
                "hb_missed_total": self.hb_missed_total,
                "attack_detected": self.attack_detected,
                "alert_count": self.alert_count,
                "detection_time_sec": self.detection_time_sec,
            }

    def check_heartbeat_timeouts(self) -> None:
        """Called periodically by watchdog thread to expire missed heartbeats."""
        if not self.uses_heartbeat():
            return
        now = time.time()
        with self.pool_lock:
            expired = [
                (hb_id, ts)
                for hb_id, ts in self.pending_hbs.items()
                if (now - ts) > self.hb_grace
            ]
            if not expired:
                return

            expired.sort(key=lambda item: item[1])
            for hb_id, ts in expired:
                self.pending_hbs.pop(hb_id, None)
                self.hb_missed_total += 1
                self.consecutive_misses += 1
                if self.first_miss_sent_at is None:
                    self.first_miss_sent_at = ts
                log.warning(
                    "Heartbeat MISSED (hb_id=%s, age=%.2fs > grace=%.2fs, consecutive=%d/%d)",
                    hb_id, now - ts, self.hb_grace, self.consecutive_misses, self.hb_misses,
                )

            if self.consecutive_misses >= self.hb_misses and not self.attack_detected:
                self.attack_detected = True
                self.alert_count += 1
                self.detection_time_sec = now - (self.first_miss_sent_at or now)
                log.error(
                    "[ALERT] N-1 ATTACK DETECTED! %d consecutive heartbeats dropped "
                    "(detection_time=%.3fs)",
                    self.consecutive_misses, self.detection_time_sec,
                )

            if len(self.pool) >= self.threshold:
                self._maybe_flush_locked(now)

    def _maybe_flush_locked(self, now: float) -> None:
        """Decide whether to flush, hold for heartbeat verification, or block."""
        if self.uses_heartbeat():
            if self.attack_detected:
                if self.hb_action == "pad":
                    log.warning("[DEFENSE] Attack active — flushing with %d mix cover dummies!", self.threshold)
                    self._flush_locked(now, extra_dummies=self.threshold)
                else:
                    if not self.blocked_this_round:
                        self.batches_blocked += 1
                        self.blocked_this_round = True
                        log.error("[DEFENSE] Batch flush HALTED — N-1 attack detected!")
                return

            hb_fresh = (
                self.last_hb_arrived_at is not None
                and (now - self.last_hb_arrived_at) <= self.hb_stale_sec
                and len(self.pending_hbs) == 0
            )
            if not hb_fresh:
                log.info(
                    "Pool reached %d/%d — holding flush pending heartbeat verification "
                    "(pending=%d, last_hb=%s)",
                    len(self.pool), self.threshold, len(self.pending_hbs),
                    "none" if self.last_hb_arrived_at is None else f"{now - self.last_hb_arrived_at:.2f}s ago",
                )
                return

        extra = self.mix_dummies if self.uses_mix_dummies() else 0
        self._flush_locked(now, extra_dummies=extra)

    def _flush_locked(self, now: float, extra_dummies: int = 0) -> None:
        """Shuffle pool, optionally keep pool_keep messages, add mix dummies, and emit."""
        self.blocked_this_round = False
        pool_copy = list(self.pool)
        random.shuffle(pool_copy)

        if self.uses_mix_dummies() and self.pool_keep > 0 and len(pool_copy) > self.pool_keep:
            keep = pool_copy[: self.pool_keep]
            emit_raw = pool_copy[self.pool_keep :]
            self.pool = keep
        else:
            emit_raw = pool_copy
            self.pool = []

        redact_from = self.mode != "baseline"
        batch: list[dict] = []
        for m in emit_raw:
            enqueued = m.get("_enqueued_at", now)
            sender = m.get("from", "?")
            if not str(sender).startswith("_d"):
                self.honest_latencies.append(now - enqueued)
                self.real_messages_flushed += 1

            out_msg = {
                "from": "anonymous" if redact_from else sender,
                "to": m.get("to", "?"),
                "body": m.get("body", ""),
                "id": m.get("id", ""),
            }
            batch.append(out_msg)

        for _ in range(extra_dummies):
            target = random.choice(self.recipients)
            batch.append(
                {
                    "from": "anonymous" if redact_from else "_mix",
                    "to": target,
                    "body": make_mix_dummy_body(),
                    "id": str(uuid.uuid4())[:8],
                }
            )
            self.mix_dummies_sent += 1

        random.shuffle(batch)
        self.batch_index += 1
        self.batches_fired += 1

        log.info(
            "*** BATCH #%d FIRED — %d messages (%d from pool, %d mix dummies, %d kept in pool) ***",
            self.batch_index, len(batch), len(emit_raw), extra_dummies, len(self.pool),
        )

        still_waiting = []
        for sock, recipient in self.waiting_clients:
            try:
                self._deliver_batch_to(sock, recipient, batch)
                still_waiting.append((sock, recipient))
            except OSError:
                pass
        self.waiting_clients = still_waiting

    def _deliver_batch_to(self, sock: socket.socket, recipient: str, batch: list[dict]) -> None:
        payload = json.dumps({"type": "batch", "messages": batch}) + "\n"
        sock.sendall(payload.encode())
        log.info("Delivered batch of %d msgs to recipient=%s", len(batch), recipient)


def _send(sock: socket.socket, obj: dict) -> None:
    sock.sendall((json.dumps(obj) + "\n").encode())


def handle_client(conn: socket.socket, addr: tuple, mix: DefendedMix) -> None:
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk

        request = json.loads(data.split(b"\n")[0].decode())
        msg_type = request.get("type")

        if msg_type == "send":
            for field in ("from", "to", "body"):
                if field not in request:
                    _send(conn, {"type": "error", "reason": f"missing field: {field}"})
                    return
            mix.submit(request)
            _send(conn, {"type": "ok"})

        elif msg_type == "recv":
            recipient = request.get("recipient")
            if not recipient:
                _send(conn, {"type": "error", "reason": "missing field: recipient"})
                return
            mix.register_waiter(conn, recipient)
            try:
                while conn.recv(1):
                    pass
            except OSError:
                pass
            with mix.pool_lock:
                mix.waiting_clients = [
                    (s, r) for (s, r) in mix.waiting_clients if s is not conn
                ]
            return

        else:
            _send(conn, {"type": "error", "reason": f"unknown type: {msg_type}"})

    except (json.JSONDecodeError, OSError) as exc:
        log.warning("Client %s:%d error: %s", *addr, exc)
    finally:
        conn.close()


def handle_control(conn: socket.socket, mix: DefendedMix) -> None:
    """Internal mix control channel for heartbeat registration & stats queries."""
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk
        req = json.loads(data.split(b"\n")[0].decode())
        rtype = req.get("type")
        if rtype == "hb_expect":
            mix.register_expected_heartbeat(str(req["hb_id"]), float(req["sent_at"]))
            _send(conn, {"type": "ok"})
        elif rtype == "stats":
            _send(conn, {"type": "stats", "stats": mix.get_stats()})
        else:
            _send(conn, {"type": "error", "reason": f"unknown control type: {rtype}"})
    except (json.JSONDecodeError, KeyError, OSError):
        pass
    finally:
        conn.close()


def serve_control(host: str, port: int, mix: DefendedMix) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(64)
    log.info("Mix internal control listening on %s:%d", host, port)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=handle_control, args=(conn, mix), daemon=True).start()


def watchdog_loop(mix: DefendedMix) -> None:
    while True:
        time.sleep(0.05)
        mix.check_heartbeat_timeouts()


def serve(host: str, port: int, control_port: int, mix: DefendedMix) -> None:
    if control_port > 0:
        threading.Thread(target=serve_control, args=(host, control_port, mix), daemon=True).start()
    if mix.uses_heartbeat():
        threading.Thread(target=watchdog_loop, args=(mix,), daemon=True).start()

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(64)
    log.info(
        "Mix server listening on %s:%d  (mode=%s, threshold=%d, mix_dummies=%d, pool_keep=%d)",
        host, port, mix.mode, mix.threshold, mix.mix_dummies, mix.pool_keep,
    )

    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr, mix), daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser(description="Defended threshold/pool mix server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--control-port", type=int, default=9002)
    parser.add_argument(
        "--mode",
        choices=["baseline", "mix_dummy", "heartbeat", "combined"],
        default="mix_dummy",
    )
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--mix-dummies", type=int, default=3)
    parser.add_argument("--pool-keep", type=int, default=0)
    parser.add_argument("--recipients", default="alice,bob,carol,dave,eve")
    parser.add_argument("--hb-secret", default=DEFAULT_HB_SECRET)
    parser.add_argument("--hb-grace", type=float, default=1.0)
    parser.add_argument("--hb-misses", type=int, default=2)
    parser.add_argument("--hb-stale-sec", type=float, default=1.2)
    parser.add_argument("--hb-action", choices=["halt", "pad"], default="halt")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    recipients = [r.strip() for r in args.recipients.split(",") if r.strip()]
    mix = DefendedMix(
        threshold=args.threshold,
        mode=args.mode,
        mix_dummies=args.mix_dummies,
        pool_keep=args.pool_keep,
        recipients=recipients,
        hb_secret=args.hb_secret,
        hb_grace=args.hb_grace,
        hb_misses=args.hb_misses,
        hb_stale_sec=args.hb_stale_sec,
        hb_action=args.hb_action,
        verbose=args.verbose,
    )
    serve(args.host, args.port, args.control_port, mix)


if __name__ == "__main__":
    main()
