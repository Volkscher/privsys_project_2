"""
mix_server.py — Threshold Mix Server
=====================================
A threshold mix accumulates N incoming messages, then shuffles and
re-emits them all at once. This breaks the link between *when* a message
arrived and *when* it left — but it is vulnerable to the N-1 attack.

Usage:
    python mix_server.py [--host HOST] [--port PORT] [--threshold N] [--verbose]

Defaults:
    host      = 127.0.0.1
    port      = 9000
    threshold = 5

Wire protocol (newline-delimited JSON over TCP):
    Client → Mix   {"type": "send",    "from": "alice", "to": "bob",   "body": "hello"}
    Client → Mix   {"type": "recv",    "recipient": "bob"}
    Mix    → Client {"type": "ok"}
    Mix    → Client {"type": "batch",  "messages": [...]}
    Mix    → Client {"type": "error",  "reason": "..."}

Message format inside a batch:
    {"from": "alice", "to": "bob", "body": "hello", "id": "<uuid>"}

The mix does NOT reveal the order in which messages were received.
Recipient filtering happens at delivery time — the mix re-emits all N
messages in a shuffled batch; each client only retains messages addressed
to itself.
"""

import argparse
import json
import logging
import random
import socket
import threading
import uuid
from typing import Optional

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    format="%(asctime)s  [MIX]  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.INFO,
)
log = logging.getLogger("mix")


# ---------------------------------------------------------------------------
# Mix state
# ---------------------------------------------------------------------------

class ThresholdMix:
    """
    Thread-safe pool that fires when it accumulates `threshold` messages.

    Internal state
    --------------
    pool        : list of message dicts waiting to be flushed
    pool_lock   : protects pool and waiting_clients
    waiting_clients : sockets blocked on a "recv" request; they receive the
                      next batch the moment it fires
    fired_batches   : list of already-fired batches (for clients that connect
                      after a flush and ask for messages)
    """

    def __init__(self, threshold: int, verbose: bool = False):
        self.threshold = threshold
        self.verbose = verbose

        self.pool: list[dict] = []
        self.pool_lock = threading.Lock()

        # Clients waiting for the next batch: list of (socket, recipient_name)
        self.waiting_clients: list[tuple[socket.socket, str]] = []

        # Historical batches — kept so late-arriving pollers can get old msgs
        self.fired_batches: list[list[dict]] = []
        self.batch_index = 0  # monotonically increasing batch counter

    # ------------------------------------------------------------------
    # Public API (called from connection handler threads)
    # ------------------------------------------------------------------

    def submit(self, message: dict) -> None:
        """
        Accept one message into the pool.
        Fires the batch if the pool has reached the threshold.
        """
        msg_id = str(uuid.uuid4())[:8]
        message = {**message, "id": msg_id}  # attach a short ID for tracing

        with self.pool_lock:
            self.pool.append(message)
            pool_size = len(self.pool)
            log.info(
                "Pool: %d/%d  (new msg id=%s from=%s to=%s)",
                pool_size, self.threshold,
                msg_id, message.get("from", "?"), message.get("to", "?"),
            )
            if self.verbose:
                log.debug("Pool contents: %s", [m["id"] for m in self.pool])

            if pool_size >= self.threshold:
                self._flush_locked()

    def register_waiter(self, sock: socket.socket, recipient: str) -> None:
        """
        Register a client that is blocking on the next batch.
        The client blocks until the NEXT batch fires; historical batches
        are not replayed. This prevents the proxy listener from spinning
        in a reconnect loop on historical batches.
        """
        with self.pool_lock:
            self.waiting_clients.append((sock, recipient))
            log.info("Waiter registered for recipient=%s (%d total waiters)",
                      recipient, len(self.waiting_clients))

    # ------------------------------------------------------------------
    # Internal helpers (must be called with pool_lock held)
    # ------------------------------------------------------------------

    def _flush_locked(self) -> None:
        """
        Shuffle the pool and deliver to all waiting clients.
        Called with pool_lock already held.
        """
        batch = list(self.pool)
        random.shuffle(batch)
        self.pool = []

        self.batch_index += 1
        self.fired_batches.append(batch)

        log.info(
            "*** BATCH #%d FIRED — %d messages (shuffled order) ***",
            self.batch_index, len(batch),
        )
        if self.verbose:
            log.debug("Batch order: %s", [m["id"] for m in batch])

        # Notify all waiting clients, keeping those still connected
        still_waiting = []
        for (sock, recipient) in self.waiting_clients:
            try:
                self._deliver_batch_to(sock, recipient, batch)
                still_waiting.append((sock, recipient))
            except OSError:
                pass  # client disconnected; drop it
        self.waiting_clients = still_waiting

    def _deliver_batch_to(
        self, sock: socket.socket, recipient: str, batch: list[dict]
    ) -> None:
        """
        Send a batch response to one waiting client.
        The client receives ALL messages in the batch (not filtered here);
        filtering by recipient is intentionally left to the client so
        students can observe the full batch if they want.
        """
        payload = json.dumps({"type": "batch", "messages": batch}) + "\n"
        sock.sendall(payload.encode())
        log.info("Delivered batch of %d msgs to recipient=%s", len(batch), recipient)


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------

def handle_client(conn: socket.socket, addr: tuple, mix: ThresholdMix) -> None:
    """
    Handle one TCP connection. Each connection sends exactly one request:
    either a "send" (submit a message) or a "recv" (block for next batch).
    """
    log.info("Connection from %s:%d", *addr)
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk

        line = data.split(b"\n")[0]
        request = json.loads(line.decode())

        msg_type = request.get("type")

        if msg_type == "send":
            # Validate required fields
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
            # Register the socket as a persistent waiter.
            # The mix will deliver every future batch to it on the same
            # connection; the socket stays open until the client disconnects.
            # We do NOT close the connection here — returning from this branch
            # would close it, so we block forever instead.
            mix.register_waiter(conn, recipient)
            # Keep the connection alive so the mix can push future batches.
            # Block until the client disconnects (recv returns empty bytes).
            try:
                while conn.recv(1):
                    pass
            except OSError:
                pass
            # On disconnect, clean up the waiter entry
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


def _send(sock: socket.socket, obj: dict) -> None:
    sock.sendall((json.dumps(obj) + "\n").encode())


# ---------------------------------------------------------------------------
# Server main loop
# ---------------------------------------------------------------------------

def serve(host: str, port: int, mix: ThresholdMix) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(64)
    log.info("Mix server listening on %s:%d  (threshold=%d)", host, port, mix.threshold)
    log.info("Waiting for messages…")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(target=handle_client, args=(conn, addr, mix), daemon=True)
        t.start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Threshold mix server")
    parser.add_argument("--host",      default="127.0.0.1")
    parser.add_argument("--port",      type=int, default=9000)
    parser.add_argument("--threshold", type=int, default=5,
                        help="Number of messages that trigger a batch flush")
    parser.add_argument("--verbose",   action="store_true",
                        help="Log pool contents on every change")
    args = parser.parse_args()

    mix = ThresholdMix(threshold=args.threshold, verbose=args.verbose)
    serve(args.host, args.port, mix)


if __name__ == "__main__":
    main()
