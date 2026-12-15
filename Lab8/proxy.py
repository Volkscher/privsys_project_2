"""
proxy.py — Attack-Decoupled Intercept Proxy
=============================================
Sits between honest clients and the threshold mix. For every message it
intercepts, it asks an external *attack server* what to do. The attack
server can be written in any language; it just needs to speak HTTP.

                honest clients
                     │  (directed here instead of the mix)
                     ▼
           ┌──────────────────┐
           │  proxy.py        │──── POST /message ──→  attack server
           │  :9001           │◄─── {action: ...}  ──  (student code)
           └────────┬─────────┘                │
                    │  forward / drop           │ sends dummies
                    ▼                           │ directly
           ┌──────────────────┐                │
           │  mix_server.py   │◄───────────────┘
           │  :9000           │
           └──────────────────┘

─────────────────────────────────────────────────────────────────────────────
Control protocol
─────────────────────────────────────────────────────────────────────────────

The proxy makes two kinds of POST request to the attack server.

① On every intercepted "send" message:

    POST /message  HTTP/1.1
    Content-Type: application/json

    {
      "from": "alice",
      "to":   "bob",
      "body": "hello",
      "id":   "2afef8a7"
    }

    Expected response (JSON):

      {"action": "forward"}
          Forward this message to the real mix unchanged.

      {"action": "drop"}
          Discard this message. Send a fake {"type":"ok"} to the client
          so it does not notice.

    If the attack server is unreachable or returns an unexpected response,
    the proxy defaults to "forward" (fail-open) and logs a warning.

② When a batch fires and the proxy's listener receives it:

    POST /batch  HTTP/1.1
    Content-Type: application/json

    {
      "batch_number": 1,
      "messages": [
        {"from": "alice", "to": "bob",   "body": "hello",   "id": "2afef8a7"},
        {"from": "carol", "to": "dave",  "body": "...",     "id": "9f3c1200"}
      ]
    }

    The proxy's response to /batch is ignored; it is purely a notification.
    The attack server is responsible for knowing which messages in the batch
    are its own dummies, since it sent them itself.

─────────────────────────────────────────────────────────────────────────────
Usage
─────────────────────────────────────────────────────────────────────────────

    python proxy.py [options]

    --proxy-host HOST    Address to listen on          (default: 127.0.0.1)
    --proxy-port PORT    Port to listen on             (default: 9001)
    --mix-host   HOST    Real mix address              (default: 127.0.0.1)
    --mix-port   PORT    Real mix port                 (default: 9000)
    --attack-url  URL    Base URL of attack server     (default: http://127.0.0.1:8080)
    --verbose            Log full message bodies
    --fail-closed        Drop messages when attack server is unreachable
                         (default: forward)
"""

import argparse
import json
import logging
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Literal

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    format="%(asctime)s  [PROXY]  %(levelname)-7s  %(message)s",
    datefmt="%H:%M:%S",
    level=logging.INFO,
)
log = logging.getLogger("proxy")


# ---------------------------------------------------------------------------
# Attack server client
# ---------------------------------------------------------------------------

class AttackClient:
    """
    Thin HTTP client for talking to the attack server.
    All calls are best-effort: network errors are caught and the
    configured fallback action is returned instead.
    """

    def __init__(self, base_url: str, timeout: float = 2.0,
                 fail_action: Literal["forward", "drop"] = "forward"):
        self.base_url    = base_url.rstrip("/")
        self.timeout     = timeout
        self.fail_action = fail_action

# THIS IS WHAT ATTACK_SERVER RECEIVES
    def consult(self, message: dict) -> dict:
        """POST a message to /message and return the action dict."""
        return self._post("/message", message,
                          fallback={"action": self.fail_action})

    def notify_batch(self, batch_number: int, messages: list[dict]) -> None:
        """POST a batch notification to /batch. Fire-and-forget."""
        payload = {"batch_number": batch_number, "messages": messages}
        self._post("/batch", payload, fallback=None)

    def _post(self, path: str, payload: dict, fallback) -> dict | None:
        url  = self.base_url + path
        body = json.dumps(payload).encode()
        req  = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.URLError as exc:
            log.warning("Attack server unreachable (%s): %s — using fallback %r",
                        path, exc.reason, fallback)
            return fallback
        except Exception as exc:
            log.warning("Attack server error (%s): %s — using fallback %r",
                        path, exc, fallback)
            return fallback


# ---------------------------------------------------------------------------
# Batch listener
# ---------------------------------------------------------------------------

class BatchListener:
    """
    Maintains a persistent "recv" connection to the mix so the proxy sees
    every batch that fires. When a batch arrives, it notifies the attack
    server. The attack server is responsible for identifying the victim
    using its own knowledge of which messages it sent as dummies.
    """

    def __init__(self, mix_host: str, mix_port: int, attack_client: AttackClient):
        self.mix_host      = mix_host
        self.mix_port      = mix_port
        self.attack_client = attack_client
        self.batch_count   = 0

    def start(self) -> None:
        t = threading.Thread(target=self._run, daemon=True)
        t.start()

    def _run(self) -> None:
        while True:
            try:
                self._listen_once()
            except (OSError, ConnectionError) as exc:
                log.warning("Batch listener lost connection: %s — reconnecting", exc)
                time.sleep(1.0)

    def _listen_once(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.connect((self.mix_host, self.mix_port))
        sock.sendall((json.dumps({"type": "recv", "recipient": "_proxy_"}) + "\n").encode())
        log.info("Batch listener registered with mix")

        buf = b""
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("Mix closed listener connection")
            buf += chunk

            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if not line:
                    continue
                response = json.loads(line.decode())
                if response.get("type") != "batch":
                    log.warning("Unexpected response from mix: %s", response)
                    continue

                self.batch_count += 1
                messages = response["messages"]
                log.info("Batch #%d received (%d messages) — notifying attack server",
                         self.batch_count, len(messages))

                threading.Thread(
                    target=self.attack_client.notify_batch,
                    args=(self.batch_count, messages),
                    daemon=True,
                ).start()


# ---------------------------------------------------------------------------
# Per-connection proxy handler
# ---------------------------------------------------------------------------

def handle_client(conn: socket.socket, addr: tuple,
                  mix_host: str, mix_port: int,
                  attack_client: AttackClient,
                  verbose: bool) -> None:
    try:
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                return
            data += chunk

        line    = data.split(b"\n")[0]
        request = json.loads(line.decode())
        mtype   = request.get("type")

        # ── "recv": pass through transparently ──────────────────────────
        if mtype == "recv":
            log.info("RECV from %s:%d — forwarding transparently", *addr)
            _forward_to_mix_relay(conn, request, mix_host, mix_port)
            return

        # ── "send": consult attack server ───────────────────────────────
        if mtype == "send":
            sender = request.get("from", "?")
            to     = request.get("to",   "?")

            if verbose:
                log.info("INTERCEPT  from=%r  to=%r  body=%r",
                         sender, to, request.get("body", ""))
            else:
                log.info("INTERCEPT  from=%r  to=%r", sender, to)

            msg_payload = {
                "from": sender,
                "to":   to,
                "body": request.get("body", ""),
                "id":   request.get("id", ""),
            }

            decision = attack_client.consult(msg_payload)
            action   = decision.get("action", "forward") if decision else "forward"

            if action == "forward":
                log.info("→ FORWARD  from=%r", sender)
                _forward_to_mix_relay(conn, request, mix_host, mix_port)

            elif action == "drop":
                log.info("→ DROP     from=%r", sender)
                _send_response(conn, {"type": "ok"})

            else:
                log.warning("Unknown action %r from attack server — forwarding", action)
                _forward_to_mix_relay(conn, request, mix_host, mix_port)

        else:
            _forward_to_mix_relay(conn, request, mix_host, mix_port)

    except (json.JSONDecodeError, OSError) as exc:
        log.warning("Client %s:%d error: %s", *addr, exc)
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Low-level helpers
# ---------------------------------------------------------------------------

def _forward_to_mix_relay(client_conn: socket.socket, request: dict,
                           mix_host: str, mix_port: int) -> None:
    mix_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        mix_sock.connect((mix_host, mix_port))
        mix_sock.sendall((json.dumps(request) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = mix_sock.recv(65536)
            if not chunk:
                break
            data += chunk
        client_conn.sendall(data)
    finally:
        mix_sock.close()


def _send_response(sock: socket.socket, obj: dict) -> None:
    sock.sendall((json.dumps(obj) + "\n").encode())


# ---------------------------------------------------------------------------
# Main server loop
# ---------------------------------------------------------------------------

def serve(proxy_host: str, proxy_port: int,
          mix_host: str, mix_port: int,
          attack_client: AttackClient,
          batch_listener: BatchListener,
          verbose: bool) -> None:

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((proxy_host, proxy_port))
    server.listen(64)

    log.info("Proxy listening on %s:%d", proxy_host, proxy_port)
    log.info("Forwarding to mix at %s:%d", mix_host, mix_port)
    log.info("Attack server at %s", attack_client.base_url)
    log.info("Waiting for connections…")

    while True:
        conn, addr = server.accept()
        t = threading.Thread(
            target=handle_client,
            args=(conn, addr, mix_host, mix_port, attack_client, verbose),
            daemon=True,
        )
        t.start()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Attack-decoupled intercept proxy for a threshold mix",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--proxy-host",  default="127.0.0.1")
    parser.add_argument("--proxy-port",  type=int, default=9001)
    parser.add_argument("--mix-host",    default="127.0.0.1")
    parser.add_argument("--mix-port",    type=int, default=9000)
    parser.add_argument("--attack-url",  default="http://127.0.0.1:8080")
    parser.add_argument("--verbose",     action="store_true")
    parser.add_argument("--fail-closed", action="store_true",
                        help="Drop messages when attack server is unreachable")
    args = parser.parse_args()

    fail_action    = "drop" if args.fail_closed else "forward"
    attack_client  = AttackClient(args.attack_url, fail_action=fail_action)
    batch_listener = BatchListener(args.mix_host, args.mix_port, attack_client)
    batch_listener.start()

    serve(
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        mix_host=args.mix_host,
        mix_port=args.mix_port,
        attack_client=attack_client,
        batch_listener=batch_listener,
        verbose=args.verbose,
    )


if __name__ == "__main__":
    main()
