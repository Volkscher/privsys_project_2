"""
receiver.py — Defended Batch Receiver (Part 3)
===============================================
Connects to the mix, waits for the next batch to fire, and verifies/decrypts
messages addressed to `--name`. Mix-generated cover dummies fail recipient
authentication and are silently discarded unless `--show-all` is passed.
Plaintext baseline messages are still displayed transparently.

Usage:
    python receiver.py --name bob
    python receiver.py --name bob --show-all
"""

import argparse
import json
import socket
import sys

from envelope import B64_LEN, DEFAULT_DEMO_SECRET, unseal_user_message


def receive(
    host: str,
    port: int,
    name: str,
    show_all: bool,
    secret: str = DEFAULT_DEMO_SECRET,
    timeout: float | None = None,
) -> list[dict]:
    print(f"[{name}] Waiting for next batch from mix at {host}:{port}…")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if timeout is not None:
        sock.settimeout(timeout)
    sock.connect((host, port))
    sock.sendall((json.dumps({"type": "recv", "recipient": name}) + "\n").encode())

    data = b""
    try:
        while b"\n" not in data:
            chunk = sock.recv(65536)
            if not chunk:
                print(f"[{name}] Connection closed before batch arrived.", file=sys.stderr)
                return []
            data += chunk
    except socket.timeout:
        print(f"[{name}] Timed out waiting for batch (likely halted by mix defense).")
        return []
    finally:
        sock.close()

    response = json.loads(data.split(b"\n")[0].decode())
    if response.get("type") != "batch":
        print(f"[{name}] Unexpected response: {response}", file=sys.stderr)
        return []

    messages = response["messages"]
    real_for_me = []
    parsed_rows = []

    for msg in messages:
        to_user = msg.get("to")
        wire_from = msg.get("from", "?")
        wire_body = msg.get("body", "")

        if to_user == name:
            unsealed = unseal_user_message(wire_body, name, secret=secret)
            if unsealed is not None:
                real_sender, real_text = unsealed
                real_for_me.append({"from": real_sender, "to": name, "body": real_text})
                parsed_rows.append(("-> YOU", real_sender, name, real_text))
            elif len(wire_body) == B64_LEN and wire_from == "anonymous":
                # Sealed envelope failed authentication -> mix cover dummy
                parsed_rows.append(("DECOY ", wire_from, to_user, "<undecryptable cover>"))
            else:
                # Baseline plaintext message
                real_for_me.append({"from": wire_from, "to": name, "body": wire_body})
                parsed_rows.append(("-> YOU", wire_from, name, wire_body))
        else:
            parsed_rows.append(("      ", wire_from, to_user, wire_body[:40]))

    print(
        f"[{name}] Batch arrived — {len(messages)} total in batch, "
        f"{len(real_for_me)} authentic message(s) for you.\n"
    )

    for tag, src, dst, body in parsed_rows:
        if show_all or tag == "-> YOU":
            print(f"  {tag}  from={src!r:12s}  to={dst!r:12s}  body={body!r}")

    if not real_for_me:
        print(f"  (no authentic messages addressed to {name!r} in this batch)")
    return real_for_me


def main() -> None:
    parser = argparse.ArgumentParser(description="Defended mix batch receiver")
    parser.add_argument("--name", required=True, help="Your recipient pseudonym")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--show-all", action="store_true")
    parser.add_argument("--secret", default=DEFAULT_DEMO_SECRET)
    parser.add_argument("--timeout", type=float, default=None)
    args = parser.parse_args()
    receive(args.host, args.port, args.name, args.show_all, secret=args.secret, timeout=args.timeout)


if __name__ == "__main__":
    main()
