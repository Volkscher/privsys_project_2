"""
receiver.py — Batch Receiver
=============================
Connects to the mix, waits for the next batch to fire, and prints any
messages addressed to the given recipient name.

Usage:
    python receiver.py --name bob
    python receiver.py --name bob --show-all   # print the full batch
    python receiver.py --name bob --host 127.0.0.1 --port 9000
"""

import argparse
import json
import socket
import sys


def receive(host: str, port: int, name: str, show_all: bool) -> None:
    print(f"[{name}] Waiting for next batch from mix at {host}:{port}…")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    sock.sendall((json.dumps({"type": "recv", "recipient": name}) + "\n").encode())

    data = b""
    while b"\n" not in data:
        chunk = sock.recv(65536)
        if not chunk:
            print(f"[{name}] Connection closed before batch arrived.", file=sys.stderr)
            return
        data += chunk
    sock.close()

    response = json.loads(data.split(b"\n")[0].decode())
    if response.get("type") != "batch":
        print(f"[{name}] Unexpected response: {response}", file=sys.stderr)
        return

    messages = response["messages"]
    mine = [m for m in messages if m.get("to") == name]

    print(f"[{name}] Batch arrived — {len(messages)} messages total, {len(mine)} addressed to you.\n")

    for msg in messages:
        if show_all or msg.get("to") == name:
            tag = "→ YOU" if msg.get("to") == name else "     "
            print(f"  {tag}  from={msg['from']!r:12s}  to={msg['to']!r:12s}  body={msg['body']!r}")

    if not mine:
        print(f"  (no messages addressed to {name!r} in this batch)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Mix batch receiver")
    parser.add_argument("--name",     required=True, help="Your recipient pseudonym")
    parser.add_argument("--host",     default="127.0.0.1")
    parser.add_argument("--port",     type=int, default=9000)
    parser.add_argument("--show-all", action="store_true",
                        help="Print all messages in the batch, not just yours")
    args = parser.parse_args()
    receive(args.host, args.port, args.name, args.show_all)


if __name__ == "__main__":
    main()
