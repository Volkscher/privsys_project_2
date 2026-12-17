"""
client.py — Mix Client (Part 3)
================================
Sends a single JSON message to the mix (or intercept proxy) and prints the
ok/error response. By default, wraps (from, body) inside a fixed-length
authenticated opaque envelope for the recipient so message lengths and body
contents match mix cover traffic and heartbeat loop traffic.

Pass --plaintext for unmodified Lab 8 plaintext baseline tests.

Usage:
    python client.py --name alice --port 9001 --recipient bob --msg "my secret"
    python client.py --name alice --port 9001 --recipient bob --msg "my secret" --plaintext
"""

import argparse
import json
import socket

from envelope import DEFAULT_DEMO_SECRET, seal_user_message

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 9001


def send_message(
    host: str,
    port: int,
    name: str,
    recipient: str,
    msg: str,
    plaintext: bool = False,
    secret: str = DEFAULT_DEMO_SECRET,
) -> dict:
    wire_body = msg if plaintext else seal_user_message(name, recipient, msg, secret=secret)
    payload = {"type": "send", "from": name, "to": recipient, "body": wire_body}

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.connect((host, port))
        sock.sendall((json.dumps(payload) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk

    if not data:
        raise ConnectionError("Mix/proxy closed connection without responding")
    response = json.loads(data.split(b"\n")[0].decode())
    print(f"[{name}] Sent to {recipient!r} -> response: {response}")
    return response


def main() -> None:
    parser = argparse.ArgumentParser(description="Defended mixnet client")
    parser.add_argument("--name", required=True, help="Your sender pseudonym")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--recipient", "--to", dest="recipient", required=True)
    parser.add_argument("--msg", "--message", dest="msg", required=True)
    parser.add_argument("--plaintext", action="store_true", help="Send raw plaintext body (Lab 8 baseline)")
    parser.add_argument("--secret", default=DEFAULT_DEMO_SECRET)
    args = parser.parse_args()

    send_message(
        host=args.host,
        port=args.port,
        name=args.name,
        recipient=args.recipient,
        msg=args.msg,
        plaintext=args.plaintext,
        secret=args.secret,
    )


if __name__ == "__main__":
    main()
