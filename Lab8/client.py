"""
client.py — Threshold Mix Client
=================================
Sends a single JSON message to the threshold mix (or intercept proxy)
and prints the ok/error response.

Usage:
    python client.py --name alice --port 9001 --send bob "my secret"
    python client.py --name alice --recipient bob --msg "my secret"
    python client.py --name alice --port 9001 --to bob --msg "my secret"
"""

import argparse
import json
import socket

DEFAULT_PORT = 9001
DEFAULT_HOST = "127.0.0.1"


class Client:
    @staticmethod
    def send_message(
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        name: str = "",
        msg: str = "",
        recipient: str = "",
    ) -> dict:
        payload = {"type": "send", "from": name, "to": recipient, "body": msg}
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
            client_socket.connect((host, port))
            client_socket.sendall((json.dumps(payload) + "\n").encode())

            data = b""
            while b"\n" not in data:
                chunk = client_socket.recv(4096)
                if not chunk:
                    break
                data += chunk

        if not data:
            raise ConnectionError("Server closed connection without responding")

        response = json.loads(data.split(b"\n")[0].decode())
        print(f"[{name}] Sent to {recipient!r} -> response: {response}")
        return response


def main() -> None:
    parser = argparse.ArgumentParser(description="Threshold mix client")
    parser.add_argument("--name", required=True, help="Your sender pseudonym")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--send", nargs=2, metavar=("RECIPIENT", "MSG"), help="Recipient and message")
    parser.add_argument("--recipient", "--to", dest="recipient", help="Who the message is for")
    parser.add_argument("--msg", "--message", dest="msg", help="Message contents")

    args = parser.parse_args()
    if args.send:
        recipient, msg = args.send
    elif args.recipient and args.msg is not None:
        recipient, msg = args.recipient, args.msg
    else:
        parser.error("Provide either --send RECIPIENT MSG or both --recipient and --msg")

    Client.send_message(
        host=args.host,
        port=args.port,
        name=args.name,
        recipient=recipient,
        msg=msg,
    )


if __name__ == "__main__":
    main()
