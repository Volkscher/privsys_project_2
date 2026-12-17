# Lab 8: Running an N-1 Attack

## Overview
This directory contains the Lab 8 threshold mix simulation:
* `mix_server.py` — Provided threshold mix server (port `9000`, default threshold `5`).
* `proxy.py` — Provided intercept proxy (port `9001`) that forwards/drops messages based on HTTP decisions from `attack_server.py` and forwards batch notifications.
* `receiver.py` — Provided batch receiver.
* `client.py` — Mix client that connects over TCP, sends a single JSON `send` message, and prints the `ok`/`error` response.
* `attack_server.py` — Flask HTTP attack server (port `8080`) exposing `POST /message` and `POST /batch`, dropping non-victim messages until the target `victim` message is forwarded, then flooding the mix directly on port `9000` with `threshold - 1` dummy messages and subtracting them from `POST /batch` to isolate the victim.
* `attack_result.log` — Log output showing a successful N-1 attack (`VICTIM ISOLATED`).

## Prerequisites
Use the `lab8venv` environment (requires `flask`):
```powershell
.\Lab8\lab8venv\Scripts\python.exe --version
```
(Or on Linux: `pip install flask`.)

## How to Run
Open 6 terminals in `Lab8/`:

```bash
# Terminal 1: Threshold Mix
python mix_server.py --threshold 5

# Terminal 2: Attack Server (targeting alice)
python attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080

# Terminal 3: Intercept Proxy
python proxy.py --attack-url http://127.0.0.1:8080

# Terminal 4: Receiver (monitoring batch delivery)
python receiver.py --name bob --show-all

# Terminal 5: Honest senders (dropped by proxy/attack_server)
python client.py --name bob   --port 9001 --recipient carol --msg "hello"
python client.py --name carol --port 9001 --recipient dave  --msg "world"

# Terminal 6: Victim (forwarded, triggering N-1 dummy flood)
python client.py --name alice --port 9001 --recipient bob   --msg "my secret"
```

### Client Options (`client.py`)
* `--name` (required): Sender pseudonym (`from`).
* `--recipient` / `--to` (required): Recipient pseudonym (`to`).
* `--msg` / `--message` (required): Message body (`body`).
* `--host` (default: `127.0.0.1`)
* `--port` (default: `9001` for proxy; use `9000` to connect directly to `mix_server.py`).

### Attack Server Options (`attack_server.py`)
* `--victim` (required): Target sender pseudonym to isolate.
* `--threshold` (default: `5`): Mix threshold $N$ (injects $N - 1$ dummies).
* `--mix-host` / `--mix-port` (defaults: `127.0.0.1:9000`)
* `--host` / `--port` (defaults: `127.0.0.1:8080`)
