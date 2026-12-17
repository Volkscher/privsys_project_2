# Part 3: Defending Against the N-1 Attack

## Overview

This directory implements and evaluates two false-traffic defense families against the Lab 8 N-1 attack, while keeping `proxy.py` and `attack_server.py` **completely unmodified** (matching Lab 8):

1. **Family 1 — Mix-Generated Dummy Messages (`--mode mix_dummy`):**
   * The mix acts as a **pool mix** (`--pool-keep 1`) and injects `--mix-dummies 3` synthetic cover messages into each flushed batch, with `from` redacted to `"anonymous"` on emission.
   * Because real client messages (`client.py`), mix cover dummies, and heartbeats all share a fixed-length 128-character base64 authenticated opaque envelope (`envelope.py`), the attacker cannot distinguish real messages from mix dummies in `POST /batch` by length, syntax, or sender field.
   * **Result:** The attacker sees `3` unidentifiable non-dummy-pool messages in Batch #1 instead of `1` (`VICTIM ISOLATED` never triggers: **0% attack success** vs. **100%** baseline).
   * **Limitation (for report discussion):** Because `to` remains in plaintext for receiver routing in Lab 8's protocol, an attacker targeting a specific `(victim, recipient)` pair could still observe recipient frequencies over multiple rounds—though adding mix dummies addressed to all active recipients (`alice,bob,carol,dave,eve`) masks single-batch isolation.

2. **Family 2 — Authenticated Heartbeat (Loop) Messages (`--mode heartbeat`):**
   * `heartbeat_sender.py` periodically sends authenticated opaque loop tokens through the untrusted proxy (`:9001`) using ordinary sender/recipient pseudonyms (`bob`, `carol`, `dave`, `eve`) and registers each expected `hb_id` with the mix's internal control channel (`:9002`).
   * Before flushing a full pool, `mix_server.py` checks that heartbeats are fresh (`--hb-stale-sec`). When the attacker drops non-victim traffic, consecutive heartbeats expire (`--hb-grace`, `--hb-misses 2`), triggering `[ALERT] N-1 ATTACK DETECTED!` and halting batch emission (`--hb-action halt`, or flooding cover via `--hb-action pad`).
   * **Result:** **0% attack success**, mean detection time **1.101s**, and **0% false alarms** when honest senders are slow (`send_delay=0.45s`, `jitter_max=0.25s`).

3. **Combined Mode (`--mode combined`):**
   * Runs both defenses simultaneously: **0% attack success**, **1.086s** mean detection time.

---

## Files
* `proxy.py`, `attack_server.py` — Unmodified Lab 8 adversary components.
* `envelope.py` — Fixed-size (128-char base64 = 96 bytes) authenticated opaque payload helper (stdlib `hashlib`/`hmac`).
* `mix_server.py` — Defended mix server (`--mode baseline|mix_dummy|heartbeat|combined`).
* `client.py` — Mix client sealing messages with `envelope.py` (or `--plaintext` for baseline).
* `receiver.py` — Mix receiver authenticating/unsealing messages and discarding undecryptable mix cover dummies.
* `heartbeat_sender.py` — Loop-traffic heartbeat generator routing through `:9001`.
* `eval_part3.py` — Automated benchmark running all 4 modes + slow-honest false-alarm tests, saving JSON, plots, and full component logs.

---

## How to Run

### Automated Evaluation (All Modes + Logs + Plot)
From the repository root (`privsys_project_2/`):
```bash
python Proj2/part3_n1_defense/eval_part3.py --trials 3
```
Outputs are written to `Proj2/part3_n1_defense/part3_results/` (`part3_results.json`, `part3_summary.png`, and `logs/`).

### Manual Multi-Terminal Run (Example: Heartbeat Defense)
```bash
# Terminal 1: Mix (heartbeat mode)
python Proj2/part3_n1_defense/mix_server.py --mode heartbeat --threshold 5 --hb-grace 0.7 --hb-misses 2

# Terminal 2: Unmodified Attack Server
python Proj2/part3_n1_defense/attack_server.py --victim alice --threshold 5 --mix-port 9000 --port 8080

# Terminal 3: Unmodified Proxy
python Proj2/part3_n1_defense/proxy.py --attack-url http://127.0.0.1:8080

# Terminal 4: Heartbeat Loop Sender (routes through proxy :9001)
python Proj2/part3_n1_defense/heartbeat_sender.py --interval 0.35

# Terminal 5: Receiver
python Proj2/part3_n1_defense/receiver.py --name bob --show-all

# Terminal 6: Honest Clients + Victim (through proxy :9001)
python Proj2/part3_n1_defense/client.py --name bob   --port 9001 --recipient carol --msg "hello"
python Proj2/part3_n1_defense/client.py --name carol --port 9001 --recipient dave  --msg "world"
python Proj2/part3_n1_defense/client.py --name alice --port 9001 --recipient bob   --msg "my secret"
```

---

## Observed Results (`threshold = 5`, `3` trials/mode)

| Mode | Attack Success | Detection Time | Mean Honest Latency | Extra Msg Overhead | Slow-Honest False Alarm |
|---|---:|---:|---:|---:|---:|
| `baseline` (Lab 8) | 100.0% | N/A | 0.374s | 0% | N/A |
| `mix_dummy` (`+3` dummies, `keep=1`) | **0.0%** | N/A | 0.432s | 60% (`6` dummies / `10` real) | N/A |
| `heartbeat` (loop `0.35s`, `misses=2`) | **0.0%** | **1.101s** | 0.361s | 70% (`7` HBs / `10` real) | **0.0%** |
| `combined` | **0.0%** | **1.086s** | 0.432s | 130% (`13` / `10` real) | N/A |
