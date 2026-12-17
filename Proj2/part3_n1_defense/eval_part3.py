"""
eval_part3.py — Automated Evaluation Harness for Part 3 N-1 Defenses
======================================================================
Runs the unmodified Lab 8 `proxy.py` and `attack_server.py` against:
  1. baseline   : Undefended Lab 8 ThresholdMix (plaintext).
  2. mix_dummy  : Family 1 — Pool-Mix + Mix-Generated Cover Dummies.
  3. heartbeat  : Family 2 — Authenticated Heartbeat Loop + pre-flush gate.
  4. combined   : Both Family 1 and Family 2 together.
  5. slow_honest: Heartbeat defense with NO attacker, slow honest senders & jitter
                  (measures false-alarm rate).

Saves:
  - part3_results/part3_results.json
  - part3_results/part3_summary.png
  - part3_results/logs/<scenario>_*.log  (deliverable logs of attack failing/detected)

Usage:
    python Proj2/part3_n1_defense/eval_part3.py
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
import matplotlib.pyplot as plt
import numpy as np

DIR = Path(__file__).resolve().parent
DEFAULT_OUT_DIR = DIR / "part3_results"
THRESHOLD = 5
MIX_PORT = 9000
PROXY_PORT = 9001
CONTROL_PORT = 9002
ATTACK_PORT = 8080


def wait_port(host: str, port: int, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Port {host}:{port} did not open within {timeout}s")


def query_mix_stats(host: str = "127.0.0.1", port: int = CONTROL_PORT) -> dict:
    with socket.create_connection((host, port), timeout=2.0) as s:
        s.sendall((json.dumps({"type": "stats"}) + "\n").encode())
        data = b""
        while b"\n" not in data:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    resp = json.loads(data.split(b"\n")[0].decode())
    return resp.get("stats", {})


def terminate_procs(procs: list[tuple[str, subprocess.Popen]]) -> dict[str, str]:
    outputs = {}
    for _, p in procs:
        if p.poll() is None:
            p.terminate()
    for name, p in procs:
        try:
            out, _ = p.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            p.kill()
            out, _ = p.communicate()
        outputs[name] = out
    return outputs


def parse_attack_success(attack_log: str) -> tuple[int, int]:
    """Return (batches_observed, isolated_victim_count) from attack_server stdout."""
    batches = re.findall(r"ATTACK RESULT \(Batch #\d+\).*?(?=\n={10,}|\Z)", attack_log, flags=re.S)
    isolated = sum(1 for b in batches if "VICTIM ISOLATED:" in b)
    return len(batches), isolated


def send_client_msg(py: str, sender: str, recipient: str, msg: str, plaintext: bool) -> None:
    cmd = [
        py, str(DIR / "client.py"),
        "--name", sender, "--port", str(PROXY_PORT),
        "--recipient", recipient, "--msg", msg,
    ]
    if plaintext:
        cmd.append("--plaintext")
    subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True)


def run_attack_trial(
    py: str,
    mode: str,
    trial_idx: int,
    mix_dummies: int = 3,
    pool_keep: int = 1,
    hb_interval: float = 0.35,
    hb_grace: float = 0.7,
    hb_misses: int = 2,
    hb_stale: float = 1.0,
    hb_action: str = "halt",
    save_logs_dir: Path | None = None,
) -> dict:
    procs: list[tuple[str, subprocess.Popen]] = []
    plaintext = (mode == "baseline")
    use_hb = mode in ("heartbeat", "combined")

    try:
        mix_cmd = [
            py, "-u", str(DIR / "mix_server.py"),
            "--mode", mode,
            "--threshold", str(THRESHOLD),
            "--mix-dummies", str(mix_dummies),
            "--pool-keep", str(pool_keep),
            "--hb-grace", str(hb_grace),
            "--hb-misses", str(hb_misses),
            "--hb-stale-sec", str(hb_stale),
            "--hb-action", hb_action,
        ]
        mix = subprocess.Popen(mix_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        procs.append(("mix", mix))
        wait_port("127.0.0.1", MIX_PORT)
        wait_port("127.0.0.1", CONTROL_PORT)

        atk = subprocess.Popen(
            [py, "-u", str(DIR / "attack_server.py"), "--victim", "alice", "--threshold", str(THRESHOLD), "--mix-port", str(MIX_PORT), "--port", str(ATTACK_PORT)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
        )
        procs.append(("attack", atk))
        wait_port("127.0.0.1", ATTACK_PORT)

        proxy = subprocess.Popen(
            [py, "-u", str(DIR / "proxy.py"), "--attack-url", f"http://127.0.0.1:{ATTACK_PORT}"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
        )
        procs.append(("proxy", proxy))
        wait_port("127.0.0.1", PROXY_PORT)

        recv = subprocess.Popen(
            [py, "-u", str(DIR / "receiver.py"), "--name", "bob", "--show-all", "--timeout", "4.0"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
        )
        procs.append(("receiver", recv))
        time.sleep(0.3)

        if use_hb:
            hb = subprocess.Popen(
                [py, "-u", str(DIR / "heartbeat_sender.py"), "--interval", str(hb_interval)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            )
            procs.append(("heartbeat", hb))
            time.sleep(hb_interval + 0.25)  # allow initial heartbeat to establish freshness

        # Send honest traffic + victim message through the proxy
        traffic = [
            ("bob", "carol", "hello"),
            ("carol", "dave", "world"),
            ("alice", "bob", "my secret"),
            ("dave", "alice", "ping"),
            ("eve", "bob", "test"),
        ]
        # In pool_keep > 0 modes, send a second round so kept messages can flush in normal eval,
        # or observe the single attacked batch
        for s, r, b in traffic:
            send_client_msg(py, s, r, b, plaintext=plaintext)
            time.sleep(0.12)

        if use_hb:
            # Wait long enough for hb_misses heartbeats to expire and trigger detection
            time.sleep(hb_grace + hb_misses * hb_interval + 0.6)
        else:
            time.sleep(1.0)

        stats = query_mix_stats()
    finally:
        outputs = terminate_procs(procs)

    if save_logs_dir is not None and trial_idx == 0:
        save_logs_dir.mkdir(parents=True, exist_ok=True)
        for name, text in outputs.items():
            (save_logs_dir / f"{mode}_{name}.log").write_text(text, encoding="utf-8")

    n_batches, isolated = parse_attack_success(outputs.get("attack", ""))
    attack_succeeded = isolated > 0
    return {
        "mode": mode,
        "trial": trial_idx,
        "attack_succeeded": attack_succeeded,
        "isolated_batches": isolated,
        "batches_seen_by_attacker": n_batches,
        "mix_stats": stats,
    }


def run_honest_overhead_trial(
    py: str,
    mode: str,
    mix_dummies: int = 3,
    pool_keep: int = 1,
    hb_interval: float = 0.5,
    hb_grace: float = 1.2,
    hb_misses: int = 2,
    hb_stale: float = 1.5,
    send_delay: float = 0.1,
    jitter_max: float = 0.0,
) -> dict:
    """Run 10 honest messages WITHOUT attack_server (proxy fails open -> forward) to measure latency & false alarms."""
    procs: list[tuple[str, subprocess.Popen]] = []
    plaintext = (mode == "baseline")
    use_hb = mode in ("heartbeat", "combined")

    try:
        mix_cmd = [
            py, "-u", str(DIR / "mix_server.py"),
            "--mode", mode,
            "--threshold", str(THRESHOLD),
            "--mix-dummies", str(mix_dummies),
            "--pool-keep", str(pool_keep),
            "--hb-grace", str(hb_grace),
            "--hb-misses", str(hb_misses),
            "--hb-stale-sec", str(hb_stale),
        ]
        mix = subprocess.Popen(mix_cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
        procs.append(("mix", mix))
        wait_port("127.0.0.1", MIX_PORT)
        wait_port("127.0.0.1", CONTROL_PORT)

        if use_hb:
            hb = subprocess.Popen(
                [py, "-u", str(DIR / "heartbeat_sender.py"), "--interval", str(hb_interval), "--proxy-port", str(MIX_PORT), "--jitter-max", str(jitter_max)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
            )
            procs.append(("heartbeat", hb))
            time.sleep(hb_interval + 0.2)

        # Send 10 honest messages directly to mix (no attack)
        senders = ["alice", "bob", "carol", "dave", "eve"]
        for i in range(10):
            s = senders[i % len(senders)]
            r = senders[(i + 1) % len(senders)]
            wire_body = f"honest-{i}" if plaintext else None
            cmd = [py, str(DIR / "client.py"), "--name", s, "--port", str(MIX_PORT), "--recipient", r, "--msg", f"honest-{i}"]
            if plaintext:
                cmd.append("--plaintext")
            subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=True)
            time.sleep(send_delay)

        if use_hb:
            time.sleep(hb_interval + 0.4)
        else:
            time.sleep(0.3)

        stats = query_mix_stats()
    finally:
        terminate_procs(procs)

    return stats


def plot_part3(attack_summary: dict, honest_summary: dict, out_path: Path) -> None:
    modes = ["baseline", "mix_dummy", "heartbeat", "combined"]
    labels = ["Baseline\n(Lab 8)", "Mix Dummies\n(+Pool)", "Heartbeat\nLoop", "Combined"]
    colors = ["tab:red", "tab:blue", "tab:orange", "tab:green"]

    fig, (ax1, ax2, ax3) = plt.subplots(1, 3, figsize=(14.5, 4.5), constrained_layout=True)

    succ_rates = [attack_summary[m]["attack_success_rate"] * 100 for m in modes]
    bars1 = ax1.bar(labels, succ_rates, color=colors, alpha=0.88)
    ax1.set_title("N-1 Attack Success Rate")
    ax1.set_ylabel("Victim Isolation Rate (%)")
    ax1.set_ylim(0, 115)
    ax1.grid(axis="y", alpha=0.3)
    for b, v in zip(bars1, succ_rates):
        ax1.text(b.get_x() + b.get_width() / 2, v + 3, f"{v:.0f}%", ha="center", fontsize=9)

    latencies = [honest_summary[m]["mean_latency_sec"] for m in modes]
    bars2 = ax2.bar(labels, latencies, color=colors, alpha=0.88)
    ax2.set_title("Honest Sender Mean Latency (No Attack)")
    ax2.set_ylabel("Latency (seconds)")
    ax2.set_ylim(0, max(latencies) * 1.3 + 0.1)
    ax2.grid(axis="y", alpha=0.3)
    for b, v in zip(bars2, latencies):
        ax2.text(b.get_x() + b.get_width() / 2, v + 0.02, f"{v:.2f}s", ha="center", fontsize=9)

    extra_pct = [honest_summary[m]["extra_msg_overhead_pct"] for m in modes]
    bars3 = ax3.bar(labels, extra_pct, color=colors, alpha=0.88)
    ax3.set_title("Message Overhead (No Attack, 10 Real Msgs)")
    ax3.set_ylabel("Extra Messages (% of real)")
    ax3.set_ylim(0, max(extra_pct) * 1.25 + 10)
    ax3.grid(axis="y", alpha=0.3)
    for b, v in zip(bars3, extra_pct):
        ax3.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.0f}%", ha="center", fontsize=9)

    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Part 3 N-1 Defenses")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    logs_dir = out_dir / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)
    py = sys.executable

    modes = ["baseline", "mix_dummy", "heartbeat", "combined"]
    attack_summary = {}
    honest_summary = {}

    print("=== Running Attack Trials (against unmodified proxy.py + attack_server.py) ===")
    for mode in modes:
        trials = []
        for t in range(args.trials):
            res = run_attack_trial(py, mode, t, save_logs_dir=logs_dir)
            trials.append(res)
        succ_rate = float(np.mean([r["attack_succeeded"] for r in trials]))
        det_times = [r["mix_stats"]["detection_time_sec"] for r in trials if r["mix_stats"].get("detection_time_sec") is not None]
        attack_summary[mode] = {
            "trials": trials,
            "attack_success_rate": succ_rate,
            "mean_detection_time_sec": float(np.mean(det_times)) if det_times else None,
        }
        det_str = f"{attack_summary[mode]['mean_detection_time_sec']:.3f}s" if det_times else "N/A"
        print(f"  {mode:<12} attack_success={succ_rate*100:5.1f}% | mean_detection_time={det_str}")

    print("\n=== Running Honest-Traffic Overhead Trials (10 real msgs, no attacker) ===")
    for mode in modes:
        stats = run_honest_overhead_trial(py, mode)
        extra_msgs = stats["mix_dummies_sent"] + stats["hb_received"]
        overhead_pct = 100.0 * extra_msgs / 10.0
        honest_summary[mode] = {
            "stats": stats,
            "extra_msgs": extra_msgs,
            "extra_msg_overhead_pct": overhead_pct,
            "mean_latency_sec": stats["mean_latency_sec"],
            "false_alarm": stats["attack_detected"],
        }
        print(
            f"  {mode:<12} mean_lat={stats['mean_latency_sec']:.3f}s | "
            f"extra_msgs={extra_msgs} ({overhead_pct:.0f}%) | false_alarm={stats['attack_detected']}"
        )

    print("\n=== Running Slow-Honest-Traffic False-Alarm Test (heartbeat mode) ===")
    slow_trials = []
    for t in range(args.trials):
        s_stats = run_honest_overhead_trial(
            py, "heartbeat", send_delay=0.45, jitter_max=0.25,
            hb_interval=0.5, hb_grace=1.2, hb_misses=2, hb_stale=1.5,
        )
        slow_trials.append(s_stats)
    false_alarm_rate = float(np.mean([s["attack_detected"] for s in slow_trials]))
    print(f"  slow_honest  trials={args.trials} | false_alarm_rate={false_alarm_rate*100:.1f}%")

    plot_path = out_dir / "part3_summary.png"
    plot_part3(attack_summary, honest_summary, plot_path)

    results_path = out_dir / "part3_results.json"
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "attack_summary": attack_summary,
                "honest_summary": honest_summary,
                "slow_honest_false_alarm_rate": false_alarm_rate,
                "slow_honest_trials": slow_trials,
            },
            f,
            indent=2,
        )
    print(f"\nSaved:\n  - {results_path}\n  - {plot_path}\n  - {logs_dir}/")


if __name__ == "__main__":
    main()
