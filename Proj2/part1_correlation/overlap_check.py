import argparse
import json
import os
import sys
import time
from pathlib import Path
import numpy as np
from scipy.stats import spearmanr
import matplotlib.pyplot as plt

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from Proj2.part1_correlation.eval_part1 import (
    NUM_CLIENTS,
    DEFAULT_PCAP_DIR,
    DEFAULT_OUT_DIR,
    load_host_ips,
    extract_client_flow,
    extract_exit_flows,
    time_binned_spearman,
    evaluate_matrix,
)

DEFAULT_CACHE = os.path.join(DEFAULT_OUT_DIR, "flows_cache.npz")


def load_or_parse_flows(
    pcap_dir: str,
    cache_path: str,
    direction: str = "both",
    start_time: float = 1490.0,
    rebuild: bool = False,
) -> tuple[dict[int, tuple[np.ndarray, np.ndarray]], dict[int, tuple[np.ndarray, np.ndarray]]]:
    if os.path.exists(cache_path) and not rebuild:
        t0 = time.time()
        data = np.load(cache_path)
        client_flows = {
            i: (data[f"c{i}_ts"], data[f"c{i}_len"]) for i in range(1, NUM_CLIENTS + 1)
        }
        exit_flows = {
            i: (data[f"e{i}_ts"], data[f"e{i}_len"]) for i in range(1, NUM_CLIENTS + 1)
        }
        print(f"Loaded parsed flows from cache ({cache_path}) in {time.time() - t0:.2f}s.\n")
        return client_flows, exit_flows

    t0 = time.time()
    relay_ips, server_ips = load_host_ips(pcap_dir)
    print(f"No cache found — parsing PCAPs in '{pcap_dir}' (one-time ~60s step)...")

    client_flows = {}
    for i in range(1, NUM_CLIENTS + 1):
        p = os.path.join(pcap_dir, f"torclient{i}.pcap")
        client_flows[i] = extract_client_flow(p, relay_ips, direction=direction, start_time=start_time)

    exit_pcaps = [
        os.path.join(pcap_dir, "exit1.pcap"),
        os.path.join(pcap_dir, "exit2.pcap"),
    ]
    exit_flows = extract_exit_flows(exit_pcaps, server_ips, direction=direction, start_time=start_time)

    os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
    payload = {}
    for i in range(1, NUM_CLIENTS + 1):
        payload[f"c{i}_ts"], payload[f"c{i}_len"] = client_flows[i]
        payload[f"e{i}_ts"], payload[f"e{i}_len"] = exit_flows[i]
    np.savez_compressed(cache_path, **payload)
    print(f"Parsed and cached flows to '{cache_path}' in {time.time() - t0:.1f}s.\n")
    return client_flows, exit_flows


def spearman_on_window(
    c_ts: np.ndarray,
    e_ts: np.ndarray,
    t_lo: float,
    t_hi: float,
    bin_size: float,
    max_lag_sec: float,
) -> tuple[float, float, bool]:
    """Return (best_rho, best_lag_sec, valid_window) using equal-width bins inside [t_lo, t_hi]."""
    n_bins = int(np.floor((t_hi - t_lo) / bin_size))
    if n_bins < 10:
        return 0.0, 0.0, False

    edges = t_lo + np.arange(n_bins + 1, dtype=np.float64) * bin_size
    c_hist, _ = np.histogram(c_ts, bins=edges)
    e_hist, _ = np.histogram(e_ts, bins=edges)

    max_lag_bins = int(round(max_lag_sec / bin_size))
    best_rho = -1.0
    best_lag_bins = 0
    found = False

    for lag in range(-max_lag_bins, max_lag_bins + 1):
        if n_bins - abs(lag) < 5:
            continue
        if lag > 0:
            a, b = c_hist[:-lag], e_hist[lag:]
        elif lag < 0:
            a, b = c_hist[-lag:], e_hist[:lag]
        else:
            a, b = c_hist, e_hist

        if np.std(a) == 0.0 or np.std(b) == 0.0:
            continue
        rho = float(spearmanr(a, b)[0])
        if not np.isnan(rho) and (not found or rho > best_rho):
            best_rho = rho
            best_lag_bins = lag
            found = True

    if not found:
        return 0.0, 0.0, False
    return best_rho, best_lag_bins * bin_size, True


def evaluate_mode(
    label: str,
    client_flows: dict[int, tuple[np.ndarray, np.ndarray]],
    exit_flows: dict[int, tuple[np.ndarray, np.ndarray]],
    mode: str,
    bin_size: float,
    max_lag_sec: float,
    global_window: tuple[float, float] | None = None,
) -> dict:
    mat = np.zeros((NUM_CLIENTS, NUM_CLIENTS), dtype=np.float64)
    lags = np.zeros((NUM_CLIENTS, NUM_CLIENTS), dtype=np.float64)
    skipped = 0

    for i in range(1, NUM_CLIENTS + 1):
        c_ts = client_flows[i][0]
        for j in range(1, NUM_CLIENTS + 1):
            e_ts = exit_flows[j][0]
            if len(c_ts) == 0 or len(e_ts) == 0:
                skipped += 1
                continue

            if mode == "full":
                mat[i - 1, j - 1] = time_binned_spearman(
                    c_ts, e_ts, bin_size=bin_size, max_lag_sec=max_lag_sec
                )
            elif mode == "pairwise":
                t_lo = max(float(c_ts[0]), float(e_ts[0]))
                t_hi = min(float(c_ts[-1]), float(e_ts[-1]))
                rho, lag_s, ok = spearman_on_window(c_ts, e_ts, t_lo, t_hi, bin_size, max_lag_sec)
                mat[i - 1, j - 1] = rho
                lags[i - 1, j - 1] = lag_s
                if not ok:
                    skipped += 1
            elif mode == "global":
                assert global_window is not None
                rho, lag_s, ok = spearman_on_window(
                    c_ts, e_ts, global_window[0], global_window[1], bin_size, max_lag_sec
                )
                mat[i - 1, j - 1] = rho
                lags[i - 1, j - 1] = lag_s
                if not ok:
                    skipped += 1

    res = evaluate_matrix(label, mat)
    res["skipped_pairs"] = int(skipped)
    if mode != "full":
        eye = np.eye(NUM_CLIENTS, dtype=bool)
        res["pos_mean_abs_lag_sec"] = float(np.mean(np.abs(lags[eye])))
        res["neg_mean_abs_lag_sec"] = float(np.mean(np.abs(lags[~eye])))
    return res


def print_table(title: str, results: list[dict]) -> None:
    print(f"\n=== {title} ===")
    print("=" * 96)
    print(f"{'Window / Setting':<34} {'Top-1':>11} {'AUC':>7} {'Pos Mean':>9} {'Neg Mean':>9} {'TPR@5%':>7} {'Skip':>5}")
    print("-" * 96)
    for r in results:
        print(
            f"{r['name']:<34} "
            f"{r['top1_hits']:2d}/{NUM_CLIENTS} ({r['top1_acc']*100:4.0f}%) "
            f"{r['auc']:7.4f} "
            f"{r['mean_pos']:9.4f} "
            f"{r['mean_neg']:9.4f} "
            f"{r['tpr_at_fpr_05']:7.2f} "
            f"{r['skipped_pairs']:5d}"
        )
    print("=" * 96)


def print_spans(client_flows: dict, exit_flows: dict) -> tuple[float, float]:
    print("Flow active spans (seconds):")
    all_starts, all_ends = [], []
    for i in range(1, NUM_CLIENTS + 1):
        c_ts = client_flows[i][0]
        e_ts = exit_flows[i][0]
        all_starts.extend([float(c_ts[0]), float(e_ts[0])])
        all_ends.extend([float(c_ts[-1]), float(e_ts[-1])])
        print(
            f"  #{i:<2d}  client: {c_ts[0]:7.1f}-{c_ts[-1]:7.1f}s ({c_ts[-1]-c_ts[0]:5.1f}s, {len(c_ts):6d} pkts)"
            f" | exit: {e_ts[0]:7.1f}-{e_ts[-1]:7.1f}s ({e_ts[-1]-e_ts[0]:5.1f}s, {len(e_ts):6d} pkts)"
        )
    g_lo = max(all_starts)
    g_hi = min(all_ends)
    print(f"\nGlobal common overlap across all 20 flows: [{g_lo:.1f}s, {g_hi:.1f}s] (duration = {g_hi - g_lo:.1f}s)")
    return g_lo, g_hi


def plot_results(
    mode_results: list[dict],
    sweep_bins: list[float],
    sweep_results: list[dict],
    out_path: str,
) -> None:
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6), constrained_layout=True)

    styles = [("--", "tab:blue"), ("-", "tab:green"), ("-.", "tab:orange")]
    for res, (ls, col) in zip(mode_results, styles):
        ax1.plot(
            res["fprs"],
            res["tprs"],
            linestyle=ls,
            color=col,
            linewidth=2.0,
            label=f"{res['name']} (AUC={res['auc']:.3f})",
        )
    ax1.plot([0, 1], [0, 1], color="gray", linestyle=":", linewidth=1.2, label="Random guess")
    ax1.set_title("ROC: Full-Span vs. Overlap Windows")
    ax1.set_xlabel("False Positive Rate (FPR)")
    ax1.set_ylabel("True Positive Rate (TPR)")
    ax1.set_xlim(-0.02, 1.02)
    ax1.set_ylim(-0.02, 1.02)
    ax1.grid(alpha=0.3)
    ax1.legend(loc="lower right", fontsize=8.5)

    pos_means = [r["mean_pos"] for r in sweep_results]
    neg_means = [r["mean_neg"] for r in sweep_results]
    x = np.arange(len(sweep_bins))
    w = 0.36
    ax2.bar(x - w / 2, pos_means, width=w, color="tab:green", label="True pairs (mean ρ)")
    ax2.bar(x + w / 2, neg_means, width=w, color="tab:red", alpha=0.8, label="False pairs (mean ρ)")
    for xi, r in zip(x, sweep_results):
        ax2.text(xi, max(r["mean_pos"], 0) + 0.03, f"Top-1:\n{r['top1_hits']}/{NUM_CLIENTS}", ha="center", fontsize=8)
    ax2.set_xticks(x)
    ax2.set_xticklabels([f"{b}s" for b in sweep_bins])
    ax2.set_ylim(-0.05, 1.12)
    ax2.set_title("Pairwise-Overlap Spearman vs. Bin Width")
    ax2.set_xlabel("Bin width (Δt)")
    ax2.set_ylabel("Mean Spearman's ρ")
    ax2.grid(axis="y", alpha=0.3)
    ax2.legend(loc="upper right", fontsize=8.5)

    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Overlap-window sanity check + bin-size sweep for Part 1")
    parser.add_argument("--pcap-dir", default=DEFAULT_PCAP_DIR)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--cache", default=DEFAULT_CACHE)
    parser.add_argument("--rebuild-cache", action="store_true")
    parser.add_argument("--bin-size", type=float, default=0.5)
    parser.add_argument("--max-lag-sec", type=float, default=5.0)
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    client_flows, exit_flows = load_or_parse_flows(
        args.pcap_dir, args.cache, rebuild=args.rebuild_cache
    )
    g_lo, g_hi = print_spans(client_flows, exit_flows)
    global_ok = (g_hi - g_lo) >= 20.0

    # 1. Window-mode comparison at default bin_size (0.5s)
    mode_results = [
        evaluate_mode(f"Full-span ({args.bin_size}s)", client_flows, exit_flows, "full", args.bin_size, args.max_lag_sec),
        evaluate_mode(f"Pairwise overlap ({args.bin_size}s)", client_flows, exit_flows, "pairwise", args.bin_size, args.max_lag_sec),
    ]
    if global_ok:
        mode_results.append(
            evaluate_mode(
                f"Global overlap ({args.bin_size}s)",
                client_flows,
                exit_flows,
                "global",
                args.bin_size,
                args.max_lag_sec,
                global_window=(g_lo, g_hi),
            )
        )
    else:
        print(f"Skipping global overlap check: only {g_hi - g_lo:.1f}s shared (< 20s minimum).")

    print_table(f"Window Comparison (bin={args.bin_size}s, lag=+/-{args.max_lag_sec}s)", mode_results)

    print("\nWinning |lag| sanity check:")
    for r in mode_results[1:]:
        print(
            f"  {r['name']:<26} true pairs: {r['pos_mean_abs_lag_sec']:.2f}s"
            f" | false pairs: {r['neg_mean_abs_lag_sec']:.2f}s"
        )

    # 2. Bin-size sweep on pairwise overlap (and global overlap if valid)
    sweep_bins = [0.1, 0.25, 0.5, 1.0]
    sweep_pairwise = [
        evaluate_mode(f"Pairwise ({b}s)", client_flows, exit_flows, "pairwise", b, args.max_lag_sec)
        for b in sweep_bins
    ]
    print_table(f"Bin-Width Sweep — Pairwise Overlap (lag=+/-{args.max_lag_sec}s)", sweep_pairwise)

    sweep_global = []
    if global_ok:
        sweep_global = [
            evaluate_mode(
                f"Global ({b}s)",
                client_flows,
                exit_flows,
                "global",
                b,
                args.max_lag_sec,
                global_window=(g_lo, g_hi),
            )
            for b in sweep_bins
        ]
        print_table(f"Bin-Width Sweep — Global Overlap (lag=+/-{args.max_lag_sec}s)", sweep_global)

    out_png = os.path.join(args.out_dir, "part1_overlap_check.png")
    out_json = os.path.join(args.out_dir, "overlap_check.json")
    plot_results(mode_results, sweep_bins, sweep_pairwise, out_png)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "config": vars(args),
                "global_window": [g_lo, g_hi],
                "mode_results": mode_results,
                "sweep_pairwise": sweep_pairwise,
                "sweep_global": sweep_global,
            },
            f,
            indent=2,
        )
    print(f"\nSaved:\n  - {out_png}\n  - {out_json}\n  - {args.cache}")


if __name__ == "__main__":
    main()