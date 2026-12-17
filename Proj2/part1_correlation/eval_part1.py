import argparse
import json
import os
import re
import time
import numpy as np
from scipy.signal import fftconvolve
from scipy.stats import pearsonr, spearmanr
from scapy.all import IP, TCP, PcapReader
import matplotlib.pyplot as plt

NUM_CLIENTS = 10
ORPORT = 9111
HTTP_PORT = 80
DEFAULT_PCAP_DIR = "multi-pcaps"
DEFAULT_OUT_DIR = "part1_results"


def load_host_ips(pcap_dir: str) -> tuple[set[str], dict[int, str]]:
    """Read relay/exit IPs from host_ips.txt and map fileserver1..10 to 11.0.1.1..10."""
    relay_ips = set()
    ip_file = os.path.join(pcap_dir, "host_ips.txt")
    if os.path.exists(ip_file):
        with open(ip_file, "r", encoding="utf-8") as f:
            for line in f:
                m = re.match(r"^\[([a-zA-Z0-9_]+):([0-9.]+)\]$", line.strip())
                if m:
                    name, ip = m.group(1), m.group(2)
                    if name.startswith("relay") or name.startswith("exit"):
                        relay_ips.add(ip)

    if not relay_ips:
        # Fallback from Shadow multi-client log
        relay_ips = {f"11.0.0.{i}" for i in range(1, 7)}

    server_ips = {i: f"11.0.1.{i}" for i in range(1, NUM_CLIENTS + 1)}
    return relay_ips, server_ips


def extract_client_flow(
    pcap_path: str,
    relay_ips: set[str],
    orport: int = ORPORT,
    direction: str = "both",
    start_time: float = 1490.0,
) -> tuple[np.ndarray, np.ndarray]:
    """Extract sorted (timestamps, IP lengths) for client <-> Tor relay traffic."""
    records = []
    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            t = float(pkt.time)
            if t < start_time:
                continue
            ip = pkt[IP]
            tcp = pkt[TCP]
            is_out = (ip.dst in relay_ips and tcp.dport == orport)
            is_in = (ip.src in relay_ips and tcp.sport == orport)

            if direction == "out" and not is_out:
                continue
            if direction == "in" and not is_in:
                continue
            if direction == "both" and not (is_out or is_in):
                continue

            length = int(ip.len) if ip.len is not None else len(pkt)
            records.append((t, length))

    records.sort(key=lambda r: r[0])
    if not records:
        return np.array([], dtype=np.float64), np.array([], dtype=np.float64)
    arr = np.array(records, dtype=np.float64)
    return arr[:, 0], arr[:, 1]


def extract_exit_flows(
    exit_pcaps: list[str],
    server_ips: dict[int, str],
    http_port: int = HTTP_PORT,
    direction: str = "both",
    start_time: float = 1490.0,
) -> dict[int, tuple[np.ndarray, np.ndarray]]:
    """Merge exit1 + exit2 PCAPs and split ground-truth flows by fileserver IP."""
    ip_to_idx = {ip: idx for idx, ip in server_ips.items()}
    buckets: dict[int, list[tuple[float, int]]] = {
        i: [] for i in range(1, NUM_CLIENTS + 1)
    }

    for path in exit_pcaps:
        with PcapReader(path) as reader:
            for pkt in reader:
                if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                    continue
                t = float(pkt.time)
                if t < start_time:
                    continue
                ip = pkt[IP]
                tcp = pkt[TCP]

                idx = None
                if ip.dst in ip_to_idx and tcp.dport == http_port:
                    if direction in ("both", "out"):
                        idx = ip_to_idx[ip.dst]
                elif ip.src in ip_to_idx and tcp.sport == http_port:
                    if direction in ("both", "in"):
                        idx = ip_to_idx[ip.src]

                if idx is not None:
                    length = int(ip.len) if ip.len is not None else len(pkt)
                    buckets[idx].append((t, length))

    flows = {}
    for idx, recs in buckets.items():
        recs.sort(key=lambda r: r[0])
        if recs:
            arr = np.array(recs, dtype=np.float64)
            flows[idx] = (arr[:, 0], arr[:, 1])
        else:
            flows[idx] = (np.array([], dtype=np.float64), np.array([], dtype=np.float64))
    return flows


def pearson_baseline(x: np.ndarray, y: np.ndarray) -> float:
    """Naive Pearson's r on IPATs truncated to min(|x|, |y|)."""
    n = min(len(x), len(y))
    if n < 2:
        return 0.0
    xs, ys = x[:n], y[:n]
    if np.std(xs) == 0.0 or np.std(ys) == 0.0:
        return 0.0
    r = float(pearsonr(xs, ys)[0])
    return 0.0 if np.isnan(r) else r


def sliding_xcorr_pearson(x: np.ndarray, y: np.ndarray) -> float:
    """Exact sliding-window Pearson cross-correlation over all valid shifts k."""
    if len(x) > len(y):
        x, y = y, x
    m, n = len(x), len(y)
    if m < 2:
        return 0.0
    if m == n:
        return pearson_baseline(x, y)

    x_c = x - np.mean(x)
    norm_x = np.sqrt(np.sum(x_c * x_c))
    if norm_x <= 1e-18:
        return 0.0

    # Center y before cumsum to prevent catastrophic cancellation from long pauses
    y_c = y - np.mean(y)
    num = fftconvolve(y_c, x_c[::-1], mode="valid")

    cs = np.concatenate(([0.0], np.cumsum(y_c)))
    cs2 = np.concatenate(([0.0], np.cumsum(y_c * y_c)))
    win_sum = cs[m:] - cs[:-m]
    win_sum2 = cs2[m:] - cs2[:-m]
    win_var = np.maximum(win_sum2 - (win_sum * win_sum) / m, 0.0)
    denom = norm_x * np.sqrt(win_var)

    valid = denom > 1e-12
    if not np.any(valid):
        return 0.0

    corrs = num[valid] / denom[valid]
    corrs = np.clip(corrs, -1.0, 1.0)
    return float(np.max(corrs))


def time_binned_spearman(
    c_times: np.ndarray,
    e_times: np.ndarray,
    bin_size: float = 0.5,
    max_lag_sec: float = 5.0,
    c_weights: np.ndarray | None = None,
    e_weights: np.ndarray | None = None,
) -> float:
    """Time-binned packet/byte volume cross-correlation using Spearman's rho."""
    if len(c_times) == 0 or len(e_times) == 0:
        return 0.0

    t_start = min(c_times[0], e_times[0])
    t_end = max(c_times[-1], e_times[-1])
    num_bins = int(np.ceil((t_end - t_start) / bin_size)) + 1
    edges = t_start + np.arange(num_bins + 1, dtype=np.float64) * bin_size

    c_hist, _ = np.histogram(c_times, bins=edges, weights=c_weights)
    e_hist, _ = np.histogram(e_times, bins=edges, weights=e_weights)

    max_lag_bins = int(round(max_lag_sec / bin_size))
    best_rho = -1.0
    found = False

    for lag in range(-max_lag_bins, max_lag_bins + 1):
        if lag > 0:
            a, b = c_hist[:-lag], e_hist[lag:]
        elif lag < 0:
            a, b = c_hist[-lag:], e_hist[:lag]
        else:
            a, b = c_hist, e_hist

        if len(a) < 3 or np.std(a) == 0.0 or np.std(b) == 0.0:
            continue
        rho = float(spearmanr(a, b)[0])
        if not np.isnan(rho):
            if not found or rho > best_rho:
                best_rho = rho
                found = True

    return best_rho if found else 0.0


def compute_roc(pos: np.ndarray, neg: np.ndarray):
    all_scores = np.concatenate([pos, neg])
    thresholds = np.sort(np.unique(all_scores))[::-1]
    thresholds = np.concatenate(([thresholds[0] + 1e-9], thresholds, [thresholds[-1] - 1e-9]))
    fprs = np.array([np.mean(neg >= th) for th in thresholds], dtype=np.float64)
    tprs = np.array([np.mean(pos >= th) for th in thresholds], dtype=np.float64)
    trap = np.trapezoid if hasattr(np, "trapezoid") else np.trapz
    auc = float(trap(tprs, fprs))
    return fprs, tprs, thresholds, auc


def evaluate_matrix(name: str, mat: np.ndarray) -> dict:
    n = mat.shape[0]
    pos = np.diag(mat)
    neg = mat[~np.eye(n, dtype=bool)]

    top1_hits = 0
    for i in range(n):
        row = mat[i]
        # Count as hit only if true match strictly achieves row max (handles ties honestly)
        if row[i] == np.max(row) and np.sum(row == row[i]) == 1:
            top1_hits += 1
    top1_acc = top1_hits / n

    fprs, tprs, thresholds, auc = compute_roc(pos, neg)

    def tpr_at_fpr(alpha: float) -> float:
        mask = fprs <= alpha
        return float(np.max(tprs[mask])) if np.any(mask) else 0.0

    stats = {
        "name": name,
        "top1_hits": int(top1_hits),
        "top1_acc": float(top1_acc),
        "auc": auc,
        "mean_pos": float(np.mean(pos)),
        "std_pos": float(np.std(pos)),
        "mean_neg": float(np.mean(neg)),
        "std_neg": float(np.std(neg)),
        "tpr_at_fpr_01": tpr_at_fpr(0.01),
        "tpr_at_fpr_05": tpr_at_fpr(0.05),
        "tpr_at_fpr_10": tpr_at_fpr(0.10),
        "matrix": mat.tolist(),
        "fprs": fprs.tolist(),
        "tprs": tprs.tolist(),
    }
    return stats


def print_summary(results: list[dict]) -> None:
    print("\n" + "=" * 92)
    print(f"{'Metric':<28} {'Top-1':>9} {'AUC':>7} {'Pos Mean':>10} {'Neg Mean':>10} {'TPR@5%':>8} {'TPR@10%':>8}")
    print("-" * 92)
    for r in results:
        print(
            f"{r['name']:<28} "
            f"{r['top1_hits']}/{NUM_CLIENTS} ({r['top1_acc']*100:4.0f}%) "
            f"{r['auc']:7.4f} "
            f"{r['mean_pos']:10.4f} "
            f"{r['mean_neg']:10.4f} "
            f"{r['tpr_at_fpr_05']:8.2f} "
            f"{r['tpr_at_fpr_10']:8.2f}"
        )
    print("=" * 92 + "\n")


def plot_heatmaps(results: list[dict], out_path: str) -> None:
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.6), constrained_layout=True)
    labels = [f"{i}" for i in range(1, NUM_CLIENTS + 1)]
    for ax, res in zip(axes, results):
        mat = np.array(res["matrix"])
        im = ax.imshow(mat, vmin=-0.2, vmax=1.0, cmap="viridis", aspect="auto")
        ax.set_title(f"{res['name']}\nTop-1: {res['top1_hits']}/{NUM_CLIENTS} | AUC: {res['auc']:.3f}")
        ax.set_xlabel("Exit flow (fileserver #)")
        ax.set_ylabel("Client flow (torclient #)")
        ax.set_xticks(range(NUM_CLIENTS))
        ax.set_xticklabels(labels)
        ax.set_yticks(range(NUM_CLIENTS))
        ax.set_yticklabels(labels)
        for i in range(NUM_CLIENTS):
            for j in range(NUM_CLIENTS):
                val = mat[i, j]
                color = "black" if val > 0.6 else "white"
                ax.text(j, i, f"{val:.2f}", ha="center", va="center", fontsize=6.5, color=color)
    fig.colorbar(im, ax=axes, shrink=0.85, label="Correlation score")
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def plot_roc(results: list[dict], out_path: str) -> None:
    fig, ax = plt.subplots(figsize=(6.2, 5.0), constrained_layout=True)
    styles = [("--", "o"), ("-.", "s"), ("-", "^")]
    for res, (ls, _) in zip(results, styles):
        ax.plot(
            res["fprs"],
            res["tprs"],
            linestyle=ls,
            linewidth=2.0,
            label=f"{res['name']} (AUC = {res['auc']:.3f})",
        )
    ax.plot([0, 1], [0, 1], color="gray", linestyle=":", linewidth=1.2, label="Random guess")
    ax.set_xlabel("False Positive Rate (FPR)")
    ax.set_ylabel("True Positive Rate (TPR)")
    ax.set_title("ROC Curve — 10x10 Multi-Client Shadow Evaluation")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.grid(alpha=0.3)
    ax.legend(loc="lower right")
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def main() -> None:
    parser = argparse.ArgumentParser(description="Project 2 Part 1: 10x10 correlation evaluation")
    parser.add_argument("--pcap-dir", default=DEFAULT_PCAP_DIR)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--direction", choices=["both", "out", "in"], default="both")
    parser.add_argument("--bin-size", type=float, default=0.5, help="Time bin width in seconds")
    parser.add_argument("--max-lag-sec", type=float, default=5.0, help="Spearman lag window (+/- seconds)")
    parser.add_argument("--feature", choices=["count", "bytes"], default="count")
    parser.add_argument("--start-time", type=float, default=1490.0, help="Skip Tor bootstrap packets before t")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    relay_ips, server_ips = load_host_ips(args.pcap_dir)
    print(f"Tor relay/exit IPs ({len(relay_ips)}): {sorted(relay_ips)}")
    print(f"Direction={args.direction} | Bin={args.bin_size}s | Lag=+/-{args.max_lag_sec}s | Feature={args.feature}\n")

    t0 = time.time()
    client_flows = {}
    for i in range(1, NUM_CLIENTS + 1):
        p = os.path.join(args.pcap_dir, f"torclient{i}.pcap")
        ts, lens = extract_client_flow(p, relay_ips, direction=args.direction, start_time=args.start_time)
        client_flows[i] = (ts, lens)
        span = f"{ts[0]:.1f}-{ts[-1]:.1f}s" if len(ts) else "EMPTY"
        print(f"  torclient{i:<2d}: {len(ts):6d} pkts  [{span}]")

    exit_pcaps = [
        os.path.join(args.pcap_dir, "exit1.pcap"),
        os.path.join(args.pcap_dir, "exit2.pcap"),
    ]
    print("\nParsing exit1.pcap + exit2.pcap...")
    exit_flows = extract_exit_flows(exit_pcaps, server_ips, direction=args.direction, start_time=args.start_time)
    for j in range(1, NUM_CLIENTS + 1):
        ts, lens = exit_flows[j]
        span = f"{ts[0]:.1f}-{ts[-1]:.1f}s" if len(ts) else "EMPTY"
        print(f"  fileserver{j:<2d}: {len(ts):6d} pkts  [{span}]")
    print(f"\nPCAP parsing finished in {time.time() - t0:.1f}s. Computing 10x10 matrices...")

    t1 = time.time()
    mat_pearson = np.zeros((NUM_CLIENTS, NUM_CLIENTS))
    mat_xcorr = np.zeros((NUM_CLIENTS, NUM_CLIENTS))
    mat_spearman = np.zeros((NUM_CLIENTS, NUM_CLIENTS))

    for i in range(1, NUM_CLIENTS + 1):
        c_ts, c_len = client_flows[i]
        c_ipat = np.diff(c_ts)
        c_w = c_len if args.feature == "bytes" else None
        for j in range(1, NUM_CLIENTS + 1):
            e_ts, e_len = exit_flows[j]
            e_ipat = np.diff(e_ts)
            e_w = e_len if args.feature == "bytes" else None

            mat_pearson[i - 1, j - 1] = pearson_baseline(c_ipat, e_ipat)
            mat_xcorr[i - 1, j - 1] = sliding_xcorr_pearson(c_ipat, e_ipat)
            mat_spearman[i - 1, j - 1] = time_binned_spearman(
                c_ts, e_ts,
                bin_size=args.bin_size,
                max_lag_sec=args.max_lag_sec,
                c_weights=c_w,
                e_weights=e_w,
            )

    print(f"All 300 pairwise scores computed in {time.time() - t1:.2f}s.")

    results = [
        evaluate_matrix("Pearson's r (IPAT)", mat_pearson),
        evaluate_matrix("Cross-Corr (IPAT)", mat_xcorr),
        evaluate_matrix(f"Time-Binned Spearman ({args.bin_size}s)", mat_spearman),
    ]
    print_summary(results)

    heat_path = os.path.join(args.out_dir, "part1_heatmaps.png")
    roc_path = os.path.join(args.out_dir, "part1_roc.png")
    json_path = os.path.join(args.out_dir, "part1_results.json")

    plot_heatmaps(results, heat_path)
    plot_roc(results, roc_path)
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "config": vars(args),
                "results": results,
            },
            f,
            indent=2,
        )
    print(f"Saved:\n  - {heat_path}\n  - {roc_path}\n  - {json_path}")


if __name__ == "__main__":
    main()