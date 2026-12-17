import argparse
import json
import os
import sys
import time
from pathlib import Path
import numpy as np
import matplotlib.pyplot as plt
from scapy.all import IP, TCP, Raw, PcapReader, RawPcapReader, RawPcapWriter

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from Proj2.part1_correlation.eval_part1 import (
    NUM_CLIENTS,
    ORPORT,
    DEFAULT_PCAP_DIR,
    load_host_ips,
    extract_client_flow,
    pearson_baseline,
    sliding_xcorr_pearson,
    evaluate_matrix,
)
from Proj2.part1_correlation.overlap_check import (
    DEFAULT_CACHE,
    load_or_parse_flows,
    spearman_on_window,
)

DEFAULT_OUT_DIR = "part2_results"
DEFAULT_PADDED_DIR = "padded_pcaps"
RAW_IPV4_LINKTYPE = 101  # Shadow's DLT_RAW link type

POISSON_RATES_HZ = [2, 5, 10, 20, 40, 80, 150, 300]
CONST_RATES_HZ = [2, 5, 10, 20, 40, 80, 150, 300]

# (gap_threshold_sec, burst_len, burst_rate_hz, burst_prob)
ADAPTIVE_LEVELS = [
    (2.00,   8,  60.0, 0.5),
    (1.00,  15,  60.0, 0.7),
    (0.50,  25,  60.0, 0.9),
    (0.25,  35,  80.0, 1.0),
    (0.15,  50, 100.0, 1.0),
    (0.08,  60, 120.0, 1.0),
    (0.04,  80, 150.0, 1.0),
    (0.02, 100, 200.0, 1.0),
    (0.015, 120, 300.0, 1.0),
]

# (burst_rate_hz, mean_burst_size, burst_duration_sec)
DECOY_LEVELS = [
    (0.15,  20, 0.20),
    (0.30,  35, 0.20),
    (0.50,  50, 0.20),
    (0.80,  65, 0.25),
    (1.00,  90, 0.25),
    (1.20, 120, 0.25),
    (1.50, 150, 0.25),
    (1.80, 170, 0.25),
]

def generate_poisson_chaff(
    t_start: float,
    t_end: float,
    rate_hz: float,
    rng: np.random.Generator,
) -> np.ndarray:
    """Homogeneous Poisson process across [t_start, t_end]."""
    duration = t_end - t_start
    if duration <= 0 or rate_hz <= 0:
        return np.array([], dtype=np.float64)
    count = int(rng.poisson(rate_hz * duration))
    if count == 0:
        return np.array([], dtype=np.float64)
    chaff = np.sort(rng.uniform(t_start, t_end, size=count))
    return np.round(chaff, 6)


def generate_constant_rate_chaff(
    real_ts: np.ndarray,
    t_start: float,
    t_end: float,
    slot_sec: float,
) -> np.ndarray:
    """Insert one chaff packet in the midpoint of every empty fixed time slot."""
    n_slots = int(np.floor((t_end - t_start) / slot_sec))
    if n_slots <= 0:
        return np.array([], dtype=np.float64)
    occupied = np.zeros(n_slots, dtype=bool)
    idx = np.floor((real_ts - t_start) / slot_sec).astype(np.int64)
    valid = (idx >= 0) & (idx < n_slots)
    occupied[idx[valid]] = True
    empty_idx = np.flatnonzero(~occupied)
    if len(empty_idx) == 0:
        return np.array([], dtype=np.float64)
    chaff = t_start + (empty_idx + 0.5) * slot_sec
    return np.round(chaff, 6)


def generate_adaptive_chaff(
    real_ts: np.ndarray,
    gap_threshold: float,
    burst_len: int,
    burst_rate_hz: float,
    burst_prob: float,
    rng: np.random.Generator,
) -> np.ndarray:
    """WTF-PAD-inspired two-state gap-filling: emit fake bursts inside idle gaps."""
    if len(real_ts) < 2 or burst_len <= 0 or burst_rate_hz <= 0:
        return np.array([], dtype=np.float64)

    mean_iat = 1.0 / burst_rate_hz
    eps = 1e-6
    chaff_chunks: list[float] = []

    gaps = np.diff(real_ts)
    long_idx = np.flatnonzero(gaps > gap_threshold)
    for k in long_idx:
        t_lo = float(real_ts[k])
        t_hi = float(real_ts[k + 1]) - eps
        cursor = t_lo + gap_threshold
        while cursor < t_hi:
            if rng.random() < burst_prob:
                steps = rng.exponential(mean_iat, size=burst_len)
                burst_ts = cursor + np.cumsum(np.concatenate(([0.0], steps[:-1])))
                inside = burst_ts[burst_ts < t_hi]
                if len(inside) == 0:
                    break
                chaff_chunks.extend(inside.tolist())
                cursor = float(inside[-1]) + gap_threshold
            else:
                cursor += gap_threshold

    if not chaff_chunks:
        return np.array([], dtype=np.float64)
    return np.round(np.sort(np.array(chaff_chunks, dtype=np.float64)), 6)

# Fourth Decoy Curve related
def generate_decoy_burst_chaff(
    t_start: float,
    t_end: float,
    burst_rate_hz: float,
    burst_size_mean: float,
    burst_duration_sec: float,
    rng: np.random.Generator,
    size_sigma: float = 0.7,
) -> np.ndarray:
    """Compound Poisson decoy bursts: random times, log-normal sizes, short durations."""
    duration = t_end - t_start
    if duration <= 0 or burst_rate_hz <= 0 or burst_size_mean <= 0:
        return np.array([], dtype=np.float64)

    n_bursts = int(rng.poisson(burst_rate_hz * duration))
    if n_bursts == 0:
        return np.array([], dtype=np.float64)

    # Set mu so E[LogNormal(mu, sigma)] == burst_size_mean
    mu = np.log(burst_size_mean) - 0.5 * (size_sigma ** 2)
    burst_starts = rng.uniform(t_start, t_end, size=n_bursts)
    burst_sizes = np.maximum(1, np.round(rng.lognormal(mu, size_sigma, size=n_bursts)).astype(np.int64))

    chunks = []
    for b_start, b_size in zip(burst_starts, burst_sizes):
        b_end = min(float(b_start) + burst_duration_sec, t_end)
        if b_end <= b_start:
            chunks.append(np.array([float(b_start)], dtype=np.float64))
        else:
            chunks.append(rng.uniform(float(b_start), b_end, size=int(b_size)))

    return np.round(np.sort(np.concatenate(chunks)), 6)

def merge_sorted(real_ts: np.ndarray, chaff_ts: np.ndarray) -> np.ndarray:
    if len(chaff_ts) == 0:
        return real_ts.copy()
    merged = np.sort(np.concatenate([real_ts, chaff_ts]))
    assert np.all(np.diff(merged) >= 0.0), "Negative IPAT detected after padding!"
    return merged


def evaluate_all_metrics(
    padded_client_ts: dict[int, np.ndarray],
    exit_ts_map: dict[int, np.ndarray],
    bin_size: float = 0.5,
    max_lag_sec: float = 5.0,
) -> dict:
    mat_pearson = np.zeros((NUM_CLIENTS, NUM_CLIENTS), dtype=np.float64)
    mat_xcorr = np.zeros((NUM_CLIENTS, NUM_CLIENTS), dtype=np.float64)
    mat_spearman = np.zeros((NUM_CLIENTS, NUM_CLIENTS), dtype=np.float64)

    for i in range(1, NUM_CLIENTS + 1):
        c_ts = padded_client_ts[i]
        c_ipat = np.diff(c_ts)
        for j in range(1, NUM_CLIENTS + 1):
            e_ts = exit_ts_map[j]
            e_ipat = np.diff(e_ts)

            mat_pearson[i - 1, j - 1] = pearson_baseline(c_ipat, e_ipat)
            mat_xcorr[i - 1, j - 1] = sliding_xcorr_pearson(c_ipat, e_ipat)
            t_lo = max(float(c_ts[0]), float(e_ts[0]))
            t_hi = min(float(c_ts[-1]), float(e_ts[-1]))
            rho, _, _ = spearman_on_window(c_ts, e_ts, t_lo, t_hi, bin_size, max_lag_sec)
            mat_spearman[i - 1, j - 1] = rho

    return {
        "pearson": evaluate_matrix("Pearson's r (IPAT)", mat_pearson),
        "xcorr": evaluate_matrix("Cross-Corr (IPAT)", mat_xcorr),
        "spearman": evaluate_matrix(f"Spearman ({bin_size}s, overlap)", mat_spearman),
    }


def summarize_trials(trial_metrics: list[dict], overheads: list[float]) -> dict:
    out = {
        "overhead_pct_mean": float(np.mean(overheads)),
        "overhead_pct_std": float(np.std(overheads)),
    }
    for key in ("pearson", "xcorr", "spearman"):
        aucs = [t[key]["auc"] for t in trial_metrics]
        top1s = [t[key]["top1_acc"] for t in trial_metrics]
        pos_m = [t[key]["mean_pos"] for t in trial_metrics]
        neg_m = [t[key]["mean_neg"] for t in trial_metrics]
        out[key] = {
            "auc_mean": float(np.mean(aucs)),
            "auc_std": float(np.std(aucs)),
            "top1_mean": float(np.mean(top1s)),
            "top1_std": float(np.std(top1s)),
            "pos_mean": float(np.mean(pos_m)),
            "neg_mean": float(np.mean(neg_m)),
        }
    return out


def run_strategy_sweep(
    name: str,
    levels: list,
    build_chaff_fn,
    client_ts_map: dict[int, np.ndarray],
    exit_ts_map: dict[int, np.ndarray],
    trials: int,
    seed: int,
    bin_size: float,
    max_lag_sec: float,
) -> list[dict]:
    print(f"\n=== Sweeping {name} ({len(levels)} levels, {trials} trial(s)/level) ===")
    print(f"{'Level':<26} {'Ovhd %':>9} {'P-AUC':>7} {'XC-AUC':>7} {'Sp-AUC':>7} {'Sp-Top1':>8} {'Sp-Pos':>7} {'Sp-Neg':>7} {'Time':>6}")
    print("-" * 96)

    records = []
    for li, (label, params) in enumerate(levels):
        t0 = time.time()
        trial_metrics = []
        trial_overheads = []

        for tr in range(trials):
            rng = np.random.default_rng(seed + li * 100 + tr)
            padded_map = {}
            client_ohs = []
            for i in range(1, NUM_CLIENTS + 1):
                real_ts = client_ts_map[i]
                chaff_ts = build_chaff_fn(real_ts, params, rng)
                client_ohs.append(100.0 * len(chaff_ts) / len(real_ts))
                padded_map[i] = merge_sorted(real_ts, chaff_ts)
            trial_overheads.append(float(np.mean(client_ohs)))
            trial_metrics.append(
                evaluate_all_metrics(padded_map, exit_ts_map, bin_size=bin_size, max_lag_sec=max_lag_sec)
            )

        rec = summarize_trials(trial_metrics, trial_overheads)
        rec["label"] = label
        rec["params"] = params
        records.append(rec)

        print(
            f"{label:<26} "
            f"{rec['overhead_pct_mean']:8.1f}% "
            f"{rec['pearson']['auc_mean']:7.3f} "
            f"{rec['xcorr']['auc_mean']:7.3f} "
            f"{rec['spearman']['auc_mean']:7.3f} "
            f"{rec['spearman']['top1_mean']*100:7.0f}% "
            f"{rec['spearman']['pos_mean']:7.3f} "
            f"{rec['spearman']['neg_mean']:7.3f} "
            f"{time.time() - t0:5.1f}s"
        )
    return records


def write_padded_pcap(
    src_pcap: str,
    dst_pcap: str,
    relay_ips: set[str],
    build_chaff_fn,
    params,
    rng: np.random.Generator,
    start_time: float = 1490.0,
) -> tuple[int, int]:
    """Read real client PCAP via Scapy, insert chaff packets in sorted order, write DLT_RAW PCAP."""
    active_ts = []
    template_tuple = None
    with PcapReader(src_pcap) as reader:
        for pkt in reader:
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                continue
            ip, tcp = pkt[IP], pkt[TCP]
            is_out = (ip.dst in relay_ips and tcp.dport == ORPORT)
            is_in = (ip.src in relay_ips and tcp.sport == ORPORT)
            if template_tuple is None and is_out:
                template_tuple = (ip.src, ip.dst, int(tcp.sport), int(tcp.dport))
            t = float(pkt.time)
            if t >= start_time and (is_out or is_in):
                active_ts.append(t)

    if template_tuple is None:
        raise RuntimeError(f"No outgoing Tor packet found in {src_pcap}")
    real_arr = np.sort(np.array(active_ts, dtype=np.float64))
    chaff_ts = build_chaff_fn(real_arr, params, rng)

    src_ip, dst_ip, sport, dport = template_tuple
    chaff_raw = bytes(
        IP(src=src_ip, dst=dst_ip)
        / TCP(sport=sport, dport=dport, flags="PA")
        / Raw(b"\x00" * 514)  # 514-byte Tor PADDING cell payload
    )

    os.makedirs(os.path.dirname(dst_pcap) or ".", exist_ok=True)
    ci = 0
    n_chaff = len(chaff_ts)
    last_t = -1.0

    def _split_ts(ts: float, scale: int) -> tuple[int, int]:
        sec = int(ts)
        frac = int(round((ts - sec) * scale))
        if frac >= scale:
            sec += 1
            frac -= scale
        return sec, frac

    with RawPcapReader(src_pcap) as reader:
        nano = bool(getattr(reader, "nano", False))
        scale = 1_000_000_000 if nano else 1_000_000
        linktype = reader.linktype if reader.linktype is not None else RAW_IPV4_LINKTYPE
        writer = RawPcapWriter(dst_pcap, linktype=linktype, nano=nano, sync=False)
        try:
            writer.write_header(None)
            for raw_pkt, meta in reader:
                pkt_t = meta.sec + meta.usec / scale
                while ci < n_chaff and chaff_ts[ci] <= pkt_t:
                    ct = max(float(chaff_ts[ci]), last_t)
                    c_sec, c_usec = _split_ts(ct, scale)
                    writer.write_packet(
                        chaff_raw, sec=c_sec, usec=c_usec,
                        caplen=len(chaff_raw), wirelen=len(chaff_raw),
                    )
                    last_t = ct
                    ci += 1

                if pkt_t < last_t:
                    p_sec, p_usec = _split_ts(last_t, scale)
                else:
                    p_sec, p_usec = meta.sec, meta.usec
                    last_t = pkt_t
                writer.write_packet(
                    raw_pkt, sec=p_sec, usec=p_usec,
                    caplen=len(raw_pkt), wirelen=meta.wirelen,
                )

            while ci < n_chaff:
                ct = max(float(chaff_ts[ci]), last_t)
                c_sec, c_usec = _split_ts(ct, scale)
                writer.write_packet(
                    chaff_raw, sec=c_sec, usec=c_usec,
                    caplen=len(chaff_raw), wirelen=len(chaff_raw),
                )
                last_t = ct
                ci += 1
        finally:
            writer.close()

    return len(real_arr), n_chaff


def export_representative_pcaps(
    pcap_dir: str,
    padded_dir: str,
    exit_ts_map: dict[int, np.ndarray],
    seed: int,
    bin_size: float,
    max_lag_sec: float,
) -> None:
    """Export one representative padded PCAP set per strategy and verify read-back."""
    relay_ips, _ = load_host_ips(pcap_dir)
    specs = [
        (
            "poisson_40hz",
            lambda rts, p, rng: generate_poisson_chaff(float(rts[0]), float(rts[-1]), p, rng),
            40.0,
        ),
        (
            "const_40hz",
            lambda rts, p, rng: generate_constant_rate_chaff(rts, float(rts[0]), float(rts[-1]), 1.0 / p),
            40.0,
        ),
        (
            "adaptive_0.25s",
            lambda rts, p, rng: generate_adaptive_chaff(rts, p[0], p[1], p[2], p[3], rng),
            (0.25, 35, 80.0, 1.0),
        ),
        (
            "decoy_0.8hz",
            lambda rts, p, rng: generate_decoy_burst_chaff(
                float(rts[0]), float(rts[-1]), p[0], p[1], p[2], rng
            ),
            (0.80, 65, 0.25),
        ),
    ]

    print(f"\n=== Exporting representative real PCAPs to '{padded_dir}/' ===")
    for name, fn, params in specs:
        out_sub = os.path.join(padded_dir, name)
        t0 = time.time()
        rng = np.random.default_rng(seed)
        ohs = []
        for i in range(1, NUM_CLIENTS + 1):
            src = os.path.join(pcap_dir, f"torclient{i}.pcap")
            dst = os.path.join(out_sub, f"torclient{i}.pcap")
            n_active, n_chaff = write_padded_pcap(src, dst, relay_ips, fn, params, rng)
            ohs.append(100.0 * n_chaff / n_active)

        rb_ts, _ = extract_client_flow(os.path.join(out_sub, "torclient1.pcap"), relay_ips, direction="both", start_time=1490.0)
        neg_ipats = int(np.sum(np.diff(rb_ts) < 0.0))
        e1_ts = exit_ts_map[1]
        rho, _, _ = spearman_on_window(
            rb_ts, e1_ts,
            max(float(rb_ts[0]), float(e1_ts[0])),
            min(float(rb_ts[-1]), float(e1_ts[-1])),
            bin_size, max_lag_sec,
        )
        print(
            f"  {name:<16} wrote 10 PCAPs ({np.mean(ohs):5.1f}% avg ovhd) in {time.time()-t0:4.1f}s"
            f" | verify client1: {len(rb_ts)} pkts, neg_IPAT={neg_ipats}, rho(1,1)={rho:.3f}"
        )


def plot_part2(baseline: dict, strategies: dict[str, list[dict]], out_dir: str) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(11.8, 8.2), sharex=True, sharey=True, constrained_layout=True)
    axes_flat = axes.ravel()
    metric_styles = [
        ("pearson", "Pearson's r (IPAT)", "tab:blue", "--", "o"),
        ("xcorr", "Cross-Corr (IPAT)", "tab:orange", "-.", "s"),
        ("spearman", "Spearman (0.5s, overlap)", "tab:green", "-", "^"),
    ]

    for ax, (sname, records) in zip(axes_flat, strategies.items()):
        xs = np.array([0.0] + [r["overhead_pct_mean"] for r in records])
        for mkey, mlabel, color, ls, marker in metric_styles:
            ys = np.array([baseline[mkey]["auc_mean"]] + [r[mkey]["auc_mean"] for r in records])
            yerr = np.array([0.0] + [r[mkey]["auc_std"] for r in records])
            ax.errorbar(
                xs, ys, yerr=yerr, color=color, linestyle=ls, marker=marker,
                markersize=4.5, linewidth=1.8, capsize=2.5, label=mlabel,
            )
        ax.axhline(0.5, color="gray", linestyle=":", linewidth=1.1, label="Random (AUC=0.5)")
        ax.set_title(sname)
        ax.set_ylim(0.35, 1.05)
        ax.grid(alpha=0.3)

    for ax in axes[1]:
        ax.set_xlabel("Chaff overhead (% of real packets)")
    for ax in axes[:, 0]:
        ax.set_ylabel("ROC AUC")
    axes_flat[0].legend(loc="lower left", fontsize=8)
    p1 = os.path.join(out_dir, "part2_padding_auc.png")
    fig.savefig(p1, dpi=200)
    plt.close(fig)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.8, 4.6), constrained_layout=True)
    strat_styles = [
        ("Random (Poisson)", "tab:blue", "--", "o"),
        ("Constant-rate", "tab:orange", "-.", "s"),
        ("Adaptive (WTF-PAD)", "tab:purple", "-", "^"),
        ("Decoy Bursts (Compound Poisson)", "tab:red", "-", "D"),
    ]
    for sname, color, ls, marker in strat_styles:
        records = strategies[sname]
        xs = np.array([0.0] + [r["overhead_pct_mean"] for r in records])
        top1 = np.array([baseline["spearman"]["top1_mean"] * 100] + [r["spearman"]["top1_mean"] * 100 for r in records])
        pos = np.array([baseline["spearman"]["pos_mean"]] + [r["spearman"]["pos_mean"] for r in records])
        neg = np.array([baseline["spearman"]["neg_mean"]] + [r["spearman"]["neg_mean"] for r in records])

        ax1.plot(xs, top1, color=color, linestyle=ls, marker=marker, linewidth=2.0, markersize=5, label=sname)
        ax2.plot(xs, pos, color=color, linestyle=ls, marker=marker, linewidth=2.0, markersize=4.5, label=f"{sname} (true)")
        ax2.plot(xs, neg, color=color, linestyle=":", alpha=0.7, linewidth=1.4, label=f"{sname} (false)")

    ax1.axhline(10.0, color="gray", linestyle=":", linewidth=1.1, label="Random (10%)")
    ax1.set_title("Spearman (0.5s) Top-1 Accuracy vs. Overhead")
    ax1.set_xlabel("Chaff overhead (% of real packets)")
    ax1.set_ylabel("Top-1 Accuracy (%)")
    ax1.set_ylim(-3, 106)
    ax1.grid(alpha=0.3)
    ax1.legend(loc="best", fontsize=8.5)

    ax2.set_title("Spearman (0.5s) Mean Score Separation vs. Overhead")
    ax2.set_xlabel("Chaff overhead (% of real packets)")
    ax2.set_ylabel("Mean Spearman's ρ")
    ax2.set_ylim(-0.05, 1.08)
    ax2.grid(alpha=0.3)
    ax2.legend(loc="upper right", fontsize=7.5, ncol=2)

    p2 = os.path.join(out_dir, "part2_spearman_comparison.png")
    fig.savefig(p2, dpi=200)
    plt.close(fig)
    print(f"\nSaved plots:\n  - {p1}\n  - {p2}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Project 2 Part 2: Chaff traffic padding evaluation")
    parser.add_argument("--pcap-dir", default=DEFAULT_PCAP_DIR)
    parser.add_argument("--cache", default=DEFAULT_CACHE)
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    parser.add_argument("--padded-dir", default=DEFAULT_PADDED_DIR)
    parser.add_argument("--bin-size", type=float, default=0.5)
    parser.add_argument("--max-lag-sec", type=float, default=5.0)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--write-pcaps", action="store_true", help="Write 1 representative padded PCAP set per strategy")
    args = parser.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)
    client_flows, exit_flows = load_or_parse_flows(args.pcap_dir, args.cache)
    client_ts_map = {i: client_flows[i][0] for i in range(1, NUM_CLIENTS + 1)}
    exit_ts_map = {i: exit_flows[i][0] for i in range(1, NUM_CLIENTS + 1)}

    print("Computing unpadded baseline (0% overhead)...")
    base_raw = evaluate_all_metrics(client_ts_map, exit_ts_map, bin_size=args.bin_size, max_lag_sec=args.max_lag_sec)
    baseline = summarize_trials([base_raw], [0.0])
    print(
        f"  Baseline: Pearson AUC={baseline['pearson']['auc_mean']:.3f} | "
        f"XCorr AUC={baseline['xcorr']['auc_mean']:.3f} | "
        f"Spearman AUC={baseline['spearman']['auc_mean']:.3f} "
        f"(Top-1={baseline['spearman']['top1_mean']*100:.0f}%, pos={baseline['spearman']['pos_mean']:.3f}, neg={baseline['spearman']['neg_mean']:.3f})"
    )

    poisson_res = run_strategy_sweep(
        "Random (Poisson)",
        [(f"{r} pkts/s", float(r)) for r in POISSON_RATES_HZ],
        lambda rts, rate, rng: generate_poisson_chaff(float(rts[0]), float(rts[-1]), rate, rng),
        client_ts_map, exit_ts_map, trials=args.trials, seed=args.seed,
        bin_size=args.bin_size, max_lag_sec=args.max_lag_sec,
    )

    const_res = run_strategy_sweep(
        "Constant-rate",
        [(f"{r} Hz (slot={1000/r:.1f}ms)", float(r)) for r in CONST_RATES_HZ],
        lambda rts, rate, rng: generate_constant_rate_chaff(rts, float(rts[0]), float(rts[-1]), 1.0 / rate),
        client_ts_map, exit_ts_map, trials=1, seed=args.seed,
        bin_size=args.bin_size, max_lag_sec=args.max_lag_sec,
    )

    adaptive_res = run_strategy_sweep(
        "Adaptive (WTF-PAD)",
        [(f"tau={t}s, B={b}, {r:.0f}Hz, p={p}", (t, b, r, p)) for (t, b, r, p) in ADAPTIVE_LEVELS],
        lambda rts, prm, rng: generate_adaptive_chaff(rts, prm[0], prm[1], prm[2], prm[3], rng),
        client_ts_map, exit_ts_map, trials=args.trials, seed=args.seed,
        bin_size=args.bin_size, max_lag_sec=args.max_lag_sec,
    )
    
    decoy_res = run_strategy_sweep(
        "Decoy Bursts (Compound Poisson)",
        [(f"{r}Hz, B~{b}, {d:.2f}s", (r, b, d)) for (r, b, d) in DECOY_LEVELS],
        lambda rts, prm, rng: generate_decoy_burst_chaff(
            float(rts[0]), float(rts[-1]), prm[0], prm[1], prm[2], rng
        ),
        client_ts_map, exit_ts_map, trials=args.trials, seed=args.seed,
        bin_size=args.bin_size, max_lag_sec=args.max_lag_sec,
    )

    strategies = {
        "Random (Poisson)": poisson_res,
        "Constant-rate": const_res,
        "Adaptive (WTF-PAD)": adaptive_res,
        "Decoy Bursts (Compound Poisson)": decoy_res,
    }

    plot_part2(baseline, strategies, args.out_dir)

    out_json = os.path.join(args.out_dir, "part2_results.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(
            {
                "config": vars(args),
                "baseline": baseline,
                "strategies": strategies,
            },
            f,
            indent=2,
        )
    print(f"  - {out_json}")

    if args.write_pcaps:
        export_representative_pcaps(
            args.pcap_dir, args.padded_dir, exit_ts_map,
            seed=args.seed, bin_size=args.bin_size, max_lag_sec=args.max_lag_sec,
        )


if __name__ == "__main__":
    main()