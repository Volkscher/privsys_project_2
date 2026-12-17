# Part 1: Better Correlation Function — Time-Binned Spearman's $\rho$ Cross-Correlation

## Method Overview

`eval_part1.py` and `overlap_check.py` implement and evaluate **Time-Binned Spearman's $\rho$ Cross-Correlation** against the two Lab 7 baselines (**Pearson's $r$ on IPATs** and **Sliding-Window Pearson Cross-Correlation on IPATs**) across a $10 \times 10$ multi-client Shadow Tor simulation (`10` matching pairs, `90` non-matching pairs).

### How It Works
1. **Time-Binning Representation:** Instead of comparing raw Inter-Packet Arrival Times (IPATs) one-to-one, packet timestamps (or `ip.len` byte weights) from both the client–guard flow (`ORPort 9111`) and the exit–server flow (`HTTP port 80`) are aggregated into aligned, equal-width time bins of width $\Delta t$ (default `0.5s`).
2. **Lag-Tolerant Cross-Correlation:** The binned series are shifted across integer bin lags covering $\pm 5.0\text{ s}$ (`max_lag_sec=5.0`) to accommodate circuit propagation latency and mild clock/jitter offsets.
3. **Spearman's Rank Correlation ($\rho$):** At each lag $k$, the overlapping binned series are compared using Spearman's rank correlation (`scipy.stats.spearmanr`), and the maximum $\rho$ across lags is taken as the flow similarity score.

### Where It Came From (Literature & Rationale)
Classical traffic-confirmation attacks on low-latency anonymity networks (2004–2015) observed that packet-index alignment breaks when TCP streams are segmented into fixed 512-byte Tor cells, packets are dropped/merged, or background control cells occur:
* **Fixed-interval time binning (packet counts / traffic volume per window)** and **cross-correlation across time lags** follow the windowed timing/rate-correlation paradigm used by Levine et al. (*Timing Attacks in Low-Latency Mix Systems*, FC 2004), Murdoch & Danezis (*Low-Cost Traffic Analysis of Tor*, IEEE S&P 2005), and Shmatikov & Wang (*Timing Analysis in Low-Latency Mix Networks*, ESORICS 2006).
* **Spearman's rank correlation** replaces Pearson's linear $r$ so the detector is invariant to monotonic scaling differences between Tor-cell counts and HTTP TCP segment counts and robust against extreme burst outliers.

---

## Files
* `eval_part1.py` — Parses `multi-pcaps/` (`torclient1..10.pcap`, `exit1.pcap`, `exit2.pcap`), runs all three correlation metrics on the $10 \times 10$ matrix, computes Top-1 accuracy, ROC AUC, and TPR@FPR, and generates `part1_heatmaps.png`, `part1_roc.png`, and `part1_results.json`.
* `overlap_check.py` — Caches parsed flows (`flows_cache.npz`) and verifies that evaluation on the **pairwise overlap** and **global common overlap** (`[1545.15s, 1705.32s]`, where all 20 flows are active simultaneously) prevents flow start/end-time leakage; also sweeps $\Delta t \in \{0.1, 0.25, 0.5, 1.0\}\text{ s}$.

---

## How to Run
Run from the repository root (`privsys_project_2/`):

```bash
# Full 10x10 evaluation comparing Pearson IPAT, Cross-Corr IPAT, and Time-Binned Spearman
python Proj2/part1_correlation/eval_part1.py --pcap-dir multi-pcaps --out-dir part1_results

# Overlap sanity check (full-span vs. pairwise vs. global overlap + bin-width sweep)
python Proj2/part1_correlation/overlap_check.py --pcap-dir multi-pcaps --out-dir part1_results
```

Key options for `eval_part1.py`:
* `--direction {both,out,in}` (default: `both`)
* `--bin-size` (default: `0.5` seconds)
* `--max-lag-sec` (default: `5.0` seconds)
* `--feature {count,bytes}` (default: `count`)
* `--start-time` (default: `1490.0`, skipping early Tor directory/circuit bootstrap packets)

---

## Observed Results (`10 × 10` Shadow Dataset)

| Metric | Top-1 Accuracy | ROC AUC | True-Pair Mean | False-Pair Mean |
|---|---:|---:|---:|---:|
| Pearson's $r$ (IPAT) | 0/10 (0%) | 0.528 | -0.0017 | -0.0006 |
| Cross-Corr (IPAT) | 1/10 (10%) | 0.504 | 0.0959 | 0.1043 |
| Time-Binned Spearman (`0.5s`, full-span) | **10/10 (100%)** | **1.000** | **0.6619** | 0.1414 |
| Time-Binned Spearman (`0.5s`, global overlap) | **10/10 (100%)** | **1.000** | **0.7993** | 0.1401 |
