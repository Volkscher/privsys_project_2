# Part 2: Chaff Traffic and Traffic Padding

## Overview

`chaff.py` simulates client-side traffic padding on the `10 × 10` Shadow traces by injecting synthetic Tor-sized chaff packets (`IP / TCP / Raw(514 bytes)`, matching a 514-byte Tor cell payload) into the **client-side** traffic (`torclient1..10.pcap`) while leaving the **exit-side** traffic (`exit1.pcap`, `exit2.pcap`) unmodified. It evaluates all three Part 1 correlation metrics (**Pearson's $r$ on IPATs**, **IPAT Sliding Cross-Correlation**, and **Time-Binned Spearman's $\rho$ on the pairwise overlap window**) across a range of padding intensities and plots attack effectiveness vs. packet overhead (`% of real packets`).

When `--write-pcaps` is passed, `chaff.py` uses Scapy's `RawPcapReader` / `RawPcapWriter` to merge real and chaff packets into new `DLT_RAW` (`linktype=101`) PCAPs with strictly non-decreasing timestamps (`neg_IPAT = 0`), preserving original `wirelen` metadata.

---

## Implemented Padding Strategies

1. **Random Padding (`generate_poisson_chaff`):**
   * Generates chaff timestamps from a homogeneous Poisson process across `[t_start, t_end]` at configurable rates (`2, 5, 10, 20, 40, 80, 150, 300 pkts/s`, `3` trials per level).
   * Adds uniform random noise across bins, gradually diluting Spearman scores (`0.808 → 0.498` at `961%` overhead).

2. **Constant-Rate Padding (`generate_constant_rate_chaff`):**
   * Divides `[t_start, t_end]` into fixed slots of duration $1 / R$ (`2–300 Hz`) and inserts one chaff packet at the midpoint of every empty slot.
   * **Key finding:** Pure additive slot-filling raises quiet bins to a flat floor without shaping or delaying real download bursts (which reach `259–1,087` packets per `0.5s` bin). Because Spearman's $\rho$ is rank-invariant to monotonic shifts, true-pair Spearman scores remain high (`0.788 → 0.829`, `AUC = 1.000`).

3. **Adaptive Padding — WTF-PAD-Inspired (`generate_adaptive_chaff`):**
   * Inspired by Adaptive Padding (Shmatikov & Wang, ESORICS 2006) and WTF-PAD (Juarez et al., ESORICS 2016).
   * Scans real inter-packet gaps; whenever a gap exceeds threshold $\tau$, it probabilistically emits exponential-IAT chaff bursts (`burst_len` packets at `burst_rate_hz`) inside the idle period (`9` parameter levels from `tau=2.0s` down to `0.015s`, `3` trials per level).
   * Degrades Spearman scores much more efficiently at low/moderate overhead (`0.548` at `20.8%`, `0.430` at `68.1%`, `0.392` at `222.1%`), before converging toward constant-rate filling when $\tau$ becomes very small (`0.456` at `920.4%`).

4. **Decoy Bursts — Compound Poisson (`generate_decoy_burst_chaff`):**
   * Generates Poisson-timed decoy bursts (`0.15–1.80 Hz`) with log-normal burst sizes (`mean 20–170` packets) concentrated inside short `0.20s–0.25s` intervals (`3` trials per level).
   * Directly creates competing high-rank `0.5s` bins that mimic real TGen bursts, pushing true-pair Spearman correlation down to `0.308` at `979.9%` overhead.

---

## How to Run
Run from the repository root (`privsys_project_2/`):

```bash
# Run the full 4-strategy sweep and generate plots + JSON results
python Proj2/part2_padding/chaff.py --out-dir Proj2/part2_padding/part2_results

# Also write representative padded PCAPs (10 clients x 4 strategies) and verify read-back
python Proj2/part2_padding/chaff.py --write-pcaps --out-dir Proj2/part2_padding/part2_results --padded-dir Proj2/part2_padding/padded_pcaps
```

### Generated Outputs
* `part2_results/part2_padding_auc.png` — ROC AUC vs. chaff overhead (%) across all 3 correlation metrics for each strategy.
* `part2_results/part2_spearman_comparison.png` — Spearman Top-1 accuracy and true-vs-false mean $\rho$ separation vs. overhead (%).
* `part2_results/part2_results.json` — Full sweep metrics and configuration.
* `padded_pcaps/{poisson_40hz,const_40hz,adaptive_0.25s,decoy_0.8hz}/torclient1..10.pcap` — Representative Scapy-written padded PCAPs (`neg_IPAT = 0` verified on read-back).
