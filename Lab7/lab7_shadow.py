from scapy.all import rdpcap, IP, TCP, Raw
from scipy.stats import pearsonr

# Done no more messing around lab 7

def get_ipats(pcap_files: list[str], destination_ips: set[str], destination_ports: set[int]) -> list[float]:
    filtered_packet_times: list[float] = []

    for pcap_file in pcap_files:
        print(f"Reading {pcap_file}...")
        packets = rdpcap(pcap_file)
        for packet in packets:
            # Save the PCAP timestamp before decoding Raw bytes into an IP layer
            ts = float(packet.time)
            if IP not in packet and Raw in packet:
                packet = IP(bytes(packet[Raw]))

            if IP in packet and TCP in packet:
                if packet[IP].dst in destination_ips and packet[TCP].dport in destination_ports:
                    filtered_packet_times.append(ts)

    filtered_packet_times.sort()
    print(f"Matched {len(filtered_packet_times)} packets across {pcap_files}")

    return [
        filtered_packet_times[i + 1] - filtered_packet_times[i]
        for i in range(len(filtered_packet_times) - 1)
    ]


def cross_correlation(list_a: list[float], list_b: list[float]):
    if len(list_a) <= len(list_b):
        x, y = list_a, list_b
    else:
        x, y = list_b, list_a

    window_size = len(x)
    max_lag = len(y) - len(x)

    all_correlations = []
    best_lag = 0
    best_statistic = -1.0
    best_pvalue = -1.0

    for k in range(max_lag + 1):
        y_window = y[k : k + window_size]
        statistic, pvalue = pearsonr(x, y_window)
        all_correlations.append(statistic)

        if statistic > best_statistic:
            best_statistic = statistic
            best_lag = k
            best_pvalue = pvalue

    return best_statistic, best_lag, best_pvalue, all_correlations


def main():
    guard_ips = {"11.0.0.7", "11.0.0.8"}
    tor_orports = {9111}

    fileserver_ips = {"11.0.0.4"}
    fileserver_ports = {80}

    client_ipats = get_ipats(["./shadow-pcaps/torclient.pcap"], guard_ips, tor_orports)
    exit_ipats = get_ipats(
        ["./shadow-pcaps/exit1.pcap", "./shadow-pcaps/exit2.pcap"],
        fileserver_ips,
        fileserver_ports,
    )

    min_length = min(len(exit_ipats), len(client_ipats))
    if min_length < 2:
        print("Minimum length for pearson is 2. Aborting")
        return

    statistic, pvalue = pearsonr(exit_ipats[:min_length], client_ipats[:min_length])
    print("\n--- Pearson's R ---")
    print(f"statistic: {statistic}")
    print(f"pvalue:    {pvalue}")

    best_statistic, best_lag, best_pvalue, _ = cross_correlation(exit_ipats, client_ipats)
    print("\n--- Cross Correlation (Sliding Window) ---")
    print(f"best_statistic: {best_statistic}")
    print(f"best_lag:       {best_lag}")
    print(f"best_pvalue:    {best_pvalue}")


if __name__ == "__main__":
    main()