from scapy.all import rdpcap, IP, TCP
from scipy.stats import pearsonr

# Pearson R and Cross Correlation Done
# Next step is to do the shadow part of the lab 7 (setup our network but in shadow this time), done
# Initial script for testing and labs, moved stuff from here to other scripts in proj2


def extractPackets(pcap_file):
    packets = rdpcap(pcap_file)
    print("running")
    return packets

def get_ipats(pcap_file: str, destination_ip: str, destination_port: int):
    packets = extractPackets(pcap_file)
    filtered_packet_times: list[float] = []
    
    print(f"Looking for {destination_ip} and {destination_port} in pcap file {pcap_file}...")
    
    for packet in packets:
        # Filter by what we want and extract the time
        if(IP in packet and TCP in packet):
            #packet[IP] and packet[TCP] to check ips and ports, respectivelly
            #print(f"packet {packet[IP].dst} + port {packet[TCP].dport}")
            if(packet[IP].dst == destination_ip and packet[TCP].dport == destination_port):
                print("found a packet")
                filtered_packet_times.append(float(packet.time))
                
    print(f"Packet Times (float): {filtered_packet_times}" )

    ipats: list[float] = []
    for i in range(len(filtered_packet_times) - 1):
        ipats.append(filtered_packet_times[i+1] - filtered_packet_times[i])

    return ipats

def cross_correlation(list_a, list_b):
    # steps = k

    if len(list_a) <= len(list_b):
        x = list_a
        y = list_b
    else:
        x = list_b
        y = list_a

    # slide the shorter list (x) over the longer list (y) starting at index=0, (k=0)
    #pearsonr(x, y)
    
    window_size = len(x)
    max_lag = len(y) - len(x) # maximum k value

    all_correlations = []
    best_lag = 0
    best_statistic:float = -1.0
    best_pvalue:float = -1.0

    # Slide the window across y at every lag k
    for k in range(max_lag + 1):
        y_window = y[k : k + window_size]
        statistic, pvalue = pearsonr(x, y_window)
        all_correlations.append(statistic)

        if statistic > best_statistic:
            best_statistic = statistic
            best_lag = k
            best_pvalue = pvalue # check if best pvalue always comes with best_statistic or not

    return best_statistic, best_lag, best_pvalue, all_correlations


def main():
    # Client-1
    client_pcap_file = "./client.pcap"

    # Exit-1
    exit_pcap_file = "./exit.pcap"

    client_ipats = get_ipats("./client.pcap", "10.5.1.20", 9001) #tcpdum from client-1
    exit_ipats = get_ipats("./exit.pcap", "10.5.1.50", 80) #tcpdump from exit-1
    print(exit_ipats)
    print("\n --------- \n")
    print(client_ipats)
    
    #Pearson's R requires the two lists/arrays to be of the exact same length and at least of length 2
    min_length = min(len(exit_ipats), len(client_ipats))
    if min_length < 2 : 
        print("Minimum length for pearson is 2. Aborting")
        return 

    x = exit_ipats[:min_length] # this :min_length returns indexes 0 to min_length in order to ensure both lists have the same size
    y = client_ipats[:min_length]

    statistic, pvalue = pearsonr(x, y)
    print("%7s-- Pearson's R --%7s")
    print(f"statistic: {statistic}")
    print(f"pvalue: {pvalue}")

    # Cross Correlation

    best_statistic, best_lag, best_pvalue, all_correlations = cross_correlation(exit_ipats, client_ipats)
    print("%7s-- Cross Correlation (Sliding Window) --%7s")
    print(f"best_statistic: {best_statistic}")
    print(f"best_lag: {best_lag}")
    print(f"best_pvalue: {best_pvalue}")
    print(f"all_correlations: {all_correlations}")


if __name__ == '__main__':
    main()

