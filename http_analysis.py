from scapy.layers.inet import TCP, IP
import pandas as pd

def extract_http_packets(packets):
    records = []

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            if tcp.dport == 80 or tcp.sport == 80:
                records.append({
                    "time": pkt.time,
                    "src": pkt[IP].src,
                    "dst": pkt[IP].dst,
                    "sport": tcp.sport,
                    "dport": tcp.dport,
                    "len": len(pkt)
                })

    return pd.DataFrame(records)
