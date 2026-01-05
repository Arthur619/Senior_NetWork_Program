from scapy.layers.dns import DNS
import pandas as pd

def extract_dns_packets(packets):
    records = []

    for pkt in packets:
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            records.append({
                "time": pkt.time,
                "qr": dns.qr,
                "id": dns.id,
                "qdcount": dns.qdcount,
                "ancount": dns.ancount
            })

    return pd.DataFrame(records)
