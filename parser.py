from scapy.all import rdpcap

def load_pcap(pcap_path):
    """
    Load pcapng file using scapy
    """
    packets = rdpcap(pcap_path)
    print(f"[INFO] Loaded {len(packets)} packets")
    return packets
