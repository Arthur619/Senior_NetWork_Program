from parser import load_pcap
from dns_analysis import extract_dns_packets
from http_analysis import extract_http_packets
from tcp_analysis import (
    extract_tcp_packets, 
    compute_throughput, 
    extract_rtt,
    analyze_connection_lifecycle,
    detect_transmission_anomalies,
    analyze_link_stability
)
from visualize import (
    plot_throughput, 
    plot_packet_timeline, 
    plot_rtt,
    plot_connection_lifecycle,
    plot_transmission_anomalies,
    plot_link_stability
)


def main():
    pcap_path = "trace.pcapng"  # 改成你的路径

    print("=" * 60)
    print("TCP Analysis Module - Comprehensive Network Analysis")
    print("=" * 60)
    
    # 加载数据包
    packets = load_pcap(pcap_path)
    print()

    # ========== TCP 分析 ==========
    print("[TCP] Extracting TCP packets...")
    tcp_df = extract_tcp_packets(packets)
    print(f"[TCP] Total TCP packets: {len(tcp_df)}")
    print()

    # 1. 连接建立与关闭分析
    print("[TCP] Analyzing connection lifecycle (SYN, ACK, FIN, RST)...")
    connections = analyze_connection_lifecycle(tcp_df)
    print(f"[TCP] Found {len(connections)} TCP connections")
    
    for conn in connections:
        print(f"  Connection: {conn['connection']}")
        print(f"    SYN: {conn['syn_count']}, SYN-ACK: {conn['syn_ack_count']}, "
              f"ACK: {conn['ack_count']}, FIN: {conn['fin_count']}, RST: {conn['rst_count']}")
        print(f"    Established: {conn['established']}, Closed: {conn['closed']}, Reset: {conn['reset']}")
    
    if connections:
        plot_connection_lifecycle(connections, save_path="./tcp_connections.jpg")
    print()

    # 2. 传输异常检测
    print("[TCP] Detecting transmission anomalies (retransmissions, duplicate ACKs, out-of-order)...")
    anomalies = detect_transmission_anomalies(tcp_df)
    print(f"[TCP] Anomalies detected:")
    print(f"    Retransmissions: {len(anomalies['retransmissions'])}")
    print(f"    Duplicate ACKs: {len(anomalies['duplicate_acks'])}")
    print(f"    Out-of-order packets: {len(anomalies['out_of_order'])}")
    
    if any(anomalies.values()):
        plot_transmission_anomalies(anomalies, save_path="./tcp_anomalies.jpg")
    print()

    # 3. RTT 提取与可视化
    print("[TCP] Extracting RTT measurements...")
    rtt_records = extract_rtt(packets, method='seq_ack')
    print(f"[TCP] Extracted {len(rtt_records)} RTT samples")
    
    if rtt_records:
        rtt_df = pd.DataFrame(rtt_records)
        print(f"[TCP] RTT statistics:")
        print(f"    Mean: {rtt_df['rtt'].mean():.4f}s")
        print(f"    Min: {rtt_df['rtt'].min():.4f}s")
        print(f"    Max: {rtt_df['rtt'].max():.4f}s")
        print(f"    Std Dev: {rtt_df['rtt'].std():.4f}s")
        plot_rtt(rtt_records, save_path="./rtt_records.jpg")
    print()

    # 4. 吞吐率统计与可视化
    print("[TCP] Computing throughput statistics...")
    throughput_df = compute_throughput(tcp_df, window=1.0, unit='bps')
    print(f"[TCP] Throughput statistics:")
    print(f"    Mean: {throughput_df['throughput'].mean():.2f} bps")
    print(f"    Min: {throughput_df['throughput'].min():.2f} bps")
    print(f"    Max: {throughput_df['throughput'].max():.2f} bps")
    print(f"    Std Dev: {throughput_df['throughput'].std():.2f} bps")
    
    if not throughput_df.empty:
        plot_throughput(throughput_df, save_path="./tcp_throughput.jpg", unit='bps')
    print()

    # 5. 链路稳定性与拥塞迹象分析
    print("[TCP] Analyzing link stability and congestion indicators...")
    stability_metrics = analyze_link_stability(rtt_records, throughput_df)
    
    if stability_metrics.get('rtt_stats'):
        print("[TCP] RTT Stability Analysis:")
        rtt_stats = stability_metrics['rtt_stats']
        print(f"    Mean RTT: {rtt_stats['mean']:.4f}s")
        print(f"    RTT Std Dev: {rtt_stats['std']:.4f}s")
        print(f"    RTT P95: {rtt_stats['p95']:.4f}s")
        print(f"    RTT P99: {rtt_stats['p99']:.4f}s")
    
    if stability_metrics.get('rtt_fluctuations'):
        print("[TCP] RTT Fluctuations Detected:")
        for fluc in stability_metrics['rtt_fluctuations']:
            print(f"    - {fluc.get('description', 'N/A')}")
    
    if stability_metrics.get('throughput_stats'):
        print("[TCP] Throughput Stability Analysis:")
        tp_stats = stability_metrics['throughput_stats']
        print(f"    Mean Throughput: {tp_stats['mean']:.2f} bps")
        print(f"    Throughput Std Dev: {tp_stats['std']:.2f} bps")
    
    if stability_metrics.get('throughput_drops'):
        print(f"[TCP] Throughput Drops Detected: {len(stability_metrics['throughput_drops'])}")
        for drop in stability_metrics['throughput_drops'][:3]:  # 显示前3个
            print(f"    - {drop.get('description', 'N/A')}")
    
    # 综合稳定性可视化
    plot_link_stability(rtt_records, throughput_df, stability_metrics, save_path="./tcp_stability.jpg")
    print()

    # ========== DNS 分析 ==========
    print("[DNS] Extracting DNS packets...")
    dns_df = extract_dns_packets(packets)
    print(f"[DNS] Total DNS packets: {len(dns_df)}")
    print()

    # ========== HTTP 分析 ==========
    print("[HTTP] Extracting HTTP packets...")
    http_df = extract_http_packets(packets)
    print(f"[HTTP] Total HTTP packets: {len(http_df)}")
    if not http_df.empty:
        plot_packet_timeline(http_df, "HTTP Packet Timeline", save_path="./packet_timeline.jpg")
    print()

    print("=" * 60)
    print("Analysis Complete! All plots have been saved.")
    print("=" * 60)


if __name__ == "__main__":
    import pandas as pd
    main()
