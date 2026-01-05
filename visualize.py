import matplotlib.pyplot as plt
import pandas as pd
import numpy as np


def plot_rtt(rtt_records, save_path="./rtt_records.jpg"):
    """
    绘制 RTT vs Time 时间序列图
    """
    if not rtt_records:
        print("[WARNING] No RTT records to plot")
        return
    
    rtt_df = pd.DataFrame(rtt_records)
    
    plt.figure(figsize=(12, 6))
    
    # 如果有多个连接，按连接分组显示
    has_multiple_connections = False
    if 'src' in rtt_df.columns and 'dst' in rtt_df.columns:
        connections = rtt_df.groupby(['src', 'dst', 'sport', 'dport'])
        connection_list = list(connections)
        has_multiple_connections = len(connection_list) > 1
        
        for (src, dst, sport, dport), group in connection_list:
            label = f"{src}:{sport} -> {dst}:{dport}"
            plt.scatter(group['time'], group['rtt'], s=10, alpha=0.6, label=label)
    else:
        plt.scatter(rtt_df['time'], rtt_df['rtt'], s=10, alpha=0.6)
    
    plt.xlabel("Time (s)", fontsize=12)
    plt.ylabel("RTT (s)", fontsize=12)
    plt.title("RTT vs Time", fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3)
    
    if has_multiple_connections:
        plt.legend(fontsize=8, loc='best')
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] RTT plot saved to {save_path}")
    plt.show()


def plot_throughput(throughput_df, save_path="./tcp_throughput.jpg", unit='bps'):
    """
    绘制 Throughput vs Time 时间序列图
    throughput_df: DataFrame with columns ['time', 'throughput', ...]
    """
    if throughput_df.empty:
        print("[WARNING] No throughput data to plot")
        return
    
    plt.figure(figsize=(12, 6))
    
    plt.plot(throughput_df['time'], throughput_df['throughput'], 
             linewidth=2, marker='o', markersize=3, alpha=0.7)
    
    # 添加统计信息
    mean_tp = throughput_df['throughput'].mean()
    plt.axhline(y=mean_tp, color='r', linestyle='--', linewidth=1, 
                label=f'Mean: {mean_tp:.2f} {unit}')
    
    unit_label = 'Throughput (bps)' if unit == 'bps' else 'Throughput (Bps)'
    plt.xlabel("Time (s)", fontsize=12)
    plt.ylabel(unit_label, fontsize=12)
    plt.title("TCP Throughput over Time", fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3)
    plt.legend(fontsize=10)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] Throughput plot saved to {save_path}")
    plt.show()


def plot_connection_lifecycle(connection_list, save_path="./tcp_connections.jpg"):
    """
    可视化连接建立与关闭过程
    """
    if not connection_list:
        print("[WARNING] No connection data to plot")
        return
    
    fig, ax = plt.subplots(figsize=(14, max(6, len(connection_list) * 0.5)))
    
    y_positions = {}
    y_pos = 0
    
    for conn in connection_list:
        conn_name = conn['connection']
        y_positions[conn_name] = y_pos
        
        details = conn['details']
        
        # 绘制 SYN
        for syn in details['syn_sent']:
            ax.scatter(syn['time'], y_pos, color='blue', marker='>', s=100, zorder=3)
            ax.text(syn['time'], y_pos + 0.1, 'SYN', fontsize=8, ha='center')
        
        # 绘制 SYN-ACK
        for syn_ack in details['syn_ack_sent']:
            ax.scatter(syn_ack['time'], y_pos, color='green', marker='<', s=100, zorder=3)
            ax.text(syn_ack['time'], y_pos + 0.1, 'SYN-ACK', fontsize=8, ha='center')
        
        # 绘制 FIN
        for fin in details['fin_sent']:
            ax.scatter(fin['time'], y_pos, color='orange', marker='v', s=100, zorder=3)
            ax.text(fin['time'], y_pos - 0.1, 'FIN', fontsize=8, ha='center')
        
        # 绘制 RST
        for rst in details['rst_sent']:
            ax.scatter(rst['time'], y_pos, color='red', marker='x', s=150, zorder=3, linewidths=2)
            ax.text(rst['time'], y_pos - 0.1, 'RST', fontsize=8, ha='center', color='red')
        
        # 绘制连接状态线
        if details['syn_sent'] or details['syn_ack_sent']:
            start_time = min([s['time'] for s in details['syn_sent'] + details['syn_ack_sent']])
            end_time = max([f['time'] for f in details['fin_sent']] + 
                          [r['time'] for r in details['rst_sent']] + [start_time])
            if end_time > start_time:
                ax.plot([start_time, end_time], [y_pos, y_pos], 
                       'k-', linewidth=2, alpha=0.3, zorder=1)
        
        y_pos += 1
    
    ax.set_yticks(list(y_positions.values()))
    ax.set_yticklabels(list(y_positions.keys()), fontsize=8)
    ax.set_xlabel("Time (s)", fontsize=12)
    ax.set_title("TCP Connection Lifecycle (SYN, ACK, FIN, RST)", fontsize=14, fontweight='bold')
    ax.grid(True, alpha=0.3, axis='x')
    
    # 添加图例
    from matplotlib.lines import Line2D
    legend_elements = [
        Line2D([0], [0], marker='>', color='w', markerfacecolor='blue', markersize=10, label='SYN'),
        Line2D([0], [0], marker='<', color='w', markerfacecolor='green', markersize=10, label='SYN-ACK'),
        Line2D([0], [0], marker='v', color='w', markerfacecolor='orange', markersize=10, label='FIN'),
        Line2D([0], [0], marker='x', color='red', markersize=10, label='RST', markeredgewidth=2)
    ]
    ax.legend(handles=legend_elements, loc='upper right', fontsize=10)
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] Connection lifecycle plot saved to {save_path}")
    plt.show()


def plot_transmission_anomalies(anomalies, save_path="./tcp_anomalies.jpg"):
    """
    可视化传输异常：重传、重复 ACK、乱序
    """
    fig, axes = plt.subplots(3, 1, figsize=(14, 10))
    
    # 重传
    if anomalies['retransmissions']:
        retrans_df = pd.DataFrame(anomalies['retransmissions'])
        axes[0].scatter(retrans_df['time'], retrans_df['seq'], 
                       s=50, color='red', alpha=0.6, marker='x')
        axes[0].set_xlabel("Time (s)", fontsize=10)
        axes[0].set_ylabel("Sequence Number", fontsize=10)
        axes[0].set_title(f"Retransmissions ({len(anomalies['retransmissions'])} detected)", 
                         fontsize=12, fontweight='bold')
        axes[0].grid(True, alpha=0.3)
    else:
        axes[0].text(0.5, 0.5, 'No Retransmissions Detected', 
                    ha='center', va='center', transform=axes[0].transAxes, fontsize=12)
        axes[0].set_title("Retransmissions", fontsize=12, fontweight='bold')
    
    # 重复 ACK
    if anomalies['duplicate_acks']:
        dupack_df = pd.DataFrame(anomalies['duplicate_acks'])
        axes[1].scatter(dupack_df['time'], dupack_df['ack'], 
                       s=50, color='orange', alpha=0.6, marker='^')
        axes[1].set_xlabel("Time (s)", fontsize=10)
        axes[1].set_ylabel("ACK Number", fontsize=10)
        axes[1].set_title(f"Duplicate ACKs ({len(anomalies['duplicate_acks'])} detected)", 
                         fontsize=12, fontweight='bold')
        axes[1].grid(True, alpha=0.3)
    else:
        axes[1].text(0.5, 0.5, 'No Duplicate ACKs Detected', 
                    ha='center', va='center', transform=axes[1].transAxes, fontsize=12)
        axes[1].set_title("Duplicate ACKs", fontsize=12, fontweight='bold')
    
    # 乱序
    if anomalies['out_of_order']:
        ooo_df = pd.DataFrame(anomalies['out_of_order'])
        axes[2].scatter(ooo_df['time'], ooo_df['seq'], 
                       s=50, color='purple', alpha=0.6, marker='s')
        axes[2].set_xlabel("Time (s)", fontsize=10)
        axes[2].set_ylabel("Sequence Number", fontsize=10)
        axes[2].set_title(f"Out-of-Order Packets ({len(anomalies['out_of_order'])} detected)", 
                         fontsize=12, fontweight='bold')
        axes[2].grid(True, alpha=0.3)
    else:
        axes[2].text(0.5, 0.5, 'No Out-of-Order Packets Detected', 
                    ha='center', va='center', transform=axes[2].transAxes, fontsize=12)
        axes[2].set_title("Out-of-Order Packets", fontsize=12, fontweight='bold')
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] Transmission anomalies plot saved to {save_path}")
    plt.show()


def plot_link_stability(rtt_records, throughput_df, stability_metrics, save_path="./tcp_stability.jpg"):
    """
    可视化链路稳定性分析：RTT 和吞吐率的综合视图
    """
    fig, axes = plt.subplots(3, 1, figsize=(14, 12))
    
    # 子图1: RTT 时间序列 + 统计线
    if rtt_records:
        rtt_df = pd.DataFrame(rtt_records)
        axes[0].scatter(rtt_df['time'], rtt_df['rtt'], s=10, alpha=0.5, color='blue', label='RTT')
        
        if stability_metrics.get('rtt_stats'):
            stats = stability_metrics['rtt_stats']
            axes[0].axhline(y=stats['mean'], color='green', linestyle='--', 
                           linewidth=1.5, label=f"Mean: {stats['mean']:.4f}s")
            axes[0].axhline(y=stats['p95'], color='orange', linestyle='--', 
                           linewidth=1, label=f"P95: {stats['p95']:.4f}s")
            axes[0].axhline(y=stats['p99'], color='red', linestyle='--', 
                           linewidth=1, label=f"P99: {stats['p99']:.4f}s")
        
        axes[0].set_xlabel("Time (s)", fontsize=10)
        axes[0].set_ylabel("RTT (s)", fontsize=10)
        axes[0].set_title("RTT Time Series with Statistics", fontsize=12, fontweight='bold')
        axes[0].grid(True, alpha=0.3)
        axes[0].legend(fontsize=8)
    else:
        axes[0].text(0.5, 0.5, 'No RTT Data Available', 
                    ha='center', va='center', transform=axes[0].transAxes, fontsize=12)
        axes[0].set_title("RTT Time Series", fontsize=12, fontweight='bold')
    
    # 子图2: 吞吐率时间序列 + 下降段标记
    if not throughput_df.empty:
        axes[1].plot(throughput_df['time'], throughput_df['throughput'], 
                    linewidth=2, marker='o', markersize=3, alpha=0.7, label='Throughput')
        
        mean_tp = throughput_df['throughput'].mean()
        axes[1].axhline(y=mean_tp, color='r', linestyle='--', linewidth=1, 
                       label=f'Mean: {mean_tp:.2f} bps')
        
        # 标记吞吐率下降段
        if stability_metrics.get('throughput_drops'):
            for drop in stability_metrics['throughput_drops']:
                axes[1].axvline(x=drop['time'], color='red', linestyle=':', 
                               linewidth=1, alpha=0.5)
                axes[1].text(drop['time'], axes[1].get_ylim()[1] * 0.9, 
                           f"Drop: {drop['drop_percentage']:.1f}%", 
                           rotation=90, fontsize=8, ha='right')
        
        axes[1].set_xlabel("Time (s)", fontsize=10)
        axes[1].set_ylabel("Throughput (bps)", fontsize=10)
        axes[1].set_title("Throughput Time Series with Drop Detection", fontsize=12, fontweight='bold')
        axes[1].grid(True, alpha=0.3)
        axes[1].legend(fontsize=8)
    else:
        axes[1].text(0.5, 0.5, 'No Throughput Data Available', 
                    ha='center', va='center', transform=axes[1].transAxes, fontsize=12)
        axes[1].set_title("Throughput Time Series", fontsize=12, fontweight='bold')
    
    # 子图3: 统计摘要文本
    axes[2].axis('off')
    summary_text = "Link Stability Analysis Summary\n" + "=" * 50 + "\n\n"
    
    if stability_metrics.get('rtt_stats'):
        stats = stability_metrics['rtt_stats']
        summary_text += "RTT Statistics:\n"
        summary_text += f"  Mean: {stats['mean']:.4f}s\n"
        summary_text += f"  Std Dev: {stats['std']:.4f}s\n"
        summary_text += f"  Min: {stats['min']:.4f}s\n"
        summary_text += f"  Max: {stats['max']:.4f}s\n"
        summary_text += f"  Median: {stats['median']:.4f}s\n"
        summary_text += f"  P95: {stats['p95']:.4f}s\n"
        summary_text += f"  P99: {stats['p99']:.4f}s\n\n"
    
    if stability_metrics.get('throughput_stats'):
        stats = stability_metrics['throughput_stats']
        summary_text += "Throughput Statistics:\n"
        summary_text += f"  Mean: {stats['mean']:.2f} bps\n"
        summary_text += f"  Std Dev: {stats['std']:.2f} bps\n"
        summary_text += f"  Min: {stats['min']:.2f} bps\n"
        summary_text += f"  Max: {stats['max']:.2f} bps\n"
        summary_text += f"  Median: {stats['median']:.2f} bps\n\n"
    
    if stability_metrics.get('rtt_fluctuations'):
        summary_text += "RTT Anomalies Detected:\n"
        for fluc in stability_metrics['rtt_fluctuations']:
            summary_text += f"  - {fluc.get('description', 'N/A')}\n"
        summary_text += "\n"
    
    if stability_metrics.get('throughput_drops'):
        summary_text += f"Throughput Drops Detected: {len(stability_metrics['throughput_drops'])}\n"
        for drop in stability_metrics['throughput_drops'][:5]:  # 最多显示5个
            summary_text += f"  - {drop.get('description', 'N/A')}\n"
    
    axes[2].text(0.1, 0.9, summary_text, transform=axes[2].transAxes, 
                fontsize=10, verticalalignment='top', family='monospace',
                bbox=dict(boxstyle='round', facecolor='wheat', alpha=0.5))
    
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] Link stability plot saved to {save_path}")
    plt.show()


def plot_packet_timeline(df, title="Packet Timeline", save_path="./packet_timeline.jpg"):
    """
    绘制数据包时间线（保留原有功能）
    """
    plt.figure(figsize=(12, 6))
    plt.scatter(df["time"], df.index, s=2, alpha=0.5)
    plt.xlabel("Time (s)", fontsize=12)
    plt.ylabel("Packet Index", fontsize=12)
    plt.title(title, fontsize=14, fontweight='bold')
    plt.grid(True, alpha=0.3)
    plt.tight_layout()
    plt.savefig(save_path, dpi=300, bbox_inches='tight')
    print(f"[INFO] Packet timeline plot saved to {save_path}")
    plt.show()
