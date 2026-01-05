from scapy.layers.inet import TCP, IP
import pandas as pd
from collections import defaultdict
import numpy as np


def extract_tcp_packets(packets):
    """
    提取 TCP 数据包的基本信息
    """
    records = []

    for pkt in packets:
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            tcp = pkt[TCP]
            ip = pkt[IP]
            
            # 解析 TCP 标志位
            flags = {
                'SYN': bool(tcp.flags & 0x02),
                'ACK': bool(tcp.flags & 0x10),
                'FIN': bool(tcp.flags & 0x01),
                'RST': bool(tcp.flags & 0x04),
                'PSH': bool(tcp.flags & 0x08),
                'URG': bool(tcp.flags & 0x20)
            }
            
            records.append({
                "time": pkt.time,
                "src": ip.src,
                "dst": ip.dst,
                "sport": tcp.sport,
                "dport": tcp.dport,
                "seq": tcp.seq,
                "ack": tcp.ack,
                "flags": str(tcp.flags),
                "flags_dict": flags,
                "len": len(pkt),
                "payload_len": len(tcp.payload) if tcp.payload else 0,
                "window": tcp.window
            })

    df = pd.DataFrame(records)
    return df


def analyze_connection_lifecycle(df):
    """
    分析连接建立与关闭（SYN、ACK、FIN、RST）
    返回每个连接的建立和关闭信息
    """
    connections = defaultdict(lambda: {
        'syn_sent': [],
        'syn_ack_sent': [],
        'ack_sent': [],
        'fin_sent': [],
        'rst_sent': [],
        'established': False,
        'closed': False,
        'reset': False
    })
    
    # 按连接分组
    for _, row in df.iterrows():
        conn_key = tuple(sorted([(row['src'], row['sport']), (row['dst'], row['dport'])]))
        flags = row['flags_dict']
        
        if flags['SYN'] and not flags['ACK']:
            connections[conn_key]['syn_sent'].append({
                'time': row['time'],
                'src': row['src'],
                'dst': row['dst'],
                'sport': row['sport'],
                'dport': row['dport']
            })
        elif flags['SYN'] and flags['ACK']:
            connections[conn_key]['syn_ack_sent'].append({
                'time': row['time'],
                'src': row['src'],
                'dst': row['dst'],
                'sport': row['sport'],
                'dport': row['dport']
            })
        elif flags['ACK'] and not flags['SYN'] and not flags['FIN']:
            connections[conn_key]['ack_sent'].append({
                'time': row['time'],
                'src': row['src'],
                'dst': row['dst'],
                'sport': row['sport'],
                'dport': row['dport']
            })
            if len(connections[conn_key]['syn_sent']) > 0 or len(connections[conn_key]['syn_ack_sent']) > 0:
                connections[conn_key]['established'] = True
        
        if flags['FIN']:
            connections[conn_key]['fin_sent'].append({
                'time': row['time'],
                'src': row['src'],
                'dst': row['dst'],
                'sport': row['sport'],
                'dport': row['dport']
            })
            connections[conn_key]['closed'] = True
        
        if flags['RST']:
            connections[conn_key]['rst_sent'].append({
                'time': row['time'],
                'src': row['src'],
                'dst': row['dst'],
                'sport': row['sport'],
                'dport': row['dport']
            })
            connections[conn_key]['reset'] = True
    
    # 转换为列表格式
    connection_list = []
    for conn_key, conn_info in connections.items():
        connection_list.append({
            'connection': f"{conn_key[0][0]}:{conn_key[0][1]} <-> {conn_key[1][0]}:{conn_key[1][1]}",
            'syn_count': len(conn_info['syn_sent']),
            'syn_ack_count': len(conn_info['syn_ack_sent']),
            'ack_count': len(conn_info['ack_sent']),
            'fin_count': len(conn_info['fin_sent']),
            'rst_count': len(conn_info['rst_sent']),
            'established': conn_info['established'],
            'closed': conn_info['closed'],
            'reset': conn_info['reset'],
            'details': conn_info
        })
    
    return connection_list


def detect_transmission_anomalies(df):
    """
    检测数据传输中的异常：重传、重复 ACK、乱序
    """
    anomalies = {
        'retransmissions': [],
        'duplicate_acks': [],
        'out_of_order': []
    }
    
    # 按连接分组
    connections = defaultdict(list)
    for idx, row in df.iterrows():
        conn_key = tuple(sorted([(row['src'], row['sport']), (row['dst'], row['dport'])]))
        connections[conn_key].append((idx, row))
    
    for conn_key, packets in connections.items():
        # 按时间排序
        packets.sort(key=lambda x: x[1]['time'])
        
        # 跟踪每个方向的序列号
        seq_tracker = defaultdict(lambda: {'last_seq': None, 'last_ack': None, 'seen_seqs': set()})
        
        for idx, row in packets:
            flags = row['flags_dict']
            direction = (row['src'], row['sport'], row['dst'], row['dport'])
            reverse_direction = (row['dst'], row['dport'], row['src'], row['sport'])
            
            # 检测重传：相同的序列号再次出现
            if row['payload_len'] > 0 or flags['SYN'] or flags['FIN']:
                seq_key = (direction, row['seq'])
                if seq_key in seq_tracker[direction]['seen_seqs']:
                    anomalies['retransmissions'].append({
                        'time': row['time'],
                        'src': row['src'],
                        'dst': row['dst'],
                        'sport': row['sport'],
                        'dport': row['dport'],
                        'seq': row['seq'],
                        'type': 'retransmission'
                    })
                else:
                    seq_tracker[direction]['seen_seqs'].add(seq_key)
            
            # 检测重复 ACK：相同的 ACK 号连续出现
            if flags['ACK'] and not flags['SYN']:
                ack_key = (reverse_direction, row['ack'])
                if seq_tracker[reverse_direction]['last_ack'] == row['ack']:
                    anomalies['duplicate_acks'].append({
                        'time': row['time'],
                        'src': row['src'],
                        'dst': row['dst'],
                        'sport': row['sport'],
                        'dport': row['dport'],
                        'ack': row['ack'],
                        'type': 'duplicate_ack'
                    })
                seq_tracker[reverse_direction]['last_ack'] = row['ack']
            
            # 检测乱序：序列号不连续（向后跳）
            if row['payload_len'] > 0:
                if seq_tracker[direction]['last_seq'] is not None:
                    expected_seq = seq_tracker[direction]['last_seq'] + row['payload_len']
                    if row['seq'] > expected_seq:
                        anomalies['out_of_order'].append({
                            'time': row['time'],
                            'src': row['src'],
                            'dst': row['dst'],
                            'sport': row['sport'],
                            'dport': row['dport'],
                            'seq': row['seq'],
                            'expected_seq': expected_seq,
                            'type': 'out_of_order'
                        })
                seq_tracker[direction]['last_seq'] = row['seq']
    
    return anomalies


def extract_rtt(packets, method='seq_ack'):
    """
    提取 RTT（往返时间）
    方法1: seq_ack - 通过 SEQ-ACK 匹配
    方法2: tcp_timestamp - 通过 TCP 时间戳选项（如果可用）
    """
    from scapy.layers.inet import TCP, IP
    
    rtt_records = []
    
    if method == 'seq_ack':
        # 方法1: SEQ-ACK 匹配
        sent_packets = {}  # key: (src, dst, sport, dport, seq), value: time
        
        for pkt in packets:
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                tcp = pkt[TCP]
                ip = pkt[IP]
                
                # 记录发送的数据包（有负载或特殊标志）
                has_data = len(tcp.payload) > 0 or (tcp.flags & 0x02) or (tcp.flags & 0x01)  # SYN or FIN
                
                if has_data:
                    key = (ip.src, ip.dst, tcp.sport, tcp.dport, tcp.seq)
                    sent_packets[key] = pkt.time
                
                # 匹配 ACK
                if tcp.flags & 0x10:  # ACK flag
                    # 查找匹配的发送包
                    for k, send_time in list(sent_packets.items()):
                        if (k[0] == ip.dst and k[1] == ip.src and
                            k[2] == tcp.dport and k[3] == tcp.sport and
                            tcp.ack >= k[4]):
                            rtt = pkt.time - send_time
                            if 0 < rtt < 10:  # 过滤异常值（RTT 应该在合理范围内）
                                rtt_records.append({
                                    'time': pkt.time,
                                    'rtt': rtt,
                                    'src': ip.src,
                                    'dst': ip.dst,
                                    'sport': tcp.sport,
                                    'dport': tcp.dport
                                })
                            # 删除已匹配的包
                            del sent_packets[k]
                            break
    
    elif method == 'tcp_timestamp':
        # 方法2: TCP 时间戳选项（如果数据包包含时间戳）
        ts_val_sent = {}  # key: (src, dst, sport, dport), value: (ts_val, time)
        
        for pkt in packets:
            if pkt.haslayer(TCP) and pkt.haslayer(IP):
                tcp = pkt[TCP]
                ip = pkt[IP]
                
                # 检查 TCP 选项中的时间戳
                if hasattr(tcp, 'options') and tcp.options:
                    ts_val = None
                    ts_ecr = None
                    
                    for opt in tcp.options:
                        if opt[0] == 'Timestamp':
                            ts_val, ts_ecr = opt[1]
                            break
                    
                    if ts_val is not None:
                        direction = (ip.src, ip.dst, tcp.sport, tcp.dport)
                        reverse_direction = (ip.dst, ip.src, tcp.dport, tcp.sport)
                        
                        # 记录发送时间戳
                        if direction not in ts_val_sent:
                            ts_val_sent[direction] = {}
                        ts_val_sent[direction][ts_val] = pkt.time
                        
                        # 匹配回显时间戳
                        if ts_ecr and reverse_direction in ts_val_sent:
                            for sent_ts_val, send_time in ts_val_sent[reverse_direction].items():
                                if sent_ts_val == ts_ecr:
                                    rtt = pkt.time - send_time
                                    if 0 < rtt < 10:
                                        rtt_records.append({
                                            'time': pkt.time,
                                            'rtt': rtt,
                                            'src': ip.src,
                                            'dst': ip.dst,
                                            'sport': tcp.sport,
                                            'dport': tcp.dport
                                        })
                                    break
    
    return rtt_records


def compute_throughput(df, window=1.0, unit='bps'):
    """
    计算固定时间窗口的吞吐率
    window: 时间窗口大小（秒）
    unit: 'bps' (bits per second) 或 'Bps' (bytes per second)
    """
    df = df.sort_values("time")
    start = df["time"].min()
    
    # 创建时间窗口
    df["time_bin"] = ((df["time"] - start) // window)
    
    # 计算每个窗口的吞吐率
    throughput_data = []
    for bin_id, group in df.groupby("time_bin"):
        total_bytes = group["len"].sum()
        window_start = start + bin_id * window
        window_end = start + (bin_id + 1) * window
        
        if unit == 'bps':
            throughput = total_bytes * 8 / window  # bits per second
        else:
            throughput = total_bytes / window  # bytes per second
        
        throughput_data.append({
            'time': window_start + window / 2,  # 窗口中点时间
            'throughput': throughput,
            'packet_count': len(group),
            'window_start': window_start,
            'window_end': window_end
        })
    
    return pd.DataFrame(throughput_data)


def analyze_link_stability(rtt_records, throughput_df):
    """
    分析链路稳定性与拥塞迹象
    返回波动、峰值、下降段等指标
    """
    stability_metrics = {
        'rtt_stats': {},
        'throughput_stats': {},
        'rtt_fluctuations': [],
        'throughput_peaks': [],
        'throughput_drops': []
    }
    
    # RTT 统计
    if rtt_records:
        rtt_df = pd.DataFrame(rtt_records)
        rtt_values = rtt_df['rtt'].values
        
        stability_metrics['rtt_stats'] = {
            'mean': float(np.mean(rtt_values)),
            'std': float(np.std(rtt_values)),
            'min': float(np.min(rtt_values)),
            'max': float(np.max(rtt_values)),
            'median': float(np.median(rtt_values)),
            'p95': float(np.percentile(rtt_values, 95)),
            'p99': float(np.percentile(rtt_values, 99))
        }
        
        # 检测 RTT 波动（标准差超过均值的 50% 认为不稳定）
        if stability_metrics['rtt_stats']['std'] > stability_metrics['rtt_stats']['mean'] * 0.5:
            stability_metrics['rtt_fluctuations'].append({
                'type': 'high_variance',
                'severity': 'high' if stability_metrics['rtt_stats']['std'] > stability_metrics['rtt_stats']['mean'] else 'medium',
                'description': f"RTT 波动较大，标准差为 {stability_metrics['rtt_stats']['std']:.4f}s"
            })
        
        # 检测 RTT 峰值（超过 p95 的值）
        high_rtt_threshold = stability_metrics['rtt_stats']['p95']
        high_rtt_periods = rtt_df[rtt_df['rtt'] > high_rtt_threshold]
        if len(high_rtt_periods) > 0:
            stability_metrics['rtt_fluctuations'].append({
                'type': 'rtt_spikes',
                'count': len(high_rtt_periods),
                'threshold': high_rtt_threshold,
                'description': f"检测到 {len(high_rtt_periods)} 个 RTT 峰值（> {high_rtt_threshold:.4f}s）"
            })
    
    # 吞吐率统计
    if not throughput_df.empty:
        throughput_values = throughput_df['throughput'].values
        
        stability_metrics['throughput_stats'] = {
            'mean': float(np.mean(throughput_values)),
            'std': float(np.std(throughput_values)),
            'min': float(np.min(throughput_values)),
            'max': float(np.max(throughput_values)),
            'median': float(np.median(throughput_values))
        }
        
        # 检测吞吐率峰值（超过均值 + 2*标准差）
        mean_tp = stability_metrics['throughput_stats']['mean']
        std_tp = stability_metrics['throughput_stats']['std']
        peak_threshold = mean_tp + 2 * std_tp
        
        peaks = throughput_df[throughput_df['throughput'] > peak_threshold]
        if len(peaks) > 0:
            stability_metrics['throughput_peaks'] = peaks.to_dict('records')
        
        # 检测吞吐率下降段（连续下降超过 3 个窗口，且下降幅度 > 50%）
        if len(throughput_values) > 3:
            for i in range(len(throughput_values) - 2):
                window1 = throughput_values[i]
                window2 = throughput_values[i + 1]
                window3 = throughput_values[i + 2]
                
                if window1 > 0 and window2 < window1 * 0.7 and window3 < window2 * 0.7:
                    drop_percentage = (window1 - window3) / window1 * 100
                    if drop_percentage > 50:
                        stability_metrics['throughput_drops'].append({
                            'time': throughput_df.iloc[i]['time'],
                            'start_throughput': window1,
                            'end_throughput': window3,
                            'drop_percentage': drop_percentage,
                            'description': f"在时间 {throughput_df.iloc[i]['time']:.2f}s 附近检测到吞吐率下降 {drop_percentage:.1f}%"
                        })
    
    return stability_metrics
