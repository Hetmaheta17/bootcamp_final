"""
feature_engineering.py - Network Traffic Feature Engineering
Transforms raw packet data into ML-ready feature vectors.
Computes statistical and behavioral features over time windows.
"""

import logging
import math
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

# Rolling window for traffic stats (default: 60 seconds)
WINDOW_SECONDS = 60

# Per-IP packet history buffer
ip_packet_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=10000))

# Port access history per source IP
ip_port_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))

# TCP handshake tracking: {(src_ip, dst_ip, dst_port): {syn_count, ack_count}}
tcp_handshake_tracker: Dict[str, dict] = defaultdict(lambda: {"syn": 0, "ack": 0})


def update_traffic_history(packet: dict) -> None:
    """
    Update in-memory traffic history with new packet.
    Called for each captured packet to maintain rolling windows.
    
    Args:
        packet: Packet feature dictionary
    """
    src_ip = packet.get("source_ip") or "unknown"
    dst_ip = packet.get("destination_ip") or "unknown"
    dst_port = packet.get("destination_port") or 0
    flags = packet.get("flags") or ""
    ts = packet.get("timestamp") or datetime.now(timezone.utc).isoformat()

    # Store packet time for rate calculation
    ip_packet_history[src_ip].append({"ts": ts, "size": packet.get("packet_size", 0)})

    # Store destination ports for port scan detection
    ip_port_history[src_ip].append(dst_port)

    # Track TCP handshake
    if "SYN" in flags and "ACK" not in flags:
        key = f"{src_ip}_{dst_ip}_{dst_port}"
        tcp_handshake_tracker[key]["syn"] += 1
    elif "ACK" in flags:
        key = f"{src_ip}_{dst_ip}_{dst_port}"
        tcp_handshake_tracker[key]["ack"] += 1


def _get_recent_packets(src_ip: str, window_sec: int = WINDOW_SECONDS) -> list:
    """
    Get packets from the last window_sec seconds for a given source IP.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_sec)
    recent = []
    for p in ip_packet_history[src_ip]:
        try:
            ts = datetime.fromisoformat(p["ts"])
            if ts >= cutoff:
                recent.append(p)
        except Exception:
            continue
    return recent


def calculate_packet_rate(src_ip: str, window_sec: int = WINDOW_SECONDS) -> float:
    """
    Calculate packets per second from source IP in rolling window.
    
    Args:
        src_ip: Source IP address
        window_sec: Time window in seconds
        
    Returns:
        Packet rate (packets/second)
    """
    recent = _get_recent_packets(src_ip, window_sec)
    if not recent:
        return 0.0
    return len(recent) / window_sec


def calculate_syn_flood_ratio(src_ip: str) -> float:
    """
    Calculate ratio of SYN packets to total TCP connections.
    High ratio (>0.8) indicates SYN flood attack.
    
    Args:
        src_ip: Source IP address
        
    Returns:
        SYN flood ratio (0.0 to 1.0)
    """
    total_syns = 0
    total_acks = 0

    for key, counts in tcp_handshake_tracker.items():
        if key.startswith(src_ip + "_"):
            total_syns += counts.get("syn", 0)
            total_acks += counts.get("ack", 0)

    if total_syns == 0:
        return 0.0

    # Higher ratio = more incomplete handshakes = SYN flood indicator
    return total_syns / max(total_syns + total_acks, 1)


def calculate_failed_handshake_rate(src_ip: str) -> float:
    """
    Calculate percentage of TCP connections that failed (SYN without ACK).
    
    Args:
        src_ip: Source IP address
        
    Returns:
        Failed handshake rate (0.0 to 1.0)
    """
    failed = 0
    total = 0

    for key, counts in tcp_handshake_tracker.items():
        if key.startswith(src_ip + "_"):
            syn_count = counts.get("syn", 0)
            ack_count = counts.get("ack", 0)
            total += syn_count
            failed += max(0, syn_count - ack_count)

    if total == 0:
        return 0.0
    return failed / total


def calculate_unique_destination_count(src_ip: str, window_sec: int = WINDOW_SECONDS) -> int:
    """
    Count unique destination IPs contacted by source IP.
    High count indicates reconnaissance or scanning.
    
    Args:
        src_ip: Source IP address
        window_sec: Time window
        
    Returns:
        Number of unique destinations
    """
    # Count from packet history
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_sec)
    unique_dsts = set()
    for p in ip_packet_history.get(src_ip, []):
        try:
            ts = datetime.fromisoformat(p["ts"])
            if ts >= cutoff and "dst" in p:
                unique_dsts.add(p.get("dst", ""))
        except Exception:
            continue
    return len(unique_dsts)


def calculate_port_scan_score(src_ip: str) -> float:
    """
    Calculate port scanning likelihood score.
    Based on ratio of unique ports contacted vs total packets.
    
    Args:
        src_ip: Source IP address
        
    Returns:
        Port scan score (0.0 to 1.0)
    """
    ports = list(ip_port_history.get(src_ip, []))
    if not ports:
        return 0.0

    unique_ports = len(set(ports))
    total_packets = len(ports)

    # High unique-to-total ratio = likely port scanning
    ratio = unique_ports / total_packets
    # Also flag if >50 unique ports seen
    port_diversity = min(unique_ports / 100.0, 1.0)
    return max(ratio * 0.6 + port_diversity * 0.4, 0.0)


def calculate_port_entropy(src_ip: str) -> float:
    """
    Calculate Shannon entropy of destination ports.
    High entropy (~uniform distribution) suggests port scanning.
    Normal traffic shows low entropy (traffic to few known ports).
    
    Args:
        src_ip: Source IP address
        
    Returns:
        Shannon entropy value (0.0 to log2(N))
    """
    ports = list(ip_port_history.get(src_ip, []))
    if not ports:
        return 0.0

    # Count port frequencies
    port_counts = defaultdict(int)
    for p in ports:
        port_counts[p] += 1

    total = len(ports)
    entropy = 0.0
    for count in port_counts.values():
        prob = count / total
        if prob > 0:
            entropy -= prob * math.log2(prob)

    return round(entropy, 4)


def calculate_bytes_per_second(src_ip: str, window_sec: int = WINDOW_SECONDS) -> float:
    """
    Calculate average bytes per second from source IP.
    High value may indicate data exfiltration.
    """
    recent = _get_recent_packets(src_ip, window_sec)
    if not recent:
        return 0.0
    total_bytes = sum(p.get("size", 0) for p in recent)
    return total_bytes / window_sec


def extract_feature_vector(packet: dict, src_ip: str) -> dict:
    """
    Generate a complete ML feature vector for a packet from source IP.
    
    This is the core function - called for each anomaly detection cycle.
    
    Args:
        packet: Current packet features
        src_ip: Source IP to compute stats for
        
    Returns:
        Feature vector dictionary with normalized values
    """
    # Update history first
    update_traffic_history(packet)

    flags = packet.get("flags") or ""

    features = {
        # Packet-level features
        "packet_size": packet.get("packet_size") or 0,
        "payload_size": packet.get("payload_size") or 0,
        "destination_port": packet.get("destination_port") or 0,
        "source_port": packet.get("source_port") or 0,
        "protocol_tcp": 1 if packet.get("protocol") == "TCP" else 0,
        "protocol_udp": 1 if packet.get("protocol") == "UDP" else 0,
        "protocol_icmp": 1 if packet.get("protocol") == "ICMP" else 0,
        "has_syn": 1 if "SYN" in flags else 0,
        "has_ack": 1 if "ACK" in flags else 0,
        "has_rst": 1 if "RST" in flags else 0,

        # Behavioral/statistical features (key ML signals)
        "packet_rate": calculate_packet_rate(src_ip),
        "bytes_per_second": calculate_bytes_per_second(src_ip),
        "syn_flood_ratio": calculate_syn_flood_ratio(src_ip),
        "failed_handshake_rate": calculate_failed_handshake_rate(src_ip),
        "unique_destination_count": calculate_unique_destination_count(src_ip),
        "port_scan_score": calculate_port_scan_score(src_ip),
        "port_entropy": calculate_port_entropy(src_ip),

        # Well-known port flags
        "is_well_known_port": 1 if packet.get("destination_port", 0) < 1024 else 0,
        "is_ssh_port": 1 if packet.get("destination_port") == 22 else 0,
        "is_rdp_port": 1 if packet.get("destination_port") == 3389 else 0,

        # Source IP metadata
        "source_ip": src_ip
    }

    return features


def build_feature_dataframe(packets: List[dict]) -> pd.DataFrame:
    """
    Process a batch of packets into a pandas DataFrame for ML.
    
    Args:
        packets: List of packet feature dicts
        
    Returns:
        DataFrame with one row per packet, ML-ready
    """
    rows = []
    for pkt in packets:
        src_ip = pkt.get("source_ip") or "0.0.0.0"
        fvec = extract_feature_vector(pkt, src_ip)
        rows.append(fvec)

    if not rows:
        return pd.DataFrame()

    df = pd.DataFrame(rows)

    # Drop non-numeric columns for ML (keep for reference)
    numeric_cols = [c for c in df.columns if c != "source_ip"]
    df_numeric = df[numeric_cols].fillna(0)

    # Normalize packet_size and bytes_per_second (min-max scaling)
    for col in ["packet_size", "bytes_per_second", "packet_rate"]:
        if col in df_numeric.columns:
            col_max = df_numeric[col].max()
            if col_max > 0:
                df_numeric[col] = df_numeric[col] / col_max

    return df_numeric


def get_feature_names() -> List[str]:
    """
    Return the ordered list of feature names used in ML training.
    
    Returns:
        List of feature column names
    """
    return [
        "packet_size", "payload_size", "destination_port", "source_port",
        "protocol_tcp", "protocol_udp", "protocol_icmp",
        "has_syn", "has_ack", "has_rst",
        "packet_rate", "bytes_per_second",
        "syn_flood_ratio", "failed_handshake_rate",
        "unique_destination_count", "port_scan_score", "port_entropy",
        "is_well_known_port", "is_ssh_port", "is_rdp_port"
    ]


def get_feature_descriptions() -> dict:
    """
    Return human-readable descriptions for each feature.
    Used by XAI engine to explain anomaly detections.
    """
    return {
        "packet_size": "Size of the network packet in bytes",
        "payload_size": "Size of packet payload (data portion)",
        "destination_port": "Target port number",
        "source_port": "Originating port number",
        "protocol_tcp": "Is TCP protocol (1=yes)",
        "protocol_udp": "Is UDP protocol (1=yes)",
        "protocol_icmp": "Is ICMP protocol (1=yes)",
        "has_syn": "SYN flag present (connection initiation)",
        "has_ack": "ACK flag present (connection acknowledged)",
        "has_rst": "RST flag present (connection reset)",
        "packet_rate": "Packets per second from source IP",
        "bytes_per_second": "Data transfer rate from source IP",
        "syn_flood_ratio": "Ratio of SYN to ACK packets (high = flood)",
        "failed_handshake_rate": "Rate of incomplete TCP handshakes",
        "unique_destination_count": "Number of unique destinations contacted",
        "port_scan_score": "Likelihood score of port scanning behavior",
        "port_entropy": "Shannon entropy of destination ports (high = scan)",
        "is_well_known_port": "Targeting a well-known port (<1024)",
        "is_ssh_port": "Targeting SSH port 22",
        "is_rdp_port": "Targeting RDP port 3389"
    }


def reset_traffic_history() -> None:
    """Clear all in-memory traffic history (e.g., for new capture session)."""
    global ip_packet_history, ip_port_history, tcp_handshake_tracker
    ip_packet_history.clear()
    ip_port_history.clear()
    tcp_handshake_tracker.clear()
    logger.info("Traffic history cleared.")
