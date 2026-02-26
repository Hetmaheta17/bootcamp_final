"""
packet_capture.py - Real-Time Network Packet Capture Module
Uses Scapy to capture live network traffic in a background thread.
Supports TCP, UDP, ICMP, DNS, HTTP protocols.
"""

import threading
import logging
import queue
from datetime import datetime, timezone
from typing import Callable, Optional

logger = logging.getLogger(__name__)

# Global packet buffer queue (thread-safe)
packet_queue = queue.Queue(maxsize=10000)
capture_active = False
capture_thread: Optional[threading.Thread] = None
capture_start_time: Optional[datetime] = None

# Stats counter
capture_stats = {
    "total_captured": 0,
    "tcp": 0,
    "udp": 0,
    "icmp": 0,
    "other": 0,
    "errors": 0
}


def extract_packet_features(packet) -> Optional[dict]:
    """
    Extract structured features from a Scapy packet object.
    
    Args:
        packet: Scapy packet object
        
    Returns:
        Dictionary of packet features or None if extraction fails
    """
    try:
        # Try importing scapy - gracefully handle if not installed
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.dns import DNS
        from scapy.all import Raw

        features = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": None,
            "destination_ip": None,
            "source_port": 0,
            "destination_port": 0,
            "protocol": "UNKNOWN",
            "packet_size": len(packet),
            "flags": "",
            "payload_size": 0
        }

        # Extract IP layer
        if packet.haslayer(IP):
            features["source_ip"] = packet[IP].src
            features["destination_ip"] = packet[IP].dst

        # Extract TCP layer
        if packet.haslayer(TCP):
            features["protocol"] = "TCP"
            features["source_port"] = packet[TCP].sport
            features["destination_port"] = packet[TCP].dport
            # TCP flags as readable string
            tcp_flags = packet[TCP].flags
            flag_map = {
                0x02: "SYN", 0x10: "ACK", 0x04: "RST",
                0x01: "FIN", 0x08: "PSH", 0x20: "URG"
            }
            flags_list = [name for bit, name in flag_map.items() if tcp_flags & bit]
            features["flags"] = ",".join(flags_list)

        # Extract UDP layer
        elif packet.haslayer(UDP):
            features["protocol"] = "UDP"
            features["source_port"] = packet[UDP].sport
            features["destination_port"] = packet[UDP].dport
            # Detect DNS over UDP
            if packet.haslayer(DNS):
                features["protocol"] = "DNS"

        # Extract ICMP layer
        elif packet.haslayer(ICMP):
            features["protocol"] = "ICMP"

        # Payload size for data exfiltration detection
        if packet.haslayer(Raw):
            features["payload_size"] = len(packet[Raw].load)

        # HTTP detection via port
        if features.get("destination_port") in [80, 8080]:
            features["protocol"] = "HTTP"
        elif features.get("destination_port") == 443:
            features["protocol"] = "HTTPS"

        return features

    except Exception as e:
        logger.debug(f"Feature extraction error: {e}")
        return None


def packet_handler(packet) -> None:
    """
    Callback function invoked by Scapy for each captured packet.
    Extracts features and puts them in the thread-safe queue.
    
    Args:
        packet: Raw Scapy packet
    """
    global capture_stats, capture_active

    if not capture_active:
        return

    try:
        features = extract_packet_features(packet)
        if features:
            # Non-blocking put; drop if queue is full
            if not packet_queue.full():
                packet_queue.put(features, block=False)

            # Update protocol stats
            proto = features.get("protocol", "UNKNOWN")
            capture_stats["total_captured"] += 1
            if proto == "TCP":
                capture_stats["tcp"] += 1
            elif proto == "UDP":
                capture_stats["udp"] += 1
            elif proto == "ICMP":
                capture_stats["icmp"] += 1
            else:
                capture_stats["other"] += 1

    except Exception as e:
        capture_stats["errors"] += 1
        logger.error(f"Packet handler error: {e}")


def start_packet_capture(interface: str = "eth0", packet_count: int = 0,
                          callback: Optional[Callable] = None) -> bool:
    """
    Start threaded real-time packet capture on the specified interface.
    
    Args:
        interface: Network interface name (e.g., 'eth0', 'wlan0', 'en0')
        packet_count: Number of packets to capture (0 = infinite)
        callback: Optional callback for each packet (uses packet_handler by default)
        
    Returns:
        True if capture started successfully, False otherwise
    """
    global capture_active, capture_thread

    if capture_active:
        logger.warning("Packet capture already running.")
        return False

    handler = callback or packet_handler

    def _capture_worker():
        global capture_active, capture_start_time
        try:
            from scapy.all import sniff
            logger.info(f"Starting packet capture on interface: {interface}")
            capture_active = True
            capture_start_time = datetime.now(timezone.utc)
            sniff(
                iface=interface,
                prn=handler,
                count=packet_count,
                store=False,  # Don't store in memory - process live
                stop_filter=lambda _: not capture_active
            )
        except PermissionError:
            logger.error("Permission denied. Run with sudo/administrator privileges.")
            capture_active = False
        except Exception as e:
            logger.error(f"Capture error: {e}")
            capture_active = False

    capture_thread = threading.Thread(target=_capture_worker, daemon=True, name="PacketCaptureThread")
    capture_thread.start()
    logger.info("Packet capture thread started.")
    return True


def stop_packet_capture() -> None:
    """
    Stop the active packet capture thread gracefully.
    """
    global capture_active
    capture_active = False
    # Do not join the thread to avoid blocking the main API response
    logger.info("Packet capture stopped.")



def clear_packet_queue() -> None:
    """Clear all pending packets from the queue."""
    with packet_queue.mutex:
        packet_queue.queue.clear()
    logger.info("Packet queue cleared.")


def get_capture_stats() -> dict:
    """Return current capture statistics."""
    start_ts = None
    if capture_active and capture_start_time:
        start_ts = capture_start_time.isoformat()
    elif synthetic_generator.running and synthetic_generator.start_time:
       start_ts = synthetic_generator.start_time.isoformat()
        
    return {**capture_stats, "queue_size": packet_queue.qsize(), "start_time": start_ts}


def get_packet_batch(batch_size: int = 100) -> list:
    """
    Drain up to batch_size packets from the queue for processing.
    
    Args:
        batch_size: Maximum number of packets to retrieve
        
    Returns:
        List of packet feature dictionaries
    """
    packets = []
    for _ in range(batch_size):
        try:
            pkt = packet_queue.get_nowait()
            packets.append(pkt)
        except queue.Empty:
            break
    return packets


# ─────────────────────────────────────────────
# Synthetic Traffic Generator for Testing/Demo
# ─────────────────────────────────────────────

import random
import time


class SyntheticTrafficGenerator:
    """
    Generates realistic synthetic network traffic for testing and demo purposes.
    Simulates normal traffic mixed with attack patterns.
    """

    ATTACK_TYPES = ["normal", "syn_flood", "port_scan", "data_exfil", "brute_force"]
    PROTOCOLS = ["TCP", "UDP", "ICMP", "DNS", "HTTP", "HTTPS"]
    PRIVATE_IPS = [f"192.168.1.{i}" for i in range(1, 20)]
    EXTERNAL_IPS = [f"45.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)]

    def __init__(self):
        self.running = False
        self.start_time = None
        self._thread = None
        self.start_time = None

    def _generate_normal_packet(self) -> dict:
        """Generate a realistic normal traffic packet."""
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": random.choice(self.PRIVATE_IPS),
            "destination_ip": random.choice(self.EXTERNAL_IPS),
            "source_port": random.randint(1024, 65535),
            "destination_port": random.choice([80, 443, 53, 22, 25]),
            "protocol": random.choice(["TCP", "HTTP", "HTTPS", "DNS"]),
            "packet_size": random.randint(64, 1500),
            "flags": random.choice(["SYN,ACK", "ACK", "PSH,ACK"]),
            "payload_size": random.randint(0, 1400),
            "attack_type": "normal"
        }

    def _generate_syn_flood(self) -> dict:
        """Simulate SYN flood attack pattern."""
        attacker = random.choice(self.EXTERNAL_IPS)
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": attacker,
            "destination_ip": random.choice(self.PRIVATE_IPS),
            "source_port": random.randint(1024, 65535),
            "destination_port": 80,
            "protocol": "TCP",
            "packet_size": random.randint(40, 60),
            "flags": "SYN",
            "payload_size": 0,
            "attack_type": "syn_flood"
        }

    def _generate_port_scan(self) -> dict:
        """Simulate port scanning behavior."""
        attacker = random.choice(self.EXTERNAL_IPS)
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": attacker,
            "destination_ip": random.choice(self.PRIVATE_IPS),
            "source_port": random.randint(1024, 65535),
            "destination_port": random.randint(1, 65535),
            "protocol": "TCP",
            "packet_size": random.randint(40, 80),
            "flags": "SYN",
            "payload_size": 0,
            "attack_type": "port_scan"
        }

    def _generate_data_exfil(self) -> dict:
        """Simulate data exfiltration - large outbound packets."""
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": random.choice(self.PRIVATE_IPS),
            "destination_ip": random.choice(self.EXTERNAL_IPS),
            "source_port": random.randint(1024, 65535),
            "destination_port": random.choice([443, 80, 8080]),
            "protocol": "TCP",
            "packet_size": random.randint(1400, 9000),
            "flags": "PSH,ACK",
            "payload_size": random.randint(1300, 8900),
            "attack_type": "data_exfil"
        }

    def _generate_brute_force(self) -> dict:
        """Simulate brute-force SSH/RDP login attempts."""
        attacker = random.choice(self.EXTERNAL_IPS)
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": attacker,
            "destination_ip": random.choice(self.PRIVATE_IPS),
            "source_port": random.randint(1024, 65535),
            "destination_port": random.choice([22, 3389, 21]),
            "protocol": "TCP",
            "packet_size": random.randint(60, 200),
            "flags": "SYN,ACK",
            "payload_size": random.randint(20, 180),
            "attack_type": "brute_force"
        }

    def generate_packet(self, attack_type: str = None) -> dict:
        """Generate a single packet - random or specified attack type."""
        if attack_type is None:
            # 80% normal, 20% attack for realistic simulation
            weights = [0.80, 0.05, 0.05, 0.05, 0.05]
            attack_type = random.choices(self.ATTACK_TYPES, weights=weights)[0]

        generators = {
            "normal": self._generate_normal_packet,
            "syn_flood": self._generate_syn_flood,
            "port_scan": self._generate_port_scan,
            "data_exfil": self._generate_data_exfil,
            "brute_force": self._generate_brute_force
        }
        return generators.get(attack_type, self._generate_normal_packet)()

    def start(self, rate: float = 0.1):
        """
        Start continuous synthetic traffic generation.
        
        Args:
            rate: Seconds between packets (default 0.1 = 10 pps)
        """
        self.running = True
        self.start_time = datetime.now(timezone.utc)

        def _worker():
            while self.running:
                pkt = self.generate_packet()
                if not packet_queue.full():
                    packet_queue.put(pkt, block=False)
                time.sleep(rate)

        self._thread = threading.Thread(target=_worker, daemon=True, name="SyntheticTrafficThread")
        self._thread.start()
        logger.info("Synthetic traffic generator started.")

    def stop(self):
        """Stop the synthetic traffic generator."""
        self.running = False
        self.start_time = None
        logger.info("Synthetic traffic generator stopped.")

    def generate_batch(self, n: int = 100, attack_mix: dict = None) -> list:
        """
        Generate a batch of packets with configurable attack mix.
        
        Args:
            n: Number of packets
            attack_mix: Dict of {attack_type: count}, e.g. {"normal": 80, "syn_flood": 20}
            
        Returns:
            List of packet dictionaries
        """
        if attack_mix:
            packets = []
            for atype, count in attack_mix.items():
                packets += [self.generate_packet(atype) for _ in range(count)]
            random.shuffle(packets)
            return packets[:n]
        else:
            return [self.generate_packet() for _ in range(n)]


# Singleton generator instance
synthetic_generator = SyntheticTrafficGenerator()
