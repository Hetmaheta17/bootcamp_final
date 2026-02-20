"""
agents/summarizer_agent.py - Traffic Summarizer Agent
Input: feature vector + anomaly result
Output: Structured traffic summary
"""

import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class SummarizerAgent:
    """
    Agent 1: Traffic Summarizer
    Takes raw feature vectors and ML results and produces structured summaries.
    """

    def run(self, feature_vector: dict, anomaly_result: dict, packet: dict) -> dict:
        """
        Generate a structured traffic summary from feature data.
        
        Args:
            feature_vector: Computed features from feature_engineering
            anomaly_result: ML prediction result
            packet: Raw packet data
            
        Returns:
            Structured traffic summary
        """
        try:
            summary = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "source_ip": packet.get("source_ip", "unknown"),
                "destination_ip": packet.get("destination_ip", "unknown"),
                "protocol": packet.get("protocol", "UNKNOWN"),
                "destination_port": packet.get("destination_port", 0),
                "packet_size": packet.get("packet_size", 0),
                "traffic_behavior": self._classify_behavior(feature_vector),
                "anomaly_label": anomaly_result.get("label", "Normal"),
                "anomaly_score": anomaly_result.get("anomaly_score", 0.0),
                "confidence": anomaly_result.get("confidence", 0.0),
                "key_indicators": self._extract_key_indicators(feature_vector),
                "traffic_volume_rating": self._rate_traffic_volume(feature_vector),
                "summary_text": self._generate_summary_text(feature_vector, anomaly_result, packet)
            }
            return summary
        except Exception as e:
            logger.error(f"SummarizerAgent error: {e}")
            return {"error": str(e), "timestamp": datetime.now(timezone.utc).isoformat()}

    def _classify_behavior(self, features: dict) -> str:
        """Classify traffic behavior pattern."""
        syn_ratio = features.get("syn_flood_ratio", 0)
        port_entropy = features.get("port_entropy", 0)
        pkt_rate = features.get("packet_rate", 0)
        bytes_per_sec = features.get("bytes_per_second", 0)

        if syn_ratio > 0.7:
            return "SYN_Flood_Pattern"
        elif port_entropy > 6.0:
            return "Port_Scanning"
        elif bytes_per_sec > 0.8:
            return "High_Volume_Transfer"
        elif pkt_rate > 0.8:
            return "High_Rate_Traffic"
        else:
            return "Normal_Traffic"

    def _extract_key_indicators(self, features: dict) -> list:
        """Extract the most suspicious indicators from features."""
        indicators = []
        thresholds = [
            ("syn_flood_ratio", 0.5, "High SYN flood ratio"),
            ("port_entropy", 5.0, "High port entropy"),
            ("packet_rate", 0.7, "High packet rate"),
            ("failed_handshake_rate", 0.4, "Failed TCP handshakes"),
            ("port_scan_score", 0.6, "Port scan behavior")
        ]
        for feat, threshold, label in thresholds:
            if features.get(feat, 0) >= threshold:
                indicators.append({"indicator": label, "value": round(features[feat], 3)})
        return indicators

    def _rate_traffic_volume(self, features: dict) -> str:
        """Rate traffic volume as Low/Medium/High/Critical."""
        rate = features.get("packet_rate", 0)
        if rate > 0.9:
            return "Critical"
        elif rate > 0.7:
            return "High"
        elif rate > 0.4:
            return "Medium"
        else:
            return "Low"

    def _generate_summary_text(self, features: dict, anomaly: dict, packet: dict) -> str:
        """Generate human-readable traffic summary."""
        src = packet.get("source_ip", "unknown")
        dst = packet.get("destination_ip", "unknown")
        proto = packet.get("protocol", "UNKNOWN")
        label = anomaly.get("label", "Normal")
        score = anomaly.get("anomaly_score", 0)
        behavior = self._classify_behavior(features)

        return (
            f"Traffic from {src} to {dst} via {proto} classified as {label} "
            f"(anomaly score: {score:.3f}). Behavioral pattern: {behavior}. "
            f"Packet rate: {features.get('packet_rate', 0):.3f}, "
            f"SYN ratio: {features.get('syn_flood_ratio', 0):.3f}, "
            f"Port entropy: {features.get('port_entropy', 0):.2f}."
        )
