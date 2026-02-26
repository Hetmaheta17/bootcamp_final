"""
agents/classifier_agent.py - Threat Classifier Agent
Uses LLM + ML to classify attack type with confidence.
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)

ATTACK_TYPES = [
    "DDoS", "Port_Scan", "Data_Exfiltration",
    "Brute_Force", "Reconnaissance", "SYN_Flood", "Unknown_Anomaly"
]

CLASSIFICATION_RULES = {
    "SYN_Flood": lambda f: f.get("syn_flood_ratio", 0) > 0.7 and f.get("has_syn", 0) == 1,
    "Port_Scan": lambda f: f.get("port_entropy", 0) > 6.0 or f.get("port_scan_score", 0) > 0.6,
    "Data_Exfiltration": lambda f: f.get("bytes_per_second", 0) > 0.8 and f.get("payload_size", 0) > 1000,
    "Brute_Force": lambda f: f.get("is_ssh_port", 0) == 1 or f.get("is_rdp_port", 0) == 1,
    "Reconnaissance": lambda f: f.get("unique_destination_count", 0) > 20,
}


class ClassifierAgent:
    """
    Agent 2: Threat Classifier
    Classifies detected anomalies into specific attack categories.
    """

    def run(self, feature_vector: dict, anomaly_result: dict,
            llm_engine=None) -> dict:
        """
        Classify the type of attack using rules + ML + optional LLM.
        
        Args:
            feature_vector: Feature dictionary from feature_engineering
            anomaly_result: ML anomaly detection result
            llm_engine: Optional LLM engine for enhanced classification
            
        Returns:
            Classification result with attack type and confidence
        """
        try:
            # First priority: RF model classification (if available)
            if "attack_type" in anomaly_result and anomaly_result["attack_type"] != "Unknown_Anomaly":
                ml_attack_type = anomaly_result["attack_type"]
                ml_confidence = anomaly_result.get("rf_confidence", anomaly_result.get("confidence", 70))
                return {
                    "attack_type": ml_attack_type,
                    "confidence": round(ml_confidence, 1),
                    "method": "RandomForest",
                    "attack_probabilities": anomaly_result.get("attack_probabilities", {}),
                    "is_threat": ml_attack_type != "Normal"
                }

            # Second: Rule-based classification
            rule_result = self._rule_based_classify(feature_vector)
            if rule_result["attack_type"] != "Unknown_Anomaly":
                return rule_result

            # Third: Fallback to anomaly score heuristic
            return self._heuristic_classify(anomaly_result, feature_vector)

        except Exception as e:
            logger.error(f"ClassifierAgent error: {e}")
            return {
                "attack_type": "Unknown_Anomaly",
                "confidence": 50.0,
                "method": "Fallback",
                "is_threat": True
            }

    def _rule_based_classify(self, features: dict) -> dict:
        """Apply rule-based classification logic."""
        for attack_type, rule_fn in CLASSIFICATION_RULES.items():
            try:
                if rule_fn(features):
                    return {
                        "attack_type": attack_type,
                        "confidence": 75.0,
                        "method": "RuleBased",
                        "is_threat": True
                    }
            except Exception:
                continue

        return {
            "attack_type": "Unknown_Anomaly",
            "confidence": 50.0,
            "method": "RuleBased",
            "is_threat": True
        }

    def _heuristic_classify(self, anomaly_result: dict, features: dict) -> dict:
        """Classify based on anomaly score when other methods fail."""
        score = anomaly_result.get("anomaly_score", 0)
        if score > 0.7:
            return {"attack_type": "SYN_Flood", "confidence": score * 80, "method": "Heuristic", "is_threat": True}
        elif score > 0.4:
            return {"attack_type": "Reconnaissance", "confidence": score * 70, "method": "Heuristic", "is_threat": True}
        else:
            return {"attack_type": "Unknown_Anomaly", "confidence": 50.0, "method": "Heuristic", "is_threat": False}
