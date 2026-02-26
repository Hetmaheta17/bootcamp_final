"""
ml_engine.py - ML-Based Anomaly Detection Engine
Uses Isolation Forest (unsupervised) and Random Forest (supervised) for
multi-class network threat classification.
"""

import os
import logging
import pickle
import numpy as np
import pandas as pd
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

from feature_engineering import get_feature_names, build_feature_dataframe

logger = logging.getLogger(__name__)

MODEL_DIR = "models"
ISOLATION_FOREST_PATH = os.path.join(MODEL_DIR, "isolation_forest.pkl")
RANDOM_FOREST_PATH = os.path.join(MODEL_DIR, "random_forest.pkl")
SCALER_PATH = os.path.join(MODEL_DIR, "scaler.pkl")

os.makedirs(MODEL_DIR, exist_ok=True)

# Label mapping for classification
LABEL_MAP = {
    -1: "Malicious",   # Isolation Forest: -1 = anomaly
    0: "Normal",
    1: "Suspicious"
}

# Attack classification map for Random Forest
ATTACK_LABELS = ["Normal", "SYN_Flood", "Port_Scan", "Data_Exfiltration", "Brute_Force", "Reconnaissance"]
LABEL_ENCODING = {label: idx for idx, label in enumerate(ATTACK_LABELS)}


class MLEngine:
    """
    Core ML engine for network traffic anomaly detection.
    
    Supports:
    - Unsupervised detection with Isolation Forest (no labels required)
    - Supervised classification with Random Forest (requires labeled data)
    - Real-time scoring with confidence percentage
    """

    def __init__(self):
        self.isolation_forest: Optional[IsolationForest] = None
        self.random_forest: Optional[RandomForestClassifier] = None
        self.scaler: Optional[StandardScaler] = None
        self.feature_names = get_feature_names()
        self.is_trained = False
        self._load_models()

    def _load_models(self) -> None:
        """Load pre-trained models from disk if they exist."""
        try:
            if os.path.exists(ISOLATION_FOREST_PATH):
                with open(ISOLATION_FOREST_PATH, "rb") as f:
                    self.isolation_forest = pickle.load(f)
                logger.info("Isolation Forest model loaded from disk.")

            if os.path.exists(RANDOM_FOREST_PATH):
                with open(RANDOM_FOREST_PATH, "rb") as f:
                    self.random_forest = pickle.load(f)
                logger.info("Random Forest model loaded from disk.")

            if os.path.exists(SCALER_PATH):
                with open(SCALER_PATH, "rb") as f:
                    self.scaler = pickle.load(f)

            if self.isolation_forest and self.scaler:
                self.is_trained = True

        except Exception as e:
            logger.warning(f"Could not load models: {e}. Will train on first use.")

    def _save_models(self) -> None:
        """Persist trained models to disk."""
        try:
            if self.isolation_forest:
                with open(ISOLATION_FOREST_PATH, "wb") as f:
                    pickle.dump(self.isolation_forest, f)

            if self.random_forest:
                with open(RANDOM_FOREST_PATH, "wb") as f:
                    pickle.dump(self.random_forest, f)

            if self.scaler:
                with open(SCALER_PATH, "wb") as f:
                    pickle.dump(self.scaler, f)

            logger.info("Models saved to disk.")
        except Exception as e:
            logger.error(f"Failed to save models: {e}")

    def train_isolation_forest(self, packets: List[dict],
                                contamination: float = 0.1) -> None:
        """
        Train Isolation Forest on baseline (assumed mostly normal) traffic.
        
        The Isolation Forest algorithm works by randomly partitioning features
        and measuring how quickly each sample can be "isolated" from others.
        Anomalies are isolated in fewer splits → lower anomaly score.
        
        Args:
            packets: List of packet feature dicts (baseline traffic)
            contamination: Expected fraction of anomalies in training data
        """
        logger.info(f"Training Isolation Forest on {len(packets)} packets...")

        df = build_feature_dataframe(packets)
        if df.empty:
            logger.error("Empty feature DataFrame - cannot train.")
            return

        X = df[self.feature_names].values

        # Fit scaler on training data
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)

        # Train Isolation Forest
        # n_estimators=100: ensemble of 100 isolation trees
        # contamination: expected anomaly fraction
        self.isolation_forest = IsolationForest(
            n_estimators=200,
            contamination=contamination,
            max_samples="auto",
            random_state=42,
            n_jobs=-1
        )
        self.isolation_forest.fit(X_scaled)
        self.is_trained = True
        self._save_models()
        logger.info("Isolation Forest training complete.")

    def train_random_forest(self, packets: List[dict],
                             labels: List[str]) -> dict:
        """
        Train supervised Random Forest classifier for multi-class attack detection.
        Requires labeled training data.
        
        Args:
            packets: List of packet feature dicts
            labels: Corresponding attack type labels
            
        Returns:
            Training metrics dictionary
        """
        logger.info(f"Training Random Forest on {len(packets)} labeled samples...")

        df = build_feature_dataframe(packets)
        if df.empty or not labels:
            return {"error": "Insufficient training data"}

        X = df[self.feature_names].values
        y = [LABEL_ENCODING.get(lbl, 0) for lbl in labels]

        # Ensure scaler is fitted
        if self.scaler is None:
            self.scaler = StandardScaler()
            X_scaled = self.scaler.fit_transform(X)
        else:
            X_scaled = self.scaler.transform(X)

        # Split for evaluation
        X_train, X_test, y_train, y_test = train_test_split(
            X_scaled, y, test_size=0.2, random_state=42, stratify=y
        )

        # Train Random Forest
        self.random_forest = RandomForestClassifier(
            n_estimators=200,
            max_depth=15,
            min_samples_split=5,
            random_state=42,
            n_jobs=-1,
            class_weight="balanced"
        )
        self.random_forest.fit(X_train, y_train)
        self._save_models()

        # Evaluate - use only labels present in data
        present_labels = sorted(set(y_train) | set(y_test))
        present_names = [ATTACK_LABELS[i] for i in present_labels if i < len(ATTACK_LABELS)]
        y_pred = self.random_forest.predict(X_test)
        report = classification_report(y_test, y_pred, labels=present_labels,
                                       target_names=present_names, output_dict=True)

        logger.info("Random Forest training complete.")
        return report

    def predict_single(self, packet: dict) -> dict:
        """
        Run anomaly detection on a single packet.
        
        Args:
            packet: Packet feature dictionary (from feature_engineering)
            
        Returns:
            Prediction result with label, confidence, and anomaly score
        """
        if not self.is_trained:
            # Auto-train with synthetic data if no model exists
            logger.warning("No trained model found. Using heuristic fallback.")
            return self._heuristic_detection(packet)

        try:
            df = build_feature_dataframe([packet])
            X = df[self.feature_names].values
            X_scaled = self.scaler.transform(X)

            # Isolation Forest prediction (-1=anomaly, 1=normal)
            if_pred = self.isolation_forest.predict(X_scaled)[0]
            # Raw anomaly score (more negative = more anomalous)
            if_score = self.isolation_forest.score_samples(X_scaled)[0]

            # Normalize anomaly score to 0-1 range
            # Typical range: -0.5 (anomalous) to 0.5 (normal)
            normalized_score = float(np.clip((if_score + 0.5) / 1.0, 0, 1))
            anomaly_score = 1.0 - normalized_score  # Invert: high = more anomalous

            # Determine label
            if anomaly_score > 0.7:
                label = "Malicious"
            elif anomaly_score > 0.4:
                label = "Suspicious"
            else:
                label = "Normal"

            confidence = anomaly_score if label != "Normal" else (1.0 - anomaly_score)

            result = {
                "label": label,
                "anomaly_score": round(anomaly_score, 4),
                "confidence": round(confidence * 100, 1),
                "model": "IsolationForest"
            }

            # If Random Forest is available, also get attack type
            if self.random_forest:
                rf_pred = self.random_forest.predict(X_scaled)[0]
                rf_proba = self.random_forest.predict_proba(X_scaled)[0]
                rf_confidence = float(np.max(rf_proba)) * 100
                attack_type = ATTACK_LABELS[rf_pred]
                
                # If Random Forest strictly classifies this as Normal, override the Isolation Forest
                # warning so we don't generate false incidents for Normal traffic.
                if attack_type == "Normal":
                    label = "Normal"
                    result["label"] = label
                    
                result["attack_type"] = attack_type
                result["rf_confidence"] = round(rf_confidence, 1)
                result["attack_probabilities"] = {
                    ATTACK_LABELS[i]: round(float(p) * 100, 1)
                    for i, p in enumerate(rf_proba)
                }

            return result

        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return self._heuristic_detection(packet)

    def predict_batch(self, packets: List[dict]) -> List[dict]:
        """
        Run anomaly detection on a batch of packets.
        
        Args:
            packets: List of packet feature dicts
            
        Returns:
            List of prediction results
        """
        return [self.predict_single(pkt) for pkt in packets]

    def _heuristic_detection(self, packet: dict) -> dict:
        """
        Rule-based fallback detection when ML model is not trained.
        Uses domain knowledge about attack signatures.
        
        Args:
            packet: Packet feature dictionary
            
        Returns:
            Heuristic detection result
        """
        score = 0.0
        flags = packet.get("flags") or ""
        proto = packet.get("protocol") or ""
        dst_port = packet.get("destination_port", 0)
        pkt_size = packet.get("packet_size", 0)
        syn_ratio = packet.get("syn_flood_ratio", 0)
        port_entropy = packet.get("port_entropy", 0)

        # Rule 1: Pure SYN without ACK = potential SYN flood
        if "SYN" in flags and "ACK" not in flags and proto == "TCP":
            score += 0.3

        # Rule 2: Very high SYN ratio
        if syn_ratio > 0.8:
            score += 0.4
            label = "SYN_Flood"

        # Rule 3: High port entropy = port scan
        if port_entropy > 8.0:
            score += 0.4
            label = "Port_Scan"

        # Rule 4: Large payload to unusual port = data exfil
        if pkt_size > 5000 and dst_port not in [80, 443, 25, 53]:
            score += 0.3
            label = "Data_Exfiltration"

        # Rule 5: SSH/RDP targeted
        if dst_port in [22, 3389, 21]:
            score += 0.2
            label = "Brute_Force"

        anomaly_score = min(score, 1.0)

        if anomaly_score > 0.6:
            classification = "Malicious"
        elif anomaly_score > 0.3:
            classification = "Suspicious"
        else:
            classification = "Normal"

        return {
            "label": classification,
            "anomaly_score": round(anomaly_score, 4),
            "confidence": round(min(anomaly_score * 100, 95), 1),
            "model": "Heuristic",
            "attack_type": locals().get("label", "Unknown_Anomaly")
        }

    def get_feature_importance(self) -> Optional[Dict[str, float]]:
        """
        Get Random Forest feature importances for XAI.
        
        Returns:
            Dict mapping feature names to importance scores
        """
        if self.random_forest is None:
            return None
        importances = self.random_forest.feature_importances_
        return {
            name: round(float(imp), 4)
            for name, imp in zip(self.feature_names, importances)
        }

    def retrain_from_database(self) -> dict:
        """
        Retrain models using labeled data from the database.
        
        Returns:
            Training status and metrics
        """
        try:
            from database import get_recent_packets
            packets = get_recent_packets(limit=5000)
            if len(packets) < 100:
                return {"status": "insufficient_data", "message": "Need at least 100 packets."}

            logger.info(f"Retraining Isolation & Random Forest on {len(packets)} database packets...")
            self.train_isolation_forest(packets, contamination=0.15)
            
            # Extract labels from the database packets
            labels = [str(p.get("label", "Normal")) for p in packets]
            rf_report = self.train_random_forest(packets, labels)
            
            return {
                "status": "success", 
                "samples": len(packets), 
                "metrics": rf_report,
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

        except Exception as e:
            logger.error(f"Retraining failed: {e}")
            return {"status": "error", "message": str(e)}

    def quick_train_with_synthetic_data(self, n_normal: int = 2000, n_attack: int = 400) -> None:
        """
        Train models with synthetic data for immediate deployment.
        Used when no real traffic data is available.
        
        Args:
            n_normal: Number of normal traffic samples
            n_attack: Number of attack samples
        """
        from packet_capture import SyntheticTrafficGenerator
        gen = SyntheticTrafficGenerator()

        logger.info("Generating synthetic training data...")

        normal = gen.generate_batch(n_normal, {"normal": n_normal})
        attacks = gen.generate_batch(n_attack, {
            "syn_flood": n_attack // 4,
            "port_scan": n_attack // 4,
            "data_exfil": n_attack // 4,
            "brute_force": n_attack // 4
        })

        all_packets = normal + attacks

        # Map attack_type to ATTACK_LABELS
        type_map = {
            "normal": "Normal",
            "syn_flood": "SYN_Flood",
            "port_scan": "Port_Scan",
            "data_exfil": "Data_Exfiltration",
            "brute_force": "Brute_Force"
        }
        labels = [type_map.get(p.get("attack_type", "normal"), "Normal") for p in all_packets]

        # Train both models
        self.train_isolation_forest(all_packets, contamination=0.15)
        self.train_random_forest(all_packets, labels)

        logger.info("Quick synthetic training complete. System is ready.")


# Global ML engine singleton
ml_engine = MLEngine()
