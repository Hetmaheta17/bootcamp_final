"""
xai_engine.py - Explainable AI Engine using SHAP
Explains why traffic was flagged as anomalous by showing feature contributions.
Provides human-readable explanations for SOC analysts.
"""

import logging
import numpy as np
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import shap
    SHAP_AVAILABLE = True
except ImportError:
    SHAP_AVAILABLE = False
    logger.warning("SHAP not installed. Using fallback explanation method.")

from feature_engineering import get_feature_names, get_feature_descriptions, build_feature_dataframe


class XAIEngine:
    """
    Explainable AI Engine that provides transparent explanations for ML predictions.
    
    Uses SHAP (SHapley Additive exPlanations) values to:
    1. Show which features contributed most to each anomaly detection
    2. Provide directional impact (positive = pushed toward anomalous)
    3. Generate human-readable summaries for SOC analysts
    """

    def __init__(self, ml_engine=None):
        self.ml_engine = ml_engine
        self.explainer = None
        self.feature_names = get_feature_names()
        self.feature_descriptions = get_feature_descriptions()
        self._background_data = None

    def initialize_explainer(self, background_data: np.ndarray) -> bool:
        """
        Initialize SHAP explainer with background (training) data.
        Must be called after ML model is trained.
        
        Args:
            background_data: Sample of training data for SHAP baseline
            
        Returns:
            True if successful
        """
        if not SHAP_AVAILABLE:
            logger.warning("SHAP not available - using gradient-based fallback.")
            return False

        if self.ml_engine is None or self.ml_engine.isolation_forest is None:
            logger.error("ML engine not initialized.")
            return False

        try:
            # Use a subsample for efficiency (SHAP background should be 100-500 samples)
            bg_sample_size = min(200, len(background_data))
            self._background_data = background_data[:bg_sample_size]

            # KernelExplainer works with any black-box model
            # It approximates SHAP values using game-theoretic perturbations
            self.explainer = shap.KernelExplainer(
                self.ml_engine.isolation_forest.score_samples,
                self._background_data
            )
            logger.info("SHAP KernelExplainer initialized successfully.")
            return True
        except Exception as e:
            logger.error(f"Failed to initialize SHAP explainer: {e}")
            return False

    def explain_prediction(self, packet: dict, ml_result: dict) -> dict:
        """
        Generate a full XAI explanation for a flagged packet.
        
        Args:
            packet: Packet feature dictionary
            ml_result: Result from ml_engine.predict_single()
            
        Returns:
            Structured explanation object with top features and impact
        """
        try:
            df = build_feature_dataframe([packet])
            if df.empty:
                return self._fallback_explanation(packet, ml_result)

            feature_values = df[self.feature_names].values[0]

            # Try SHAP explanation first
            if SHAP_AVAILABLE and self.explainer is not None:
                return self._shap_explanation(feature_values, packet, ml_result)
            else:
                return self._gradient_explanation(feature_values, packet, ml_result)

        except Exception as e:
            logger.error(f"XAI explanation error: {e}")
            return self._fallback_explanation(packet, ml_result)

    def _shap_explanation(self, feature_values: np.ndarray, packet: dict, ml_result: dict) -> dict:
        """
        Generate SHAP-based explanation.
        SHAP values represent each feature's contribution to the prediction.
        """
        try:
            # Scale features if scaler is available
            if self.ml_engine and self.ml_engine.scaler:
                X_scaled = self.ml_engine.scaler.transform([feature_values])
            else:
                X_scaled = feature_values.reshape(1, -1)

            # Compute SHAP values (nsamples=50 for speed; increase for accuracy)
            shap_values = self.explainer.shap_values(X_scaled, nsamples=50)[0]

            # Build feature importance dict
            feature_importance = {
                name: float(shap_val)
                for name, shap_val in zip(self.feature_names, shap_values)
            }

            # Sort by absolute SHAP value (most impactful first)
            sorted_features = sorted(
                feature_importance.items(),
                key=lambda x: abs(x[1]),
                reverse=True
            )

            top_3 = sorted_features[:3]
            return self._format_explanation(top_3, feature_values, packet, ml_result, method="SHAP")

        except Exception as e:
            logger.warning(f"SHAP computation failed: {e}. Using gradient fallback.")
            return self._gradient_explanation(feature_values, packet, ml_result)

    def _gradient_explanation(self, feature_values: np.ndarray, packet: dict, ml_result: dict) -> dict:
        """
        Gradient-based feature importance fallback.
        Uses Random Forest feature importances if available, else rule-based.
        """
        if self.ml_engine and self.ml_engine.random_forest:
            importances = self.ml_engine.random_forest.feature_importances_
            # Weight importances by feature deviation from normal baseline
            weighted = importances * feature_values

            sorted_idx = np.argsort(np.abs(weighted))[::-1]
            top_3 = [
                (self.feature_names[i], float(weighted[i]))
                for i in sorted_idx[:3]
            ]
            return self._format_explanation(top_3, feature_values, packet, ml_result, method="Gradient")
        else:
            return self._rule_based_explanation(feature_values, packet, ml_result)

    def _rule_based_explanation(self, feature_values: np.ndarray, packet: dict, ml_result: dict) -> dict:
        """
        Rule-based feature explanation when ML model is not available.
        Uses domain knowledge to identify suspicious features.
        """
        feature_dict = dict(zip(self.feature_names, feature_values))
        suspicious = []

        rules = [
            ("syn_flood_ratio", 0.7, "High SYN flood ratio"),
            ("port_entropy", 5.0, "High port entropy indicating scanning"),
            ("packet_rate", 0.8, "Unusually high packet rate"),
            ("failed_handshake_rate", 0.5, "High TCP handshake failure rate"),
            ("port_scan_score", 0.6, "Port scanning behavior detected"),
            ("bytes_per_second", 0.9, "Abnormally high data transfer rate")
        ]

        for feat_name, threshold, description in rules:
            val = feature_dict.get(feat_name, 0)
            if val >= threshold:
                suspicious.append((feat_name, val))

        if not suspicious:
            # Fallback to highest-value features
            sorted_feats = sorted(feature_dict.items(), key=lambda x: abs(x[1]), reverse=True)
            suspicious = sorted_feats[:3]

        top_3 = suspicious[:3]
        return self._format_explanation(top_3, feature_values, packet, ml_result, method="RuleBased")

    def _format_explanation(self, top_features: List[Tuple], feature_values: np.ndarray,
                             packet: dict, ml_result: dict, method: str = "SHAP") -> dict:
        """
        Format raw feature importance into structured explanation object.
        
        Args:
            top_features: List of (feature_name, importance_value) tuples
            feature_values: Full feature vector
            packet: Original packet
            ml_result: ML prediction result
            method: Explanation method used
            
        Returns:
            Structured XAI explanation dictionary
        """
        attack_type = ml_result.get("attack_type", "Unknown_Anomaly")
        anomaly_score = ml_result.get("anomaly_score", 0.0)
        label = ml_result.get("label", "Unknown")

        # Generate human-readable impact descriptions
        feature_impacts = []
        for feat_name, importance in top_features:
            feat_val = dict(zip(self.feature_names, feature_values)).get(feat_name, 0)
            description = self.feature_descriptions.get(feat_name, feat_name)
            direction = "elevated" if importance > 0 else "reduced"
            impact_val = abs(importance)

            feature_impacts.append({
                "feature": feat_name,
                "description": description,
                "value": round(float(feat_val), 4),
                "importance": round(float(importance), 4),
                "impact_magnitude": round(float(impact_val), 4),
                "direction": direction
            })

        # Generate narrative impact summary
        top_feat_names = [f["feature"] for f in feature_impacts[:3]]
        impact_text = self._generate_impact_text(attack_type, top_feat_names, feature_values, packet)

        explanation = {
            "method": method,
            "top_features": top_feat_names,
            "feature_impacts": feature_impacts,
            "impact": impact_text,
            "anomaly_score": anomaly_score,
            "label": label,
            "attack_type": attack_type,
            "confidence": ml_result.get("confidence", 0),
            "packet_summary": {
                "source_ip": packet.get("source_ip"),
                "destination_ip": packet.get("destination_ip"),
                "protocol": packet.get("protocol"),
                "destination_port": packet.get("destination_port"),
                "packet_size": packet.get("packet_size")
            }
        }

        return explanation

    def _generate_impact_text(self, attack_type: str, top_features: List[str],
                               feature_values: np.ndarray, packet: dict) -> str:
        """
        Generate a natural language explanation of why traffic was flagged.
        
        Args:
            attack_type: Detected attack classification
            top_features: Names of top contributing features
            feature_values: Feature value array
            packet: Original packet
            
        Returns:
            Human-readable explanation string
        """
        feat_dict = dict(zip(self.feature_names, feature_values))

        explanations = {
            "SYN_Flood": (
                f"High SYN packet rate with low ACK responses detected from "
                f"{packet.get('source_ip', 'unknown')}. "
                f"SYN flood ratio: {feat_dict.get('syn_flood_ratio', 0):.1%} suggests "
                f"incomplete TCP handshakes indicating a Denial of Service attack."
            ),
            "Port_Scan": (
                f"Systematic probe of multiple ports detected from "
                f"{packet.get('source_ip', 'unknown')}. "
                f"Port entropy: {feat_dict.get('port_entropy', 0):.2f} and "
                f"scan score: {feat_dict.get('port_scan_score', 0):.1%} "
                f"indicate reconnaissance activity."
            ),
            "Data_Exfiltration": (
                f"Unusually large data transfer detected from "
                f"{packet.get('source_ip', 'unknown')} to external destination. "
                f"Transfer rate {feat_dict.get('bytes_per_second', 0):.0f} B/s "
                f"with large packet sizes suggests unauthorized data exfiltration."
            ),
            "Brute_Force": (
                f"Repeated authentication attempts detected from "
                f"{packet.get('source_ip', 'unknown')} targeting port "
                f"{packet.get('destination_port', 'unknown')}. "
                f"High packet rate with small payloads indicates credential brute-forcing."
            ),
            "Reconnaissance": (
                f"Network mapping activity detected from "
                f"{packet.get('source_ip', 'unknown')}. "
                f"Multiple unique destinations contacted suggest active reconnaissance."
            )
        }

        # Return specific explanation or generic
        text = explanations.get(attack_type)
        if not text:
            top_feat = top_features[0] if top_features else "unknown"
            desc = self.feature_descriptions.get(top_feat, top_feat)
            text = (
                f"Anomalous traffic detected from {packet.get('source_ip', 'unknown')}. "
                f"Primary indicator: {desc}. "
                f"Anomaly score {feat_dict.get('anomaly_score', 0.5):.1%} exceeds normal threshold."
            )

        return text

    def _fallback_explanation(self, packet: dict, ml_result: dict) -> dict:
        """
        Minimal fallback when full explanation fails.
        """
        return {
            "method": "Fallback",
            "top_features": ["packet_rate", "syn_flood_ratio", "port_entropy"],
            "feature_impacts": [],
            "impact": (
                f"Traffic from {packet.get('source_ip', 'unknown')} flagged as "
                f"{ml_result.get('label', 'Suspicious')} with "
                f"anomaly score {ml_result.get('anomaly_score', 0):.2f}."
            ),
            "anomaly_score": ml_result.get("anomaly_score", 0.0),
            "label": ml_result.get("label", "Unknown"),
            "attack_type": ml_result.get("attack_type", "Unknown_Anomaly"),
            "confidence": ml_result.get("confidence", 0)
        }

    def get_global_feature_importance(self) -> Optional[Dict[str, float]]:
        """
        Get global feature importance across all predictions.
        Uses Random Forest's built-in feature importances.
        
        Returns:
            Sorted dict of feature_name -> importance score
        """
        if not self.ml_engine or not self.ml_engine.random_forest:
            return None

        importances = self.ml_engine.random_forest.feature_importances_
        importance_dict = {
            name: round(float(imp), 4)
            for name, imp in zip(self.feature_names, importances)
        }
        return dict(sorted(importance_dict.items(), key=lambda x: x[1], reverse=True))


# Singleton XAI engine instance
_xai_engine = None


def get_xai_engine(ml_engine=None):
    """Get or create the global XAI engine singleton."""
    global _xai_engine
    if _xai_engine is None:
        from ml_engine import ml_engine as default_ml
        _xai_engine = XAIEngine(ml_engine=ml_engine or default_ml)
    return _xai_engine
