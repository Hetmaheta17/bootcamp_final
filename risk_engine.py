"""
risk_engine.py - Risk Scoring Engine
Calculates 0-100 risk scores for detected network threats.
Weights: Anomaly Score (40%) + Traffic Volume (30%) + Attack Category (30%)
"""

import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Attack type severity weights (0.0 to 1.0)
ATTACK_SEVERITY_WEIGHTS = {
    "Data_Exfiltration": 1.0,     # Highest risk - direct data loss
    "Brute_Force": 0.85,          # High risk - credential compromise
    "SYN_Flood": 0.80,            # High risk - service disruption
    "DDoS": 0.80,                 # High risk - service disruption
    "Reconnaissance": 0.60,       # Medium risk - precursor to attack
    "Port_Scan": 0.55,            # Medium risk - network mapping
    "Unknown_Anomaly": 0.50,      # Medium risk - unknown threat
    "Normal": 0.0                 # No risk
}

# Traffic intensity thresholds (packets per second)
TRAFFIC_INTENSITY_THRESHOLDS = {
    "critical": 1000,   # > 1000 pps
    "high": 500,        # 500-1000 pps
    "medium": 100,      # 100-500 pps
    "low": 10           # 10-100 pps
}


def calculate_risk_score(anomaly_score: float, attack_type: str,
                          traffic_intensity: float) -> float:
    """
    Calculate normalized risk score on 0-100 scale.
    
    Risk Formula:
        risk = (anomaly_score * 0.40) + (traffic_score * 0.30) + (attack_score * 0.30)
        
    Where:
        - anomaly_score: ML anomaly confidence (0.0 to 1.0)
        - traffic_score: Normalized traffic volume score (0.0 to 1.0)  
        - attack_score: Attack type severity weight (0.0 to 1.0)
    
    Args:
        anomaly_score: ML anomaly score from IsolationForest (0.0 to 1.0)
        attack_type: Classified attack type string
        traffic_intensity: Packets per second rate
        
    Returns:
        Risk score on 0-100 scale (float)
    """
    # ── Component 1: Anomaly Score (40% weight) ──────────────────────────
    # Clamp to valid range
    anomaly_score = float(max(0.0, min(1.0, anomaly_score)))
    anomaly_component = anomaly_score * 0.40

    # ── Component 2: Traffic Volume/Intensity (30% weight) ───────────────
    traffic_score = _normalize_traffic_intensity(traffic_intensity)
    traffic_component = traffic_score * 0.30

    # ── Component 3: Attack Category Severity (30% weight) ───────────────
    attack_weight = ATTACK_SEVERITY_WEIGHTS.get(attack_type, 0.50)
    attack_component = attack_weight * 0.30

    # ── Final Composite Score ─────────────────────────────────────────────
    raw_score = anomaly_component + traffic_component + attack_component

    # Scale to 0-100
    risk_score = raw_score * 100.0

    # Apply modifier for critical attack types (boost to reflect real-world urgency)
    if attack_type in ["Data_Exfiltration", "DDoS"] and risk_score > 40:
        risk_score = min(risk_score * 1.15, 100.0)

    return round(risk_score, 2)


def _normalize_traffic_intensity(pps: float) -> float:
    """
    Normalize packets-per-second to 0-1 scale using log normalization.
    
    Args:
        pps: Packets per second
        
    Returns:
        Normalized traffic score (0.0 to 1.0)
    """
    import math

    if pps <= 0:
        return 0.0

    # Logarithmic normalization (handles wide range from 1 to 10M+ pps)
    # log scale: 1 pps → ~0.0, 100 pps → ~0.33, 1000 pps → ~0.5, 10000 pps → ~0.67
    max_pps = 100000  # 100K pps = max expected

    # Log normalization
    log_score = math.log10(max(pps, 1)) / math.log10(max_pps)
    return float(min(max(log_score, 0.0), 1.0))


def get_risk_severity_label(risk_score: float) -> str:
    """
    Convert numeric risk score to severity label.
    
    Args:
        risk_score: Risk score (0-100)
        
    Returns:
        Severity label: Critical/High/Medium/Low/Info
    """
    if risk_score >= 75:
        return "Critical"
    elif risk_score >= 50:
        return "High"
    elif risk_score >= 25:
        return "Medium"
    elif risk_score >= 10:
        return "Low"
    else:
        return "Info"


def get_risk_color(risk_score: float) -> str:
    """
    Return Bootstrap CSS color class for the risk score.
    Used in dashboard UI.
    
    Args:
        risk_score: Risk score (0-100)
        
    Returns:
        Bootstrap color class string
    """
    label = get_risk_severity_label(risk_score)
    colors = {
        "Critical": "danger",
        "High": "warning",
        "Medium": "info",
        "Low": "success",
        "Info": "secondary"
    }
    return colors.get(label, "secondary")


def calculate_composite_incident_risk(incidents: list) -> dict:
    """
    Calculate aggregate risk metrics across multiple incidents.
    Useful for dashboards showing overall network health.
    
    Args:
        incidents: List of incident dictionaries
        
    Returns:
        Aggregate risk metrics
    """
    if not incidents:
        return {
            "overall_risk": 0.0,
            "severity": "Info",
            "incident_count": 0,
            "critical_count": 0,
            "high_count": 0,
            "avg_risk": 0.0,
            "max_risk": 0.0
        }

    risk_scores = [float(inc.get("risk_score", 0)) for inc in incidents]
    avg_risk = sum(risk_scores) / len(risk_scores)
    max_risk = max(risk_scores)

    # Count by severity
    critical_count = sum(1 for r in risk_scores if r >= 75)
    high_count = sum(1 for r in risk_scores if 50 <= r < 75)

    # Overall risk weighted toward worst incidents
    # 70% max risk + 30% average risk
    overall_risk = (max_risk * 0.7) + (avg_risk * 0.3)

    return {
        "overall_risk": round(overall_risk, 2),
        "severity": get_risk_severity_label(overall_risk),
        "incident_count": len(incidents),
        "critical_count": critical_count,
        "high_count": high_count,
        "avg_risk": round(avg_risk, 2),
        "max_risk": round(max_risk, 2)
    }


def get_risk_breakdown(anomaly_score: float, attack_type: str, traffic_intensity: float) -> dict:
    """
    Return detailed breakdown of how risk score was calculated.
    Useful for XAI transparency and audit trails.
    
    Args:
        anomaly_score: ML anomaly confidence
        attack_type: Attack type string
        traffic_intensity: Packets per second
        
    Returns:
        Risk breakdown dictionary
    """
    anomaly_score = float(max(0.0, min(1.0, anomaly_score)))
    traffic_score = _normalize_traffic_intensity(traffic_intensity)
    attack_weight = ATTACK_SEVERITY_WEIGHTS.get(attack_type, 0.50)

    anomaly_component = round(anomaly_score * 0.40 * 100, 2)
    traffic_component = round(traffic_score * 0.30 * 100, 2)
    attack_component = round(attack_weight * 0.30 * 100, 2)
    total = round(anomaly_component + traffic_component + attack_component, 2)

    return {
        "anomaly_component": {
            "value": round(anomaly_score, 4),
            "weight": "40%",
            "contribution": anomaly_component,
            "description": "ML anomaly detection confidence"
        },
        "traffic_component": {
            "value": round(traffic_score, 4),
            "weight": "30%",
            "contribution": traffic_component,
            "description": f"Traffic intensity ({traffic_intensity:.0f} pps)"
        },
        "attack_component": {
            "value": attack_weight,
            "weight": "30%",
            "contribution": attack_component,
            "description": f"Attack type severity ({attack_type})"
        },
        "total_risk_score": total,
        "severity": get_risk_severity_label(total),
        "color": get_risk_color(total)
    }
