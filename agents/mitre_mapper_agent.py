"""
agents/mitre_mapper_agent.py - MITRE ATT&CK Mapper Agent
Maps detected attacks to MITRE ATT&CK framework technique IDs.
"""

import logging
from typing import Tuple

logger = logging.getLogger(__name__)

# Complete MITRE ATT&CK mapping for network attacks
MITRE_ATTACK_MAP = {
    "SYN_Flood": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "sub_technique_id": "T1498.001",
        "sub_technique_name": "Direct Network Flood",
        "tactic": "Impact",
        "description": "Adversary sends high volume of SYN packets to exhaust server connection tables.",
        "detection": "Monitor network traffic for abnormal volume of SYN packets without corresponding ACKs.",
        "mitigation_id": "M1037",
        "mitigation_name": "Filter Network Traffic"
    },
    "DDoS": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "sub_technique_id": "T1498.002",
        "sub_technique_name": "Reflection Amplification",
        "tactic": "Impact",
        "description": "Adversary exploits third-party servers to amplify attack traffic volume.",
        "detection": "Analyze traffic patterns for reflection/amplification signatures.",
        "mitigation_id": "M1037",
        "mitigation_name": "Filter Network Traffic"
    },
    "Port_Scan": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "sub_technique_id": None,
        "sub_technique_name": None,
        "tactic": "Discovery",
        "description": "Adversary scans victim infrastructure to identify listening services.",
        "detection": "Detect multiple connection attempts to different ports from single source.",
        "mitigation_id": "M1031",
        "mitigation_name": "Network Intrusion Prevention"
    },
    "Data_Exfiltration": {
        "technique_id": "T1048",
        "technique_name": "Exfiltration Over Alternative Protocol",
        "sub_technique_id": "T1048.002",
        "sub_technique_name": "Exfiltration Over Asymmetric Encrypted Non-C2 Protocol",
        "tactic": "Exfiltration",
        "description": "Adversary exfiltrates data using a network protocol other than the command and control channel.",
        "detection": "Monitor network traffic for unusual large outbound transfers.",
        "mitigation_id": "M1030",
        "mitigation_name": "Network Segmentation"
    },
    "Brute_Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "sub_technique_id": "T1110.001",
        "sub_technique_name": "Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversary uses brute force techniques to attempt to gain unauthorized access.",
        "detection": "Monitor authentication logs for failed login attempts.",
        "mitigation_id": "M1036",
        "mitigation_name": "Account Use Policies"
    },
    "Reconnaissance": {
        "technique_id": "T1595",
        "technique_name": "Active Scanning",
        "sub_technique_id": "T1595.001",
        "sub_technique_name": "Scanning IP Blocks",
        "tactic": "Reconnaissance",
        "description": "Adversary actively probes victim infrastructure during pre-targeting.",
        "detection": "Monitor network traffic for scanning patterns from external sources.",
        "mitigation_id": "M1056",
        "mitigation_name": "Pre-compromise"
    },
    "Unknown_Anomaly": {
        "technique_id": "T1498.002",
        "technique_name": "Anomalous Network Activity",
        "sub_technique_id": None,
        "sub_technique_name": None,
        "tactic": "Unknown",
        "description": "Unclassified anomalous network behavior detected by ML model.",
        "detection": "Investigate traffic patterns for known attack signatures.",
        "mitigation_id": "M1031",
        "mitigation_name": "Network Intrusion Prevention"
    }
}


class MitreMapperAgent:
    """
    Agent 3: MITRE ATT&CK Mapper
    Maps detected attacks to standardized MITRE ATT&CK techniques.
    """

    def run(self, attack_type: str, confidence: float = 70.0) -> dict:
        """
        Map attack type to MITRE ATT&CK framework.
        
        Args:
            attack_type: Classified attack type
            confidence: Classification confidence percentage
            
        Returns:
            Complete MITRE ATT&CK mapping
        """
        try:
            mapping = MITRE_ATTACK_MAP.get(attack_type, MITRE_ATTACK_MAP["Unknown_Anomaly"])
            return {
                "technique_id": mapping["technique_id"],
                "technique_name": mapping["technique_name"],
                "sub_technique_id": mapping.get("sub_technique_id"),
                "sub_technique_name": mapping.get("sub_technique_name"),
                "tactic": mapping["tactic"],
                "description": mapping["description"],
                "detection_guidance": mapping["detection"],
                "mitigation_id": mapping["mitigation_id"],
                "mitigation_name": mapping["mitigation_name"],
                "attack_type": attack_type,
                "mapping_confidence": confidence,
                "mitre_url": f"https://attack.mitre.org/techniques/{mapping['technique_id']}/"
            }
        except Exception as e:
            logger.error(f"MitreMapperAgent error: {e}")
            return {
                "technique_id": "T1498",
                "technique_name": "Unknown",
                "tactic": "Unknown",
                "attack_type": attack_type,
                "mapping_confidence": 0
            }
