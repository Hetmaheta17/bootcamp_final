"""
agents/report_writer_agent.py - Incident Report Writer Agent
Compiles all agent outputs into structured incident reports.
"""

import logging
import uuid
from datetime import datetime, timezone

logger = logging.getLogger(__name__)


class ReportWriterAgent:
    """
    Agent 4: Incident Report Writer
    Compiles all threat intelligence into a structured incident report
    ready for SOC review and PDF generation.
    """

    def run(self, traffic_summary: dict, classification: dict,
            mitre_mapping: dict, xai_explanation: dict,
            risk_score: float, llm_intelligence: dict,
            packet: dict) -> dict:
        """
        Compile comprehensive incident report from all agent outputs.
        
        Args:
            traffic_summary: Output from SummarizerAgent
            classification: Output from ClassifierAgent
            mitre_mapping: Output from MitreMapperAgent
            xai_explanation: Output from XAIEngine
            risk_score: Calculated risk score
            llm_intelligence: Output from LLMEngine
            packet: Original packet data
            
        Returns:
            Complete incident report dictionary
        """
        try:
            # use UTC-aware now() for both ID and timestamps to keep everything consistent
            incident_id = f"INC-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{str(uuid.uuid4())[:8].upper()}"
            timestamp = datetime.now(timezone.utc).isoformat()

            # Determine severity
            from risk_engine import get_risk_severity_label
            severity = get_risk_severity_label(risk_score)

            # Extract LLM content (with fallbacks)
            executive_summary = llm_intelligence.get(
                "threat_summary",
                traffic_summary.get("summary_text", "Anomalous traffic detected.")
            )

            mitigation_steps = llm_intelligence.get(
                "recommended_mitigation_steps",
                ["Investigate source IP", "Review network logs", "Update firewall rules"]
            )

            business_impact = llm_intelligence.get(
                "business_impact",
                "Potential network disruption and security breach risk."
            )

            report = {
                # ── Incident Identification ────────────────────────────
                "incident_id": incident_id,
                "timestamp": timestamp,
                "generated_at": timestamp,
                "report_version": "1.0",

                # ── Incident Classification ────────────────────────────
                "attack_type": classification.get("attack_type", "Unknown"),
                "severity": severity,
                "risk_score": round(risk_score, 2),
                "status": "Open",

                # ── Network Details ────────────────────────────────────
                "source_ip": packet.get("source_ip", "unknown"),
                "destination_ip": packet.get("destination_ip", "unknown"),
                "protocol": packet.get("protocol", "unknown"),
                "destination_port": packet.get("destination_port", 0),
                "packet_size": packet.get("packet_size", 0),

                # ── ML Analysis ────────────────────────────────────────
                "anomaly_score": xai_explanation.get("anomaly_score", 0.0),
                "confidence": classification.get("confidence", 0.0),
                "detection_method": xai_explanation.get("method", "ML"),

                # ── XAI Explanation ────────────────────────────────────
                "xai_explanation": {
                    "top_features": xai_explanation.get("top_features", []),
                    "impact": xai_explanation.get("impact", ""),
                    "feature_impacts": xai_explanation.get("feature_impacts", [])
                },

                # ── MITRE ATT&CK ───────────────────────────────────────
                "mitre_id": mitre_mapping.get("technique_id", "N/A"),
                "mitre_name": mitre_mapping.get("technique_name", "N/A"),
                "mitre_tactic": mitre_mapping.get("tactic", "N/A"),
                "mitre_url": mitre_mapping.get("mitre_url", ""),
                "mitre_detection": mitre_mapping.get("detection_guidance", ""),

                # ── LLM Intelligence ───────────────────────────────────
                "executive_summary": executive_summary,
                "technical_details": self._build_technical_details(
                    traffic_summary, xai_explanation, mitre_mapping
                ),
                "risk_justification": llm_intelligence.get(
                    "severity_justification",
                    f"Risk score {risk_score:.1f} indicates {severity.lower()} severity threat."
                ),
                "mitigation_steps": mitigation_steps,
                "business_impact": business_impact,
                "llm_narrative": executive_summary,

                # ── IOCs ───────────────────────────────────────────────
                "ioc_indicators": llm_intelligence.get("ioc_indicators", [
                    f"IP:{packet.get('source_ip', 'N/A')}",
                    f"Port:{packet.get('destination_port', 'N/A')}"
                ]),

                # ── Response ───────────────────────────────────────────
                "recommended_response": llm_intelligence.get("recommended_response", "investigate"),
                "confidence_level": llm_intelligence.get("confidence_level", 70)
            }

            return report

        except Exception as e:
            logger.error(f"ReportWriterAgent error: {e}")
            return {
                "incident_id": f"INC-ERROR-{uuid.uuid4().hex[:8].upper()}",
                "error": str(e),
                "timestamp": datetime.now(timezone.utc).isoformat()
            }

    def _build_technical_details(self, summary: dict, xai: dict, mitre: dict) -> str:
        """Compile technical details section."""
        top_feats = ", ".join(xai.get("top_features", []))
        xai_impact = xai.get("impact", "N/A")
        behavior = summary.get("traffic_behavior", "Unknown")
        mitre_id = mitre.get("technique_id", "N/A")
        mitre_name = mitre.get("technique_name", "N/A")
        mitre_desc = mitre.get("description", "")

        return (
            f"Traffic behavior pattern: {behavior}. "
            f"XAI analysis identified primary contributing features: {top_feats}. "
            f"Feature impact analysis: {xai_impact} "
            f"MITRE ATT&CK mapping: {mitre_id} - {mitre_name}. "
            f"{mitre_desc}"
        )
