"""
agent_orchestrator.py - Agent Orchestration Pipeline
Coordinates all 4 AI agents in sequence to process each detected anomaly
into a complete threat intelligence report.

Pipeline:
  Packet → ML Detection → XAI Explanation → [Summarizer → Classifier → MITRE Mapper → Report Writer]
         → Risk Scoring → LLM Intelligence → Complete Incident Report → Database
"""

import logging
import threading
from datetime import datetime
from typing import Optional

from agents.summarizer_agent import SummarizerAgent
from agents.classifier_agent import ClassifierAgent
from agents.mitre_mapper_agent import MitreMapperAgent
from agents.report_writer_agent import ReportWriterAgent

logger = logging.getLogger(__name__)


class AgentOrchestrator:
    """
    Orchestrates the complete agentic AI pipeline for threat detection.
    
    Flow:
    1. Receive anomalous packet + ML result
    2. Run XAI engine to explain detection
    3. Agent 1 (Summarizer): Summarize traffic behavior
    4. Agent 2 (Classifier): Classify attack type
    5. Agent 3 (MITRE Mapper): Map to MITRE ATT&CK
    6. Risk Engine: Calculate risk score
    7. LLM Engine: Generate threat intelligence narrative
    8. Agent 4 (Report Writer): Compile complete incident report
    9. Database: Store incident
    10. Return complete report
    """

    def __init__(self):
        self.summarizer = SummarizerAgent()
        self.classifier = ClassifierAgent()
        self.mitre_mapper = MitreMapperAgent()
        self.report_writer = ReportWriterAgent()
        self._processing_lock = threading.Lock()
        self.incidents_processed = 0
        self.pipeline_errors = 0

        # Lazy-load heavy modules to avoid circular imports
        self._ml_engine = None
        self._xai_engine = None
        self._llm_engine = None
        self._risk_engine_fn = None

    def _get_engines(self):
        """Lazily initialize engines on first use."""
        if self._ml_engine is None:
            from ml_engine import ml_engine
            from xai_engine import get_xai_engine
            from llm_engine import llm_engine
            from risk_engine import calculate_risk_score

            self._ml_engine = ml_engine
            self._xai_engine = get_xai_engine(ml_engine)
            self._llm_engine = llm_engine
            self._risk_engine_fn = calculate_risk_score

    def process_anomaly(self, packet: dict, feature_vector: dict,
                        ml_result: dict) -> Optional[dict]:
        """
        Process a detected anomaly through the complete agent pipeline.
        
        Args:
            packet: Raw packet feature dictionary
            feature_vector: Computed ML features
            ml_result: Anomaly detection result from MLEngine
            
        Returns:
            Complete incident report or None if processing fails
        """
        try:
            self._get_engines()

            # ── Step 1: XAI Explanation ────────────────────────────────
            xai_explanation = self._xai_engine.explain_prediction(packet, ml_result)
            logger.debug(f"XAI: Top features {xai_explanation.get('top_features', [])}")

            # ── Step 2: Agent 1 - Traffic Summarizer ──────────────────
            traffic_summary = self.summarizer.run(feature_vector, ml_result, packet)
            logger.debug(f"Summarizer: {traffic_summary.get('traffic_behavior')}")

            # ── Step 3: Agent 2 - Threat Classifier ───────────────────
            classification = self.classifier.run(
                feature_vector, ml_result, self._llm_engine
            )
            attack_type = classification.get("attack_type", "Unknown_Anomaly")
            logger.debug(f"Classifier: {attack_type} ({classification.get('confidence', 0):.1f}%)")

            # ── Step 4: Agent 3 - MITRE ATT&CK Mapper ─────────────────
            mitre_mapping = self.mitre_mapper.run(
                attack_type, classification.get("confidence", 70.0)
            )
            logger.debug(f"MITRE: {mitre_mapping.get('technique_id')} - {mitre_mapping.get('technique_name')}")

            # ── Step 5: Risk Engine ────────────────────────────────────
            traffic_intensity = feature_vector.get("packet_rate", 0) * 1000  # Convert back to pps
            risk_score = self._risk_engine_fn(
                anomaly_score=ml_result.get("anomaly_score", 0.5),
                attack_type=attack_type,
                traffic_intensity=traffic_intensity
            )
            logger.debug(f"Risk Score: {risk_score}")

            # ── Step 6: LLM Intelligence ───────────────────────────────
            incident_context = {
                "packet": packet,
                "features": feature_vector,
                "ml_result": ml_result,
                "xai_explanation": xai_explanation,
                "risk_score": risk_score
            }
            llm_intelligence = self._llm_engine.generate_threat_intelligence(incident_context)

            # ── Step 7: Agent 4 - Report Writer ───────────────────────
            incident_report = self.report_writer.run(
                traffic_summary=traffic_summary,
                classification=classification,
                mitre_mapping=mitre_mapping,
                xai_explanation=xai_explanation,
                risk_score=risk_score,
                llm_intelligence=llm_intelligence,
                packet=packet
            )

            # ── Step 8: Persist to Database ────────────────────────────
            self._save_to_database(incident_report, packet)

            self.incidents_processed += 1
            logger.info(
                f"Incident {incident_report.get('incident_id')} processed: "
                f"{attack_type} | Risk: {risk_score:.1f} | Severity: {incident_report.get('severity')}"
            )

            return incident_report

        except Exception as e:
            self.pipeline_errors += 1
            logger.error(f"Agent orchestration pipeline error: {e}", exc_info=True)
            return None

    def _save_to_database(self, report: dict, packet: dict) -> None:
        """Persist incident to SQLite database."""
        try:
            from database import insert_incident, insert_packet, get_open_incident, update_incident_details

            # Save enriched packet
            packet_with_results = {
                **packet,
                "anomaly_score": report.get("anomaly_score", 0.0),
                "label": report.get("attack_type", "Unknown")
            }
            insert_packet(packet_with_results)

            # Check for existing open incident for same flow
            existing_incident = get_open_incident(
                source_ip=report.get("source_ip"),
                destination_ip=report.get("destination_ip"),
                attack_type=report.get("attack_type")
            )

            if existing_incident:
                # Aggregate: Update existing incident
                update_incident_details(
                    incident_id=existing_incident["incident_id"],
                    risk_score=report.get("risk_score", 0.0),
                    anomaly_score=report.get("anomaly_score", 0.0)
                )
                # Update report ID to match existing (for consistency in logs/return)
                report["incident_id"] = existing_incident["incident_id"]
                logger.info(f"Aggregated packet into existing incident {existing_incident['incident_id']}")
                
            else:
                # Save new incident report
                incident_data = {
                    "incident_id": report.get("incident_id"),
                    "timestamp": report.get("timestamp"),
                    "source_ip": report.get("source_ip"),
                    "destination_ip": report.get("destination_ip"),
                    "attack_type": report.get("attack_type"),
                    "risk_score": report.get("risk_score"),
                    "anomaly_score": report.get("anomaly_score"),
                    "mitre_id": report.get("mitre_id"),
                    "mitre_name": report.get("mitre_name"),
                    "xai_explanation": report.get("xai_explanation", {}),
                    "llm_narrative": report.get("executive_summary", ""),
                    "mitigation_steps": report.get("mitigation_steps", []),
                    "severity": report.get("severity"),
                    "status": "Open"
                }
                insert_incident(incident_data)

        except Exception as e:
            logger.error(f"Database persistence error: {e}")

    def process_batch(self, packets: list, ml_results: list,
                      feature_vectors: list) -> list:
        """
        Process multiple anomalies in batch.
        
        Args:
            packets: List of packet dicts
            ml_results: Corresponding ML results
            feature_vectors: Corresponding feature vectors
            
        Returns:
            List of incident reports for anomalous packets only
        """
        reports = []
        for pkt, ml_res, fvec in zip(packets, ml_results, feature_vectors):
            # Only process anomalous traffic
            if ml_res.get("label") in ["Suspicious", "Malicious"]:
                report = self.process_anomaly(pkt, fvec, ml_res)
                if report:
                    reports.append(report)
        return reports

    def get_orchestrator_stats(self) -> dict:
        """Return pipeline performance statistics."""
        return {
            "incidents_processed": self.incidents_processed,
            "pipeline_errors": self.pipeline_errors,
            "success_rate": (
                round((self.incidents_processed / max(self.incidents_processed + self.pipeline_errors, 1)) * 100, 1)
            )
        }


# Global orchestrator singleton
orchestrator = AgentOrchestrator()
