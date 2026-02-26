"""
llm_engine.py - LLM Integration Engine
Manages structured prompting to OpenAI/Claude APIs for threat intelligence generation.
Returns structured JSON with threat summaries, MITRE mappings, and mitigation steps.
"""

import os
import json
import logging
import requests
from typing import Optional
from datetime import datetime
from dotenv import load_dotenv

# Load environment variables from env file
load_dotenv("env")

logger = logging.getLogger(__name__)

# Load API key from environment (NEVER hardcode API keys)
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_API_BASE = os.getenv("OPENAI_API_BASE", "").strip()
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-3.5-turbo").strip()

# Default Ollama endpoint if base URL not provided
DEFAULT_OLLAMA_BASE = "http://localhost:11434/v1"

# Structured system prompt for SOC analyst persona
SYSTEM_PROMPT = """You are an expert SOC analyst and threat intelligence specialist with deep knowledge of:
- Network security and intrusion detection
- MITRE ATT&CK framework
- Incident response procedures
- Risk quantification methodologies

Your task is to analyze network threat data and provide structured, actionable intelligence.
You MUST respond with valid JSON only. No markdown, no explanations outside the JSON structure.
"""

# User prompt template for threat analysis
USER_PROMPT_TEMPLATE = """Analyze the following network security incident and provide a complete threat intelligence report.

INCIDENT DATA:
- Source IP: {source_ip}
- Destination IP: {destination_ip}
- Protocol: {protocol}
- Destination Port: {destination_port}
- Attack Type: {attack_type}
- Anomaly Score: {anomaly_score}
- Risk Score: {risk_score}
- Packet Rate: {packet_rate} pps
- SYN Flood Ratio: {syn_flood_ratio}
- Port Entropy: {port_entropy}
- Top XAI Features: {top_features}
- XAI Impact: {xai_impact}

Provide a complete threat intelligence report in this EXACT JSON format:
{{
  "threat_summary": "2-3 sentence executive summary of the threat",
  "attack_classification": "DDoS|Port_Scan|Data_Exfiltration|Brute_Force|Reconnaissance|Unknown",
  "mitre_technique_id": "T1498",
  "mitre_technique_name": "Network Denial of Service",
  "mitre_tactic": "Impact",
  "severity": "Critical|High|Medium|Low",
  "severity_justification": "Explanation of why this severity was assigned",
  "risk_score_explanation": "Explanation of the calculated risk score",
  "recommended_mitigation_steps": [
    "Step 1: Immediate action",
    "Step 2: Short-term fix",
    "Step 3: Long-term prevention"
  ],
  "business_impact": "Description of potential business consequences",
  "confidence_level": 85,
  "ioc_indicators": ["IP:X.X.X.X", "Port:XXXX"],
  "recommended_response": "immediate_block|monitor|escalate|investigate"
}}
"""


class LLMEngine:
    """
    LLM integration engine for structured threat intelligence generation.
    
    Supports:
    - OpenAI GPT models (primary) via requests
    - Ollama local models (via OpenAI-compatible API)
    - Local fallback with template-based responses (when API unavailable)
    - Structured JSON output parsing with validation
    """

    def __init__(self):
        self.api_key = OPENAI_API_KEY
        self.model = LLM_MODEL
        self.base_url = OPENAI_API_BASE
        self.client = None
        self._initialize_client()

    def _initialize_client(self) -> None:
        """Initialize LLM client based on configuration.
        
        Priority:
        1. If OPENAI_API_BASE is set -> Use Ollama (no API key required)
        2. If OPENAI_API_KEY is set -> Use OpenAI
        3. Otherwise -> Use template fallback
        """
        # Check if using Ollama (base URL provided)
        if self.base_url:
            logger.info(f"Ollama integration: Using LLM at {self.base_url} (model: {self.model})")
            self.client = "ollama"  # Flag indicating to use requests method
            
            # Test connectivity to Ollama
            try:
                models_endpoint = self.base_url.replace("/v1", "") + "/api/tags"
                response = requests.get(models_endpoint, timeout=5)
                if response.status_code == 200:
                    models_data = response.json()
                    logger.info(f"✓ Ollama server is reachable at {self.base_url}")
                    logger.info(f"  Available models: {[m.get('name') for m in models_data.get('models', [])]}")
                    return
                else:
                    # Try v1/models endpoint as fallback
                    response = requests.get(f"{self.base_url}/models", timeout=5)
                    if response.status_code == 200:
                        logger.info(f"✓ Ollama server is reachable at {self.base_url}")
                        return
            except Exception as e:
                logger.warning(f"Cannot connect to Ollama at {self.base_url}: {e}. Will use template fallback.")
                self.client = None
                return

        # Check if using OpenAI API
        elif self.api_key:
            logger.info(f"OpenAI integration: Initializing with model {self.model}")
            try:
                import openai
                self.client = openai.OpenAI(api_key=self.api_key)
                logger.info(f"✓ OpenAI client initialized with model: {self.model}")
            except ImportError:
                logger.warning("openai package not installed. Using template fallback.")
                self.client = None
            except Exception as e:
                logger.error(f"OpenAI initialization error: {e}")
                self.client = None
        
        # No configuration provided - use template fallback
        else:
            logger.warning("No LLM configuration found. Using template-based threat intelligence.")
            logger.info("To enable Ollama: set OPENAI_API_BASE=http://localhost:11434/v1 and LLM_MODEL=<model-name>")
            logger.info("To enable OpenAI: set OPENAI_API_KEY=<your-key> and optionally LLM_MODEL=gpt-3.5-turbo")
            self.client = None

    def generate_threat_intelligence(self, incident_data: dict) -> dict:
        """
        Generate structured threat intelligence for a detected incident.
        
        Args:
            incident_data: Dictionary containing incident details, XAI results, and ML predictions
            
        Returns:
            Structured threat intelligence dictionary
        """
        # Build structured prompt
        prompt = self._build_prompt(incident_data)

        # Try LLM first, fall back to template
        if self.client:
            result = self._call_openai(prompt)
            if result:
                return result

        # Template-based fallback
        logger.info("Using template-based threat intelligence (LLM unavailable).")
        return self._template_response(incident_data)

    def _build_prompt(self, incident_data: dict) -> str:
        """
        Build structured user prompt from incident data.
        
        Args:
            incident_data: Incident details dictionary
            
        Returns:
            Formatted prompt string
        """
        xai = incident_data.get("xai_explanation", {})
        packet = incident_data.get("packet", {})
        ml_result = incident_data.get("ml_result", {})
        features = incident_data.get("features", {})

        return USER_PROMPT_TEMPLATE.format(
            source_ip=packet.get("source_ip", "unknown"),
            destination_ip=packet.get("destination_ip", "unknown"),
            protocol=packet.get("protocol", "unknown"),
            destination_port=packet.get("destination_port", 0),
            attack_type=ml_result.get("attack_type", "Unknown"),
            anomaly_score=round(ml_result.get("anomaly_score", 0.0), 3),
            risk_score=round(incident_data.get("risk_score", 0.0), 1),
            packet_rate=round(features.get("packet_rate", 0.0), 2),
            syn_flood_ratio=round(features.get("syn_flood_ratio", 0.0), 3),
            port_entropy=round(features.get("port_entropy", 0.0), 2),
            top_features=", ".join(xai.get("top_features", [])),
            xai_impact=xai.get("impact", "N/A")
        )

    def _call_openai(self, prompt: str) -> Optional[dict]:
        """
        Make API call to LLM (OpenAI or Ollama).
        
        Args:
            prompt: Formatted user prompt
            
        Returns:
            Parsed JSON response or None if failed
        """
        try:
            # For Ollama - use requests directly
            if self.client == "ollama":
                return self._call_ollama(prompt)
            
            # For OpenAI - use official client
            if self.client:
                return self._call_openai_official(prompt)
            
            return None

        except Exception as e:
            logger.error(f"LLM call failed: {e}")
            return None

    def _call_ollama(self, prompt: str) -> Optional[dict]:
        """
        Call Ollama via OpenAI-compatible API.
        
        Args:
            prompt: Formatted user prompt
            
        Returns:
            Parsed JSON response or None if failed
        """
        try:
            url = f"{self.base_url}/chat/completions"
            
            # Ollama doesn't require authentication
            headers = {
                "Content-Type": "application/json"
            }
            
            data = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt}
                ],
                "temperature": 0.2,
                "max_tokens": 1000,
                "stream": False
            }
            
            logger.debug(f"Calling Ollama at {url} with model {self.model}")
            response = requests.post(url, json=data, headers=headers, timeout=30)
            
            if response.status_code != 200:
                logger.error(f"Ollama API error: Status {response.status_code}")
                logger.debug(f"Response: {response.text}")
                return None
            
            result_data = response.json()
            
            # Handle OpenAI-compatible response format
            if "choices" not in result_data or not result_data["choices"]:
                logger.error(f"Invalid Ollama response format: {result_data}")
                return None
                
            content = result_data["choices"][0].get("message", {}).get("content", "").strip()
            
            if not content:
                logger.error("Empty response from Ollama")
                return None
            
            # Try to parse JSON from response
            result = json.loads(content)
            result["source"] = "ollama"
            logger.info("LLM (Ollama) successfully generated threat intelligence")
            return result
            
        except json.JSONDecodeError as e:
            logger.error(f"LLM returned invalid JSON: {e}")
            if 'content' in locals():
                logger.debug(f"Raw content: {content[:300] if content else 'Empty'}")
            return None
        except requests.exceptions.Timeout:
            logger.error(f"Ollama request timeout at {self.base_url}")
            return None
        except requests.exceptions.ConnectionError as e:
            logger.error(f"Cannot connect to Ollama at {self.base_url}: {e}")
            return None
        except Exception as e:
            logger.error(f"Ollama API error: {e}", exc_info=True)
            return None

    def _call_openai_official(self, prompt: str) -> Optional[dict]:
        """
        Call OpenAI official API.
        
        Args:
            prompt: Formatted user prompt
            
        Returns:
            Parsed JSON response or None if failed
        """
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.2,
                max_tokens=1000,
                response_format={"type": "json_object"}
            )

            content = response.choices[0].message.content.strip()
            result = json.loads(content)
            result["source"] = "openai"
            logger.info("LLM (OpenAI) successfully generated threat intelligence")
            return result

        except json.JSONDecodeError as e:
            logger.error(f"LLM returned invalid JSON: {e}")
            return None
        except Exception as e:
            logger.error(f"OpenAI API error: {e}")
            return None

    def _template_response(self, incident_data: dict) -> dict:
        """
        Template-based threat intelligence response when LLM is unavailable.
        Uses rule-based logic to generate realistic SOC-style analysis.
        
        Args:
            incident_data: Incident details
            
        Returns:
            Template-generated threat intelligence
        """
        ml_result = incident_data.get("ml_result", {})
        packet = incident_data.get("packet", {})
        risk_score = incident_data.get("risk_score", 0.0)
        attack_type = ml_result.get("attack_type", "Unknown_Anomaly")
        anomaly_score = ml_result.get("anomaly_score", 0.5)
        src_ip = packet.get("source_ip", "unknown")
        dst_port = packet.get("destination_port", 0)

        # MITRE ATT&CK mapping
        mitre_map = {
            "SYN_Flood": ("T1498", "Network Denial of Service", "Impact"),
            "Port_Scan": ("T1046", "Network Service Discovery", "Discovery"),
            "Data_Exfiltration": ("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
            "Brute_Force": ("T1110", "Brute Force", "Credential Access"),
            "Reconnaissance": ("T1595", "Active Scanning", "Reconnaissance"),
            "DDoS": ("T1498", "Network Denial of Service", "Impact"),
            "Normal": ("N/A", "N/A", "N/A"),
            "Unknown_Anomaly": ("T1498.002", "Reflection Amplification", "Impact")
        }

        mitre_id, mitre_name, mitre_tactic = mitre_map.get(attack_type, ("T1498.002", "Unknown", "Unknown"))

        # Severity determination
        if risk_score >= 75:
            severity = "Critical"
        elif risk_score >= 50:
            severity = "High"
        elif risk_score >= 25:
            severity = "Medium"
        else:
            severity = "Low"

        # Attack-specific summaries
        summaries = {
            "SYN_Flood": (
                f"A SYN flood attack has been detected from {src_ip}. "
                f"The attacker is sending large volumes of TCP SYN packets without completing the handshake, "
                f"potentially exhausting server resources and causing service denial."
            ),
            "Port_Scan": (
                f"A systematic port scanning activity was detected from {src_ip}. "
                f"The attacker is probing network services to identify open ports and running services, "
                f"suggesting reconnaissance for a follow-up targeted attack."
            ),
            "Data_Exfiltration": (
                f"Suspicious outbound data transfer detected from {src_ip}. "
                f"Unusually large data volumes are being sent to an external destination, "
                f"indicating potential unauthorized data exfiltration."
            ),
            "Brute_Force": (
                f"Brute force credential attack detected from {src_ip} targeting port {dst_port}. "
                f"Repeated authentication attempts suggest automated password guessing, "
                f"targeting SSH, RDP, or other authentication services."
            ),
            "Reconnaissance": (
                f"Active network reconnaissance detected from {src_ip}. "
                f"The source is systematically mapping the network infrastructure, "
                f"gathering information for a potential targeted attack."
            )
        }

        # Mitigation steps by attack type
        mitigations = {
            "SYN_Flood": [
                "Immediately rate-limit SYN packets from source IP using firewall rules",
                "Enable SYN cookies on target servers to prevent connection table exhaustion",
                "Deploy DDoS mitigation upstream and configure ingress filtering",
                "Contact ISP for upstream traffic scrubbing if volumetric"
            ],
            "Port_Scan": [
                "Block source IP at perimeter firewall immediately",
                "Review exposed services and close unnecessary open ports",
                "Enable port scan detection alerts on IDS/IPS systems",
                "Monitor for follow-up targeted attacks to identified open services"
            ],
            "Data_Exfiltration": [
                "Immediately isolate the affected internal host from the network",
                "Block outbound traffic to destination IP at firewall",
                "Forensically investigate the compromised host for malware",
                "Review and rotate credentials for affected systems",
                "Notify data protection officer if PII data may be involved"
            ],
            "Brute_Force": [
                "Block source IP and implement geographic IP blocking if appropriate",
                "Enforce multi-factor authentication on targeted services",
                "Implement account lockout policies after failed attempts",
                "Review authentication logs for any successful logins from attacker IP"
            ],
            "Reconnaissance": [
                "Block scanning source IP at perimeter firewall",
                "Harden exposed services and minimize network attack surface",
                "Enable honeypot systems to detect and track attacker movement",
                "Review and update network segmentation policies"
            ]
        }

        default_mitigations = [
            "Investigate and monitor the flagged source IP",
            "Review network logs for additional suspicious activity",
            "Update firewall rules if malicious activity is confirmed",
            "Escalate to Tier 2 SOC analyst for further investigation"
        ]

        threat_summary = summaries.get(attack_type,
            f"Anomalous network activity detected from {src_ip} with risk score {risk_score:.0f}/100. "
            f"The traffic pattern deviates significantly from baseline behavior requiring investigation."
        )

        return {
            "threat_summary": threat_summary,
            "attack_classification": attack_type,
            "mitre_technique_id": mitre_id,
            "mitre_technique_name": mitre_name,
            "mitre_tactic": mitre_tactic,
            "severity": severity,
            "severity_justification": (
                f"{severity} severity assigned based on risk score {risk_score:.1f}/100 "
                f"and anomaly confidence {anomaly_score * 100:.1f}%. "
                f"Attack type {attack_type} classified as {severity.lower()} threat."
            ),
            "risk_score_explanation": (
                f"Risk score of {risk_score:.1f} calculated from: "
                f"anomaly detection confidence (40%), traffic volume/rate (30%), "
                f"attack category severity (30%)."
            ),
            "recommended_mitigation_steps": mitigations.get(attack_type, default_mitigations),
            "business_impact": self._get_business_impact(attack_type, severity),
            "confidence_level": round(ml_result.get("confidence", 70)),
            "ioc_indicators": [
                f"IP:{src_ip}",
                f"Port:{packet.get('destination_port', 'N/A')}",
                f"Protocol:{packet.get('protocol', 'N/A')}"
            ],
            "recommended_response": self._get_response_action(risk_score, attack_type),
            "source": "template"
        }

    def _get_business_impact(self, attack_type: str, severity: str) -> str:
        """Generate business impact description."""
        impacts = {
            "SYN_Flood": "Service disruption and availability impact affecting customer access. Potential revenue loss during outage period.",
            "Port_Scan": "Preliminary attack stage exposing network vulnerabilities. Low immediate impact but high risk of follow-up attack.",
            "Data_Exfiltration": "Potential loss of confidential data, IP, or PII. Regulatory fines (GDPR, HIPAA) and reputational damage risk.",
            "Brute_Force": "Risk of unauthorized system access, data breach, and lateral movement within the network.",
            "Reconnaissance": "Intelligence gathering enabling more sophisticated future attacks against identified vulnerabilities."
        }
        return impacts.get(attack_type,
            f"{severity} impact potential. Unauthorized network access with possible data compromise and operational disruption."
        )

    def _get_response_action(self, risk_score: float, attack_type: str) -> str:
        """Determine recommended response action based on risk."""
        if risk_score >= 75:
            return "immediate_block"
        elif risk_score >= 50:
            return "escalate"
        elif risk_score >= 25:
            return "investigate"
        else:
            return "monitor"


# Singleton LLM engine
llm_engine = LLMEngine()
