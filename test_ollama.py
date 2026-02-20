#!/usr/bin/env python3
"""Test script to verify Ollama integration"""

from dotenv import load_dotenv
import os

load_dotenv()

print("=== Environment Setup ===")
print(f"OPENAI_API_KEY: {os.getenv('OPENAI_API_KEY')}")
print(f"OPENAI_API_BASE: {os.getenv('OPENAI_API_BASE')}")
print(f"LLM_MODEL: {os.getenv('LLM_MODEL')}")

print("\n=== Testing Direct Ollama Connection ===")
import requests

ollama_url = os.getenv('OPENAI_API_BASE', 'http://localhost:11434')
try:
    response = requests.get(f"{ollama_url}/v1/models", timeout=5)
    print(f"✓ Ollama is reachable at {ollama_url}")
    print(f"  Status: {response.status_code}")
    print(f"  Models: {response.json()}")
except Exception as e:
    print(f"✗ Cannot reach Ollama: {e}")
    exit(1)

print("\n=== Testing OpenAI Client ===")
from llm_engine import llm_engine

print(f"Client type: {type(llm_engine.client).__name__}")
print(f"Client is None: {llm_engine.client is None}")
print(f"API Key: {llm_engine.api_key}")
print(f"Model: {llm_engine.model}")

if not llm_engine.client:
    print("\n✗ ERROR: Client not initialized!")
    exit(1)

print("\n=== Testing Threat Intelligence Generation ===")

incident_data = {
    "packet": {
        "source_ip": "192.168.1.100",
        "destination_ip": "10.0.0.5",
        "protocol": "TCP",
        "destination_port": 443
    },
    "ml_result": {
        "attack_type": "Port_Scan",
        "anomaly_score": 0.89,
        "confidence": 85
    },
    "risk_score": 75.5,
    "features": {
        "packet_rate": 150.0,
        "syn_flood_ratio": 0.0,
        "port_entropy": 3.8
    },
    "xai_explanation": {
        "top_features": ["high_packet_rate"],
        "impact": "High"
    }
}

result = llm_engine.generate_threat_intelligence(incident_data)

print(f"Source: {result.get('source')}")
print(f"Attack Type: {result.get('attack_classification')}")
print(f"Severity: {result.get('severity')}")
print(f"Threat Summary: {result.get('threat_summary')[:150]}...")

if result.get('source') == 'openai':
    print("\n✓ SUCCESS: Connected to Ollama LLM!")
else:
    print("\n⚠ WARNING: Using fallback template (LLM not available)")
    print(f"  Reason: {llm_engine.client is None}")
