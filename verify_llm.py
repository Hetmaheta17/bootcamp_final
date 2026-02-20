import os
import sys
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

from llm_engine import llm_engine

base_url = llm_engine.client.base_url if llm_engine.client else "None"
print(f"Testing LLM connection to {base_url} with model {llm_engine.model}")

if not llm_engine.client:
    print("ERROR: LLM client not initialized (maybe key is missing?)")
    sys.exit(1)

try:
    # Dummy incident data for test
    test_incident = {
        'xai_explanation': {'top_features': ['test'], 'impact': 'Testing'},
        'packet': {'source_ip': '1.2.3.4', 'destination_ip': '5.6.7.8'}, 
        'ml_result': {'attack_type': 'Test_Attack', 'anomaly_score': 0.9}, 
        'features': {'packet_rate': 100}, 
        'risk_score': 50
    }
    
    prompt = llm_engine._build_prompt(test_incident)
    print("\nSending test prompt to LLM...")
    
    # We call _call_openai directly to test connectivity
    # Note: Depending on the provider, "Test_Attack" might confuse it, but we just want a 200 OK.
    res = llm_engine._call_openai(prompt)
    
    if res:
        print("\nSUCCESS: LLM responded!")
        print(res)
    else:
        print("\nFAILURE: LLM returned None or invalid JSON.")
        sys.exit(1)

except Exception as e:
    print(f"\nEXCEPTION: {e}")
    sys.exit(1)
