# 🛡️ Network Threat Intelligence System

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/flask-3.0-green.svg)](https://flask.palletsprojects.com/)
[![Ollama](https://img.shields.io/badge/LLM-Ollama-orange.svg)](https://ollama.com/)

**Agentic AI-Based Explainable Real-Time Network Threat Intelligence System**

A comprehensive Security Operations Center (SOC) dashboard that combines Machine Learning anomaly detection, Explainable AI (SHAP), and Local LLM intelligence to detect, analyze, and explain network threats in real-time.

---

## 🚀 Key Features

*   **Real-Time Threat Detection**:
    *   **ML-Based Anomaly Detection**: Uses Isolation Forest (unsupervised) and Random Forest (supervised) to detect zero-day attacks.
    *   **Detects**: SYN Floods, Port Scanning, Brute Force, Data Exfiltration, and DDoS attacks.
*   **Explainable AI (XAI)**:
    *   Integrated **SHAP (SHapley Additive exPlanations)** to provide transparent, human-readable reasons for every alert.
    *   Visualizes top contributing features (e.g., "High packet rate", "Unusual port access").
*   **Local LLM Integration (Ollama)**:
    *   **Privacy-First Intelligence**: Generates detailed threat narratives locally using **Ollama** (e.g., `llama3.1`) without sending sensitive data to the cloud.
    *   **Automated Reporting**: Maps attacks to **MITRE ATT&CK** techniques automatically.
*   **Interactive SOC Dashboard**:
    *   **Live Monitoring**: Real-time packet stream and attack statistics.
    *   **Audio Alerts**: Plays an **ambulance siren** 🚨 for high-severity threats (e.g., Data Exfiltration).
    *   **Visual Popups**: Immediate screen alerts for critical incidents.
*   **Packet Capture Modes**:
    *   **Real Mode**: Captures live network traffic (requires admin/root).
    *   **Synthetic Mode**: Generates realistic attack traffic for demonstration and testing.

---

## 📁 Project Structure

```
network_threat_intelligence/
├── app.py                    # Main Flask application & API
├── database.py               # SQLite database management
├── llm_engine.py             # LLM integration (Ollama/OpenAI)
├── ml_engine.py              # Anomaly detection models (Isolation Forest)
├── xai_engine.py             # SHAP-based Explainable AI engine
├── packet_capture.py         # Scapy capture & Synthetic traffic generator
├── feature_engineering.py    # Feature extraction logic
├── risk_engine.py            # Risk scoring algorithms
├── agent_orchestrator.py     # AI Agent pipeline coordinator
├── report_generator.py       # PDF report generation
├── verify_llm.py             # Script to verify LLM connection
├── .env.example              # Environment variable template
├── requirements.txt          # Python dependencies
├── static/
│   ├── css/                  # Dashboard styling
│   ├── js/                   # Dashboard logic (Chart.js, updates)
│   └── sounds/               # Alert sounds (siren.mp3)
└── templates/
    ├── dashboard.html        # Main SOC dashboard
    ├── incident_detail.html  # Incident analysis view
    └── ...
```

---

## ⚡ Quick Start

### 1. Prerequisites
*   **Python 3.10+**
*   **Ollama** installed locally (for LLM features).
    *   Download from [ollama.com](https://ollama.com/).
    *   Pull the model: `ollama pull llama3.1:8b`

### 2. Installation

1.  **Clone the repository**:
    ```bash
    git clone https://github.com/yourusername/network-threat-intelligence.git
    cd network-threat-intelligence
    ```

2.  **Create a virtual environment**:
    ```bash
    python -m venv venv
    # Windows:
    venv\Scripts\activate
    # Mac/Linux:
    source venv/bin/activate
    ```

3.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

4.  **Configure Environment**:
    copy `.env.example` to `.env`:
    ```bash
    cp .env.example .env
    ```
    *   **Important**: Ensure `OPENAI_API_BASE=http://localhost:11434/v1` and `LLM_MODEL=llama3.1:8b` are set for Ollama.

### 3. Running the System

**Start the Application**:
```bash
python app.py
```
*   Access the dashboard at: `http://localhost:5000`
*   **Default Credentials**:
    *   Username: `admin`
    *   Password: `SOCadmin123!`

---

## 🛡️ Usage Guide

### Simulation Mode (Default)
By default, the system runs in **Synthetic Mode**, generating safe, simulated traffic to demonstrate detection capabilities.
1.  Log in to the dashboard.
2.  Click **"Start"** in the sidebar (under Capture Control).
3.  Watch as simulated attacks (like SYN Floods or Brute Force) are detected, triggering alerts and generating LLM reports.

### Real Traffic Capture
To capture actual network traffic:
1.  Edit `.env` and set `CAPTURE_MODE=REAL`.
2.  Run the application with **Administrator/Root** privileges (required for raw socket access).
    ```bash
    # Windows (Run PowerShell as Admin)
    python app.py
    
    # Linux/Mac
    sudo python app.py
    ```

---

## 🔧 Configuration (.env)

| Variable | Description | Default |
| :--- | :--- | :--- |
| `OpenAI_API_BASE` | URL for LLM API (Ollama) | `http://localhost:11434/v1` |
| `LLM_MODEL` | Model name to use | `llama3.1:8b` |
| `CAPTURE_MODE` | Traffic source | `SYNTHETIC` or `REAL` |
| `CAPTURE_INTERFACE` | Network interface (Real mode) | Auto-detect |

---

## 🧠 Architecture Overview

1.  **Ingestion**: Packets are captured via `Scapy` (Real) or generated (Synthetic).
2.  **Feature Engineering**: Raw packets are converted into statistical feature vectors (e.g., packet rate, entropy).
3.  **Detection**: `MLEngine` analyzes vectors using Isolation Forest to identify anomalies.
4.  **Explanation**: `XAIEngine` uses SHAP to calculate feature importance for the anomaly.
5.  **Intelligence**: `LLMEngine` (Ollama) drafts a threat report based on the features and MITRE context.
6.  **Alerting**: High-risk incidents trigger the **Risk Engine**, sending real-time alerts to the dashboard.

---

## 🤝 Contribution
Contributions are welcome! Please fork the repository and submit a pull request.

---

**Built for the Digital Forensic Workshop**
