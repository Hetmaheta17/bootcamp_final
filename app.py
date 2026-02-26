"""
app.py - Main Flask Application for Network Threat Intelligence System
Provides:
- SOC Dashboard (dark theme)
- REST API for live data
- PDF report download endpoint
- Basic HTTP authentication
- Auto-refresh via AJAX polling
- Real-time packet processing pipeline
"""

import os
import logging
import threading
import time
import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from concurrent.futures import ThreadPoolExecutor
from flask import (
    Flask, render_template, jsonify, request,
    send_file, abort, session, redirect, url_for, g
)
import requests

# ── Logging Setup ──────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler("system.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ── App Initialization ─────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", secrets.token_hex(32))
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024 * 1024  # 16MB upload limit

# ── Import System Modules ──────────────────────────────────────────────
from dotenv import load_dotenv
load_dotenv("env")  # Load from env file

from database import initialize_database, get_dashboard_stats, get_recent_packets, get_all_incidents, get_incident_by_id, update_incident_status, insert_packets_batch, get_incident_page_stats, log_audit_event, export_audit_logs
from packet_capture import synthetic_generator, get_capture_stats, get_packet_batch
from feature_engineering import extract_feature_vector
from ml_engine import ml_engine
from agent_orchestrator import orchestrator
from risk_engine import get_risk_breakdown
from report_generator import generate_incident_pdf

# ── Initialize Database ────────────────────────────────────────────────
initialize_database()
# ── Simple User Store (production: use database + proper hashing) ──────

# ── Simple User Store (production: use database + proper hashing) ──────
def _hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()

USERS = {
    os.getenv("SOC_USERNAME", "admin"): _hash_password(os.getenv("SOC_PASSWORD", "SOCadmin123!"))
}

# ── Authentication ─────────────────────────────────────────────────────
def login_required(f):
    """Decorator to require authentication for protected routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("authenticated"):
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def api_auth_required(f):
    """Decorator for API endpoint authentication via session or API key."""
    @wraps(f)
    def decorated(*args, **kwargs):
        # Allow session-based auth
        if session.get("authenticated"):
            return f(*args, **kwargs)
        # Allow API key auth via header
        api_key = request.headers.get("X-API-Key", "")
        if api_key and api_key == os.getenv("API_KEY", ""):
            return f(*args, **kwargs)
        return jsonify({"error": "Unauthorized"}), 401
    return decorated


# ── Background Processing Thread ──────────────────────────────────────
processing_active = False
processing_thread = None
processing_stats = {"processed": 0, "incidents": 0, "errors": 0}

# Thread pool for concurrent anomaly processing (LLM calls)
anomaly_executor = ThreadPoolExecutor(max_workers=5)


def _process_anomaly_async(pkt, fvec, ml_result):
    """Background task to run orchestrator sequence without blocking packet loop."""
    import packet_capture
    if not packet_capture.capture_active and not packet_capture.synthetic_generator.running:
        return
        
    try:
        global processing_stats
        report = orchestrator.process_anomaly(pkt, fvec, ml_result)
        if report:
            processing_stats["incidents"] += 1
    except Exception as e:
        logger.error(f"Async orchestrator error: {e}")


def _processing_worker():
    """
    Background thread: continuously processes packets from queue through ML pipeline.
    Uses bulk insertion for normal packets and ThreadPoolExecutor for anomalies.
    """
    global processing_stats
    import packet_capture
    logger.info("Background processing thread started.")

    while processing_active:
        try:
            # Check if capture has been stopped
            if not packet_capture.capture_active and not packet_capture.synthetic_generator.running:
                if not packet_capture.packet_queue.empty():
                    packet_capture.clear_packet_queue()
                time.sleep(0.1)
                continue

            # Get larger batch to increase throughput
            packets = get_packet_batch(batch_size=500)
            
            if not packets:
                time.sleep(0.1)  # Only sleep if queue is empty
                continue

            normal_batch = []
            for pkt in packets:
                # Abort processing if capturing stopped mid-batch
                if not packet_capture.capture_active and not packet_capture.synthetic_generator.running:
                    break
                    
                try:
                    src_ip = pkt.get("source_ip", "0.0.0.0")
                    fvec = extract_feature_vector(pkt, src_ip)

                    # ML Prediction (Fast, local inference)
                    ml_result = ml_engine.predict_single(pkt)
                    processing_stats["processed"] += 1

                    if ml_result.get("label") in ["Suspicious", "Malicious"]:
                        # Submit slow LLM anomaly processing to thread pool
                        anomaly_executor.submit(_process_anomaly_async, pkt, fvec, ml_result)
                    else:
                        # Queue normal packet for bulk DB insert
                        pkt_to_insert = {
                            **pkt,
                            "anomaly_score": ml_result.get("anomaly_score", 0.0),
                            "label": "Normal"
                        }
                        normal_batch.append(pkt_to_insert)

                except Exception as e:
                    processing_stats["errors"] += 1
                    logger.debug(f"Packet processing error: {e}")

            # Bulk insert normal packets to save I/O overhead
            if normal_batch:
                # Verify one last time before committing to database
                if not packet_capture.capture_active and not packet_capture.synthetic_generator.running:
                    continue
                try:
                    insert_packets_batch(normal_batch)
                except Exception as e:
                    logger.error(f"Bulk insert failed: {e}")
                    processing_stats["errors"] += len(normal_batch)

        except Exception as e:
            logger.error(f"Processing worker error: {e}")
            time.sleep(0.1)

    # Shutdown executor cleanly
    try:
        anomaly_executor.shutdown(wait=False)
    except Exception:
        pass
    logger.info("Background processing thread stopped.")


# ── System Startup ─────────────────────────────────────────────────────
def start_system():
    """Initialize ML models and start background processing."""
    global processing_active, processing_thread

    # Train models with synthetic data if not already trained
    if not ml_engine.is_trained:
        logger.info("No trained model found. Training with synthetic data...")
        ml_engine.quick_train_with_synthetic_data()

    logger.info("System startup complete. Waiting for user to start capture via UI.")


    # Start background processing
    processing_active = True
    processing_thread = threading.Thread(
        target=_processing_worker, daemon=True, name="ProcessingThread"
    )
    processing_thread.start()
    logger.info("System startup complete.")


def _detect_network_interface():
    """Auto-detect the primary network interface."""
    try:
        import psutil
        # Get all network interfaces
        ifaces = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        
        # Priority order: eth0, wlan0, en0, first active interface
        priority = ['eth0', 'ens33', 'wlan0', 'wlp', 'en0', 'Wi-Fi', 'Ethernet']
        
        # Try priority interfaces first
        for name in priority:
            for iface in ifaces.keys():
                if name.lower() in iface.lower() and stats.get(iface, None) and stats[iface].isup:
                    logger.info(f"🔍 Auto-detected interface: {iface}")
                    return iface
        
        # Fallback: return first active interface
        for iface, stat in stats.items():
            if stat.isup and iface != 'lo':  # Skip loopback
                logger.info(f"🔍 Auto-detected interface: {iface}")
                return iface
                
    except ImportError:
        logger.warning("⚠️  psutil not installed. Cannot auto-detect interface.")
        logger.info("💡 Install with: pip install psutil")
    except Exception as e:
        logger.warning(f"⚠️  Interface detection failed: {e}")
    
    # Last resort: try common names
    common = ['eth0', 'wlan0', 'en0']
    logger.info(f"💡 Trying common interface names: {common}")
    return common[0]


# ─────────────────────────────────────────────────────────────────────
# AUTH ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    """Login page with basic form authentication."""
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # Sanitize inputs
        if len(username) > 50 or len(password) > 100:
            error = "Invalid credentials"
        elif username in USERS and USERS[username] == _hash_password(password):
            session["authenticated"] = True
            session["username"] = username
            log_audit_event(username, "LOGIN_SUCCESS", "User logged in successfully", request.remote_addr)
            logger.info(f"Successful login: {username}")
            return redirect(url_for("dashboard"))
        else:
            error = "Invalid username or password"
            log_audit_event(username, "LOGIN_FAILED", "Invalid credentials", request.remote_addr)
            logger.warning(f"Failed login attempt for: {username}")

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    """Clear session and redirect to login."""
    user = session.get("username", "unknown")
    log_audit_event(user, "LOGOUT", "User logged out", request.remote_addr)
    session.clear()
    return redirect(url_for("login"))


# ─────────────────────────────────────────────────────────────────────
# DASHBOARD ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/")
@login_required
def dashboard():
    """Main SOC dashboard."""
    return render_template("dashboard.html", username=session.get("username", "analyst"))


@app.route("/incidents")
@login_required
def incidents_page():
    """Incident history page."""
    return render_template("incidents.html")


@app.route("/incident/<incident_id>")
@login_required
def incident_detail(incident_id):
    """Detailed incident view."""
    # Sanitize incident_id
    incident_id = str(incident_id)[:50]
    incident = get_incident_by_id(incident_id)
    if not incident:
        abort(404)
        
    # Geo-location for Source and Dest IPs
    geo_data = {"source": {}, "dest": {}}
    
    def get_geo(ip):
        if not ip or ip in ["N/A", "unknown", "0.0.0.0", "127.0.0.1"]:
            return None
        # Skip private IPs (simple check)
        if ip.startswith("192.168.") or ip.startswith("10.") or ip.startswith("172."):
            return None
            
        try:
            r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
            if r.status_code == 200:
                data = r.json()
                if data.get("status") == "success":
                    return {"lat": data["lat"], "lon": data["lon"], "city": data["city"], "country": data["country"]}
        except Exception as e:
            logger.warning(f"Geo fetch failed for {ip}: {e}")
        return None

    geo_data["source"] = get_geo(incident.get("source_ip"))
    geo_data["dest"] = get_geo(incident.get("destination_ip"))

    return render_template("incident_detail.html", incident=incident, geo_data=geo_data)


# ─────────────────────────────────────────────────────────────────────
# REST API ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/api/stats")
@api_auth_required
def api_stats():
    """Dashboard statistics endpoint - auto-refreshed every 5 seconds."""
    try:
        stats = get_dashboard_stats()
        capture_stats = get_capture_stats()
        orch_stats = orchestrator.get_orchestrator_stats()
        
        # Determine current capture state
        import packet_capture
        is_real_active = packet_capture.capture_active
        is_synth_active = synthetic_generator.running
        
        status_info = {
            "real_capture": is_real_active,
            "synthetic_capture": is_synth_active,
            "active_mode": "REAL" if is_real_active else ("SYNTHETIC" if is_synth_active else "STOPPED")
        }

        # Check for new high-severity alerts (ONLY if capture is running)
        alert_data = None
        if is_real_active or is_synth_active:
            try:
                # Only alert for specific high-impact attacks as requested
                target_attacks = ["SYN_Flood", "Brute_Force", "Port_Scan", "DDoS", "Malware", "Data_Exfiltration"]
                
                # Get latest high severity incident matching our targets
                from database import get_latest_critical_incident
                latest = get_latest_critical_incident(target_attacks)
                
                if latest:
                     # Check if it's recent (e.g., within last 20 seconds) to avoid alerting on old stuff
                     # verifying timezone awareness (DB stores in ISO format with timezone usually)
                     try:
                         inc_time = datetime.fromisoformat(latest.get("timestamp"))
                         # Ensure inc_time is timezone-aware for comparison
                         if inc_time.tzinfo is None:
                             inc_time = inc_time.replace(tzinfo=timezone.utc)
                             
                         now = datetime.now(timezone.utc)
                         time_diff = (now - inc_time).total_seconds()
                         
                         # DEBUG LOGGING
                         print(f"DEBUG ALERT: Latest={latest.get('incident_id')} Severity={latest.get('severity')} Type={latest.get('attack_type')}")
                         print(f"DEBUG ALERT: TimeDiff={time_diff}s (Limit: 1s) IncTime={inc_time} Now={now}")

                         if time_diff < 1.0: 
                             alert_data = {
                                "id": latest.get("incident_id"), # Use string ID for frontend consistency
                                "type": latest.get("attack_type"),
                                "severity": latest.get("severity"),
                                "source_ip": latest.get("source_ip"),
                                "timestamp": latest.get("timestamp")
                             }
                         else:
                             print("DEBUG ALERT: Ignored due to old timestamp")
                     except Exception as e:
                         logger.error(f"Timestamp parsing error: {e}")

            except Exception as e:
                logger.error(f"Alert check error: {e}")

        return jsonify({
            "status": "ok",
            "timestamp": datetime.now(timezone(timedelta(hours=5, minutes=30))).isoformat(),
            "dashboard": stats,
            "capture": capture_stats,
            "processing": processing_stats,
            "orchestrator": orch_stats,
            "system_status": status_info,
            "alert": alert_data
        })
    except Exception as e:
        logger.error(f"Stats API error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/packets")
@api_auth_required
def api_packets():
    """Recent packets for live packet table."""
    try:
        limit = min(int(request.args.get("limit", 50)), 200)
        since = request.args.get("since")
        packets = get_recent_packets(limit=limit, min_timestamp=since)
        return jsonify({"status": "ok", "data": packets, "count": len(packets)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incidents")
@api_auth_required
def api_incidents():
    """Incident history endpoint."""
    try:
        limit = min(int(request.args.get("limit", 50)), 500)
        incidents = get_all_incidents(limit=limit)
        return jsonify({"status": "ok", "data": incidents, "count": len(incidents)})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incident/<incident_id>")
@api_auth_required
def api_incident_detail(incident_id: str):
    """Single incident detail endpoint."""
    try:
        incident_id = str(incident_id)[:50]
        incident = get_incident_by_id(incident_id)
        if not incident:
            return jsonify({"status": "not_found"}), 404
        return jsonify({"status": "ok", "data": incident})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incident_stats")
@api_auth_required
def api_incident_page_stats():
    """Get summary stats for incidents page."""
    try:
        stats = get_incident_page_stats()
        return jsonify({"status": "ok", "data": stats})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/incident/<incident_id>/status", methods=["POST"])
@api_auth_required
def api_update_incident_status(incident_id: str):
    """Update incident status."""
    try:
        incident_id = str(incident_id)[:50]
        data = request.get_json()
        if not data or "status" not in data:
            return jsonify({"error": "Missing status field"}), 400

        allowed_statuses = ["Open", "Investigating", "Resolved", "False_Positive"]
        status = data["status"]
        if status not in allowed_statuses:
            return jsonify({"error": f"Invalid status. Must be one of: {allowed_statuses}"}), 400

        update_incident_status(incident_id, status)
        
        user = session.get("username", "api_key")
        log_audit_event(user, "INCIDENT_UPDATE", f"Incident {incident_id} marked as {status}", request.remote_addr)
        
        return jsonify({"status": "ok", "incident_id": incident_id, "new_status": status})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/analyze", methods=["POST"])
@api_auth_required
def api_analyze():
    """
    REST API for remote packet ingestion and analysis.
    Accepts JSON packet data and runs through full pipeline.
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "No JSON data provided"}), 400

        # Validate required fields
        required = ["source_ip", "destination_ip", "protocol"]
        missing = [f for f in required if f not in data]
        if missing:
            return jsonify({"error": f"Missing fields: {missing}"}), 400

        # Sanitize inputs
        packet = {
            "source_ip": str(data.get("source_ip", ""))[:45],
            "destination_ip": str(data.get("destination_ip", ""))[:45],
            "protocol": str(data.get("protocol", "UNKNOWN"))[:10],
            "source_port": int(data.get("source_port", 0)),
            "destination_port": int(data.get("destination_port", 0)),
            "packet_size": int(data.get("packet_size", 64)),
            "flags": str(data.get("flags", ""))[:50],
            "payload_size": int(data.get("payload_size", 0)),
            "timestamp": datetime.now(timezone(timedelta(hours=5, minutes=30))).isoformat()
        }

        src_ip = packet["source_ip"]
        fvec = extract_feature_vector(packet, src_ip)
        ml_result = ml_engine.predict_single(packet)

        if ml_result.get("label") in ["Suspicious", "Malicious"]:
            report = orchestrator.process_anomaly(packet, fvec, ml_result)
            return jsonify({
                "status": "ok",
                "label": ml_result.get("label"),
                "anomaly_score": ml_result.get("anomaly_score"),
                "incident_id": report.get("incident_id") if report else None,
                "risk_score": report.get("risk_score") if report else 0,
                "attack_type": ml_result.get("attack_type")
            })
        else:
            return jsonify({
                "status": "ok",
                "label": "Normal",
                "anomaly_score": ml_result.get("anomaly_score"),
                "incident_id": None
            })

    except ValueError as e:
        return jsonify({"error": f"Invalid data: {e}"}), 400
    except Exception as e:
        logger.error(f"Analyze API error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/risk_breakdown", methods=["POST"])
@api_auth_required
def api_risk_breakdown():
    """Get detailed risk score breakdown."""
    try:
        data = request.get_json()
        breakdown = get_risk_breakdown(
            anomaly_score=float(data.get("anomaly_score", 0.5)),
            attack_type=str(data.get("attack_type", "Unknown_Anomaly")),
            traffic_intensity=float(data.get("traffic_intensity", 100))
        )
        return jsonify({"status": "ok", "breakdown": breakdown})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/interfaces")
@api_auth_required
def api_interfaces():
    """List available network interfaces."""
    try:
        import psutil
        interfaces = []
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
        
        for iface, stat in stats.items():
            # Get IP address if available
            ip = "N/A"
            if iface in addrs:
                for addr in addrs[iface]:
                    if addr.family == 2: # AF_INET
                        ip = addr.address
                        break
            
            interfaces.append({
                "name": iface,
                "is_up": stat.isup,
                "speed": stat.speed,
                "ip": ip
            })
            
        return jsonify({"status": "ok", "interfaces": interfaces})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/system/control", methods=["POST"])
@api_auth_required
def api_system_control():
    """Start/stop traffic capture (Real or Synthetic)."""
    try:
        data = request.get_json()
        action = data.get("action", "")
        mode = data.get("mode", "REAL")
        interface = data.get("interface", "")

        if action == "start_traffic":
            if mode == "REAL":
                # Stop synthetic if running (just in case)
                if synthetic_generator.running:
                    synthetic_generator.stop()
                
                # Import here to avoid circular imports or missing deps
                import packet_capture
                
                # Use provided interface or auto-detect
                if not interface:
                     interface = _detect_network_interface()
                
                success = packet_capture.start_packet_capture(interface=interface)
                if success:
                    user = session.get("username", "api_key")
                    log_audit_event(user, "CAPTURE_START", f"Started REAL capture on {interface}", request.remote_addr)
                    return jsonify({"status": "ok", "message": f"Real packet capture started on {interface}"})
                else:
                    return jsonify({"status": "error", "message": "Failed to start capture (check permissions)"}), 500
            else:
                # Synthetic mode
                import packet_capture
                packet_capture.stop_packet_capture() # Stop real if running
                
                # Start background slow generation FIRST so start_time is set
                packet_capture.synthetic_generator.start(rate=0.005)
                
                # Rapidly inject 1000 packets into the queue for a stress test burst
                burst_packets = packet_capture.synthetic_generator.generate_batch(n=1000)
                for p in burst_packets:
                    if not packet_capture.packet_queue.full():
                        packet_capture.packet_queue.put(p, block=False)
                        
                user = session.get("username", "api_key")
                log_audit_event(user, "CAPTURE_START", "Started SYNTHETIC capture with 1000-packet burst", request.remote_addr)
                
                return jsonify({"status": "ok", "message": "Synthetic traffic generator started with a burst of 1000 packets queue'd"})
                
        elif action == "stop_traffic":
            synthetic_generator.stop()
            import packet_capture
            packet_capture.stop_packet_capture()
            packet_capture.clear_packet_queue()
            
            user = session.get("username", "api_key")
            log_audit_event(user, "CAPTURE_STOP", "Stopped all capture", request.remote_addr)
            
            return jsonify({"status": "ok", "message": "All traffic capture stopped"})
            
        else:
            return jsonify({"error": "Unknown action"}), 400
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/system/retrain", methods=["POST"])
@api_auth_required
def api_system_retrain():
    """Trigger ML model retraining from the database."""
    try:
        result = ml_engine.retrain_from_database()
        user = session.get("username", "api_key")
        
        status = result.get("status", "unknown")
        if status == "success":
            msg = f"Retrained models on {result.get('samples', 0)} samples."
        else:
            msg = f"Retraining failed/skipped: {result.get('message', '')}"
            
        log_audit_event(user, "MODEL_RETRAIN", msg, request.remote_addr)
        return jsonify(result)
    except Exception as e:
        logger.error(f"Retrain API error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


# ─────────────────────────────────────────────────────────────────────
# PDF REPORT ROUTES
# ─────────────────────────────────────────────────────────────────────

@app.route("/report/<incident_id>/pdf")
@login_required
def download_pdf_report(incident_id: str):
    """Generate and download PDF incident report."""
    try:
        incident_id = str(incident_id)[:50]
        incident = get_incident_by_id(incident_id)

        if not incident:
            abort(404)

        pdf_path = generate_incident_pdf(incident)
        if not pdf_path or not os.path.exists(pdf_path):
            abort(500)

        user = session.get("username", "unknown")
        log_audit_event(user, "REPORT_DOWNLOAD", f"Downloaded PDF for {incident_id}", request.remote_addr)

        return send_file(
            pdf_path,
            as_attachment=True,
            download_name=f"incident_report_{incident_id}.pdf",
            mimetype="application/pdf"
        )
    except Exception as e:
        logger.error(f"PDF generation error for {incident_id}: {e}")
        abort(500)


@app.route("/api/logs/download")
@login_required
def download_audit_logs():
    """Download system audit logs as CSV."""
    try:
        csv_content = export_audit_logs(limit=2000)
        
        # Log this action too (before generating file ideally, but here is fine)
        username = session.get("username", "unknown")
        log_audit_event(username, "LOG_EXPORT", "Downloaded audit logs CSV", request.remote_addr)
        
        from flask import Response
        return Response(
            csv_content,
            mimetype="text/csv",
            headers={"Content-disposition": f"attachment; filename=system_audit_logs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"}
        )
    except Exception as e:
        logger.error(f"Log export failed: {e}")
        abort(500)


# ─────────────────────────────────────────────────────────────────────
# ERROR HANDLERS
# ─────────────────────────────────────────────────────────────────────

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page not found"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("error.html", code=500, message="Internal server error"), 500


@app.errorhandler(401)
def unauthorized(e):
    return jsonify({"error": "Unauthorized"}), 401


# ─────────────────────────────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    start_system()
    port = int(os.getenv("PORT", 8000))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    logger.info(f"Starting Network Threat AI System on port {port}")
    app.run(
        host="0.0.0.0",
        port=port,
        debug=True,
        use_reloader=False  # Disable reloader to prevent duplicate threads
    )
