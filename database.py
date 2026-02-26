"""
database.py - SQLite Database Management for Network Threat Intelligence System
Handles all database operations: initialization, CRUD for packets, incidents, and analytics.
"""

import sqlite3
import logging
import json
from datetime import datetime, timezone
from contextlib import contextmanager

logger = logging.getLogger(__name__)

DB_PATH = "network_threat_ai.db"


@contextmanager
def get_connection():
    """Context manager for safe database connections."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception as e:
        conn.rollback()
        logger.error(f"Database error: {e}")
        raise
    finally:
        conn.close()


def initialize_database():
    """
    Create all required tables if they don't exist.
    Tables: packets, incidents, analytics, users
    """
    with get_connection() as conn:
        cursor = conn.cursor()

        # Packets table - raw captured traffic
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                source_port INTEGER,
                destination_port INTEGER,
                protocol TEXT,
                packet_size INTEGER,
                flags TEXT,
                anomaly_score REAL DEFAULT 0.0,
                label TEXT DEFAULT 'Normal',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Incidents table - confirmed threat incidents
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                attack_type TEXT,
                risk_score REAL,
                anomaly_score REAL,
                mitre_id TEXT,
                mitre_name TEXT,
                xai_explanation TEXT,
                llm_narrative TEXT,
                mitigation_steps TEXT,
                severity TEXT,
                status TEXT DEFAULT 'Open',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Analytics table - aggregated traffic stats
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS analytics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_packets INTEGER DEFAULT 0,
                total_anomalies INTEGER DEFAULT 0,
                attack_distribution TEXT,
                top_attacking_ips TEXT,
                avg_risk_score REAL DEFAULT 0.0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Users table - basic authentication
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'analyst',
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Audit Logs table - comprehensive system logging
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user TEXT,
                action TEXT NOT NULL,
                details TEXT,
                ip_address TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

        logger.info("Database initialized successfully.")


def log_audit_event(user: str, action: str, details: str = "", ip_address: str = "127.0.0.1"):
    """
    Log a system event to the audit_logs table.
    """
    try:
        with get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO audit_logs (timestamp, user, action, details, ip_address)
                VALUES (?, ?, ?, ?, ?)
            """, (
                datetime.now(timezone.utc).isoformat(),
                user,
                action,
                details,
                ip_address
            ))
            logger.info(f"AUDIT: [{user}] {action} - {details} ({ip_address})")
    except Exception as e:
        logger.error(f"Failed to write audit log: {e}")


def export_audit_logs(limit: int = 1000) -> str:
    """
    Export audit logs as a CSV formatted string.
    """
    import io
    import csv
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Write header
    writer.writerow(["ID", "Timestamp", "User", "Action", "Details", "IP Address"])
    
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, timestamp, user, action, details, ip_address 
            FROM audit_logs 
            ORDER BY id DESC LIMIT ?
        """, (limit,))
        
        for row in cursor.fetchall():
            writer.writerow(list(row))
            
    return output.getvalue()


def insert_packet(packet_data: dict) -> int:
    """
    Insert a captured packet record into the database.
    
    Args:
        packet_data: Dictionary with packet fields
        
    Returns:
        Row ID of inserted packet
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO packets (
                timestamp, source_ip, destination_ip, source_port,
                destination_port, protocol, packet_size, flags,
                anomaly_score, label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            packet_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            packet_data.get("source_ip", "unknown"),
            packet_data.get("destination_ip", "unknown"),
            packet_data.get("source_port", 0),
            packet_data.get("destination_port", 0),
            packet_data.get("protocol", "UNKNOWN"),
            packet_data.get("packet_size", 0),
            packet_data.get("flags", ""),
            packet_data.get("anomaly_score", 0.0),
            packet_data.get("label", "Normal")
        ))
        return cursor.lastrowid


def insert_packets_batch(packets_list: list):
    """
    Insert a batch of captured packet records into the database.
    
    Args:
        packets_list: List of dictionaries with packet fields
    """
    if not packets_list:
        return
        
    with get_connection() as conn:
        cursor = conn.cursor()
        query = """
            INSERT INTO packets (
                timestamp, source_ip, destination_ip, source_port,
                destination_port, protocol, packet_size, flags,
                anomaly_score, label
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        values = []
        for pkt in packets_list:
            values.append((
                pkt.get("timestamp", datetime.now(timezone.utc).isoformat()),
                pkt.get("source_ip", "unknown"),
                pkt.get("destination_ip", "unknown"),
                pkt.get("source_port", 0),
                pkt.get("destination_port", 0),
                pkt.get("protocol", "UNKNOWN"),
                pkt.get("packet_size", 0),
                pkt.get("flags", ""),
                pkt.get("anomaly_score", 0.0),
                pkt.get("label", "Normal")
            ))
            
        cursor.executemany(query, values)


def insert_incident(incident_data: dict) -> int:
    """
    Insert a threat incident record.
    
    Args:
        incident_data: Dictionary with incident details
        
    Returns:
        Row ID of inserted incident
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO incidents (
                incident_id, timestamp, source_ip, destination_ip,
                attack_type, risk_score, anomaly_score, mitre_id,
                mitre_name, xai_explanation, llm_narrative,
                mitigation_steps, severity, status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_data.get("incident_id"),
            incident_data.get("timestamp", datetime.now(timezone.utc).isoformat()),
            incident_data.get("source_ip", "unknown"),
            incident_data.get("destination_ip", "unknown"),
            incident_data.get("attack_type", "Unknown"),
            incident_data.get("risk_score", 0.0),
            incident_data.get("anomaly_score", 0.0),
            incident_data.get("mitre_id", "N/A"),
            incident_data.get("mitre_name", "N/A"),
            json.dumps(incident_data.get("xai_explanation", {})),
            incident_data.get("llm_narrative", ""),
            json.dumps(incident_data.get("mitigation_steps", [])),
            incident_data.get("severity", "Low"),
            incident_data.get("status", "Open")
        ))
        return cursor.lastrowid


def get_recent_packets(limit: int = 50, min_timestamp: str = None) -> list:
    """Fetch most recent packets for dashboard display."""
    with get_connection() as conn:
        cursor = conn.cursor()
        if min_timestamp:
            cursor.execute("""
                SELECT * FROM packets 
                WHERE timestamp >= ? 
                ORDER BY id DESC LIMIT ?
            """, (min_timestamp, limit))
        else:
            cursor.execute("""
                SELECT * FROM packets ORDER BY id DESC LIMIT ?
            """, (limit,))
        return [dict(row) for row in cursor.fetchall()]


def get_all_incidents(limit: int = 100) -> list:
    """Fetch all incidents with optional limit."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM incidents ORDER BY timestamp DESC LIMIT ?
        """, (limit,))
        rows = []
        for row in cursor.fetchall():
            r = dict(row)
            # Deserialize JSON fields
            try:
                r["xai_explanation"] = json.loads(r.get("xai_explanation", "{}"))
            except Exception:
                r["xai_explanation"] = {}
            try:
                r["mitigation_steps"] = json.loads(r.get("mitigation_steps", "[]"))
            except Exception:
                r["mitigation_steps"] = []
            rows.append(r)
        return rows


def get_latest_critical_incident(target_attacks: list) -> dict:
    """
    Fetch the most recent incident that matches high severity and specific attack types.
    """
    if not target_attacks:
        return {}

    placeholders = ','.join(['?'] * len(target_attacks))
    query = f"""
        SELECT * FROM incidents 
        WHERE (severity = 'High' OR severity = 'Critical')
        AND attack_type IN ({placeholders})
        ORDER BY id DESC LIMIT 1
    """
    
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(query, target_attacks)
        row = cursor.fetchone()
        if row:
            r = dict(row)
            try:
                r["xai_explanation"] = json.loads(r.get("xai_explanation", "{}"))
            except Exception:
                r["xai_explanation"] = {}
            return r
        return {}


def get_incident_by_id(incident_id: str) -> dict:
    """Fetch a specific incident by its incident_id string."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        if row:
            r = dict(row)
            try:
                r["xai_explanation"] = json.loads(r.get("xai_explanation", "{}"))
            except Exception:
                r["xai_explanation"] = {}
            try:
                r["mitigation_steps"] = json.loads(r.get("mitigation_steps", "[]"))
            except Exception:
                r["mitigation_steps"] = []
            return r
        return {}


def get_dashboard_stats() -> dict:
    """
    Compute real-time dashboard statistics from the database.
    
    Returns:
        Dictionary with totals, distributions, and top IPs
    """
    with get_connection() as conn:
        cursor = conn.cursor()

        # Total packets
        cursor.execute("SELECT COUNT(*) as cnt FROM packets")
        total_packets = cursor.fetchone()["cnt"]

        # Total anomalies
        cursor.execute("SELECT COUNT(*) as cnt FROM packets WHERE label != 'Normal'")
        total_anomalies = cursor.fetchone()["cnt"]

        # Attack distribution
        cursor.execute("""
            SELECT attack_type, COUNT(*) as cnt
            FROM incidents
            GROUP BY attack_type
            ORDER BY cnt DESC
        """)
        attack_dist = {row["attack_type"]: row["cnt"] for row in cursor.fetchall()}

        # Top attacking IPs
        cursor.execute("""
            SELECT source_ip, COUNT(*) as cnt
            FROM incidents
            GROUP BY source_ip
            ORDER BY cnt DESC
            LIMIT 5
        """)
        top_ips = [{"ip": row["source_ip"], "count": row["cnt"]} for row in cursor.fetchall()]

        # Average risk score
        cursor.execute("SELECT AVG(risk_score) as avg_risk FROM incidents")
        avg_risk = cursor.fetchone()["avg_risk"] or 0.0

        # Open incidents
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE status = 'Open'")
        open_incidents = cursor.fetchone()["cnt"]

        return {
            "total_packets": total_packets,
            "total_anomalies": total_anomalies,
            "attack_distribution": attack_dist,
            "top_attacking_ips": top_ips,
            "avg_risk_score": round(avg_risk, 2),
            "open_incidents": open_incidents
        }


def update_incident_status(incident_id: str, status: str):
    """Update the status of an incident (Open/Resolved/Investigating)."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            UPDATE incidents SET status = ? WHERE incident_id = ?
        """, (status, incident_id))
        logger.info(f"Incident {incident_id} status updated to {status}")


def get_open_incident(source_ip: str, destination_ip: str, attack_type: str) -> dict:
    """
    Check if there is an existing OPEN incident for the same flow and attack type.
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM incidents 
            WHERE source_ip = ? 
            AND destination_ip = ? 
            AND attack_type = ? 
            AND status = 'Open'
            ORDER BY id DESC LIMIT 1
        """, (source_ip, destination_ip, attack_type))
        row = cursor.fetchone()
        if row:
            return dict(row)
        return None


def update_incident_details(incident_id: str, risk_score: float, anomaly_score: float):
    """
    Update an existing incident with new timestamp and potentially higher risk score.
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        
        # Get current scores to max them
        cursor.execute("SELECT risk_score, anomaly_score FROM incidents WHERE incident_id = ?", (incident_id,))
        row = cursor.fetchone()
        if row:
            current_risk = row["risk_score"]
            current_anomaly = row["anomaly_score"]
            
            new_risk = max(current_risk, risk_score)
            new_anomaly = max(current_anomaly, anomaly_score)
            
            cursor.execute("""
                UPDATE incidents 
                SET timestamp = ?, risk_score = ?, anomaly_score = ?
                WHERE incident_id = ?
            """, (datetime.now(timezone.utc).isoformat(), new_risk, new_anomaly, incident_id))
            logger.info(f"Updated incident {incident_id} (Risk: {new_risk}, Anomaly: {new_anomaly})")


def get_incident_page_stats() -> dict:
    """
    Calculate summary statistics for the incidents page.
    """
    with get_connection() as conn:
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents")
        total = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE status = 'Open'")
        open_cnt = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE status = 'Investigating'")
        investigating_cnt = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE status = 'Resolved'")
        resolved_cnt = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT COUNT(*) as cnt FROM incidents WHERE severity = 'Critical'")
        critical_cnt = cursor.fetchone()["cnt"]
        
        cursor.execute("SELECT AVG(risk_score) as avg FROM incidents")
        result = cursor.fetchone()
        avg_risk = result["avg"] if result and result["avg"] is not None else 0.0
        
        return {
            "total": total,
            "open": open_cnt,
            "investigating": investigating_cnt,
            "resolved": resolved_cnt,
            "critical": critical_cnt,
            "avg_risk": round(avg_risk, 1)
        }

