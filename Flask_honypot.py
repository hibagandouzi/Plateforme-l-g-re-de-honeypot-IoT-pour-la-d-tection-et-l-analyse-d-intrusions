from flask import Flask, request, jsonify, send_from_directory
from flask_socketio import SocketIO
from flask_cors import CORS
import sqlite3
import datetime
import re
import hmac
import hashlib
import time



app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")
DB = "honeypot.db"


SECRET_KEY = "VotreCleSuperSecrete2024!@#"


NONCE_WINDOW = 300  # 5 minutes


used_nonces = {}
NONCE_CLEANUP_INTERVAL = 600  

# ================= DB =================
def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    
    # Table des logs
    c.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            time     TEXT,
            type     TEXT,
            ip       TEXT,
            msg      TEXT,
            severity TEXT,
            verified INTEGER DEFAULT 1
        )
    """)
    
    # Table des nonces (anti-rejeu)
    c.execute("""
        CREATE TABLE IF NOT EXISTS nonces (
            nonce TEXT PRIMARY KEY,
            timestamp INTEGER,
            ip TEXT
        )
    """)
    
    # Index pour optimiser les recherches
    c.execute("""
        CREATE INDEX IF NOT EXISTS idx_nonce_timestamp 
        ON nonces(timestamp)
    """)
    
    conn.commit()
    conn.close()

init_db()

# ================= CLEANUP DES NONCES =================
def cleanup_old_nonces():
    """Supprime les nonces expirés de la mémoire et de la DB"""
    current_time = int(time.time())
    cutoff_time = current_time - NONCE_WINDOW - 60  # Garde 1 minute de marge
    
    # Nettoyer la mémoire
    global used_nonces
    used_nonces = {k: v for k, v in used_nonces.items() if v > cutoff_time}
    
    # Nettoyer la DB
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("DELETE FROM nonces WHERE timestamp < ?", (cutoff_time,))
    deleted = c.rowcount
    conn.commit()
    conn.close()
    
    if deleted > 0:
        print(f"🧹 Cleaned {deleted} expired nonces from database")

def verify_hmac_signature(data: dict, signature: str) -> bool:
    
    # Construire le message exact dans le même ordre que l'ESP32
    message = f"{data.get('type','')}|{data.get('ip','')}|{data.get('msg','')}|{data.get('timestamp','')}|{data.get('nonce','')}"    
    # Calculer le HMAC attendu
    expected_hmac = hmac.new(
        SECRET_KEY.encode('utf-8'),
        message.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()
    
    # Comparaison sécurisée contre les timing attacks
    return hmac.compare_digest(expected_hmac, signature)


def verify_timestamp(timestamp: int) -> bool:
    """
    Vérifie que le timestamp est dans la fenêtre acceptable.
    
    Args:
        timestamp: Timestamp Unix en secondes
    
    Returns:
        True si dans la fenêtre, False sinon
    """
    current_time = int(time.time())
    time_diff = abs(current_time - timestamp)
    
    if time_diff > NONCE_WINDOW:
        print(f"⏰ Timestamp rejected: diff={time_diff}s (max={NONCE_WINDOW}s)")
        return False
    
    return True


def verify_nonce(nonce: str, timestamp: int, ip: str) -> bool:
    """
    Vérifie que le nonce n'a jamais été utilisé (anti-rejeu).
    
    Args:
        nonce: Identifiant unique de la requête
        timestamp: Timestamp de la requête
        ip: Adresse IP source
    
    Returns:
        True si le nonce est nouveau, False s'il a déjà été utilisé
    """
    # Vérifier en mémoire d'abord (plus rapide)
    if nonce in used_nonces:
        print(f"🚫 REPLAY ATTACK DETECTED: Nonce {nonce} already used")
        return False
    
    # Vérifier dans la DB
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("SELECT nonce FROM nonces WHERE nonce = ?", (nonce,))
    result = c.fetchone()
    
    if result:
        conn.close()
        print(f"🚫 REPLAY ATTACK DETECTED: Nonce {nonce} found in database")
        return False
    
    # Enregistrer le nonce
    c.execute("INSERT INTO nonces (nonce, timestamp, ip) VALUES (?, ?, ?)",
              (nonce, timestamp, ip))
    conn.commit()
    conn.close()
    
    # Ajouter en mémoire
    used_nonces[nonce] = timestamp
    
    return True


def classify_attack(type_, msg):
    """
    Classifie le type d'attaque et détermine la sévérité.
    ⚠️ IMPORTANT: DOS_BLOCKED et UNBLOCKED sont des ACTIONS, pas des ATTAQUES
    """
    type_lower = type_.lower()
    msg_lower  = msg.lower()

    # ── ACTIONS DE SÉCURITÉ (pas des attaques) ───────────────
    if type_lower == "dos_blocked":
        return "BLOCKED_IP", "INFO"
    
    if type_lower == "unblocked":
        return "UNBLOCKED_IP", "INFO"
    
    # ── VÉRITABLES ATTAQUES ───────────────────────────────────
    if type_lower == "dos_attack":
        return "DOS_ATTACK", "HIGH"

    # ── PORT SCAN ─────────────────────────────────────────────
    if type_lower == "port_scan" or re.search(r"ports scanned:", msg_lower):
        return "PORT_SCAN", "HIGH"

    # ── HTTP ATTACKS ──────────────────────────────────────────
    if type_lower in ("http", "http_scan", "login", "http_login"):
        
        # SQL Injection
        if re.search(r"union.*select|drop.*table|insert.*into|' or '1", msg_lower):
            return "SQL_INJECTION", "CRITICAL"

        # XSS
        if re.search(r"<script|javascript:|onerror=|onload=|alert\(", msg_lower):
            return "XSS_ATTEMPT", "HIGH"

        # Path Traversal
        if re.search(r"\.\./|%2e%2e|etc/passwd|/shadow|/proc", msg_lower):
            return "PATH_TRAVERSAL", "CRITICAL"

        # CMD Injection
        if re.search(r"wget |curl |;bash|;sh |&&|`|exec\(", msg_lower):
            return "CMD_INJECTION", "CRITICAL"

        # Brute Force
        if re.search(r"user=|pass=|username|password", msg_lower):
            return "LOGIN_BRUTE_FORCE", "HIGH"

        return "HTTP_SCAN", "LOW"

    # ── TELNET ────────────────────────────────────────────────
    if "telnet" in type_lower:
        if type_lower == "telnet_cmd":
            if re.search(r"rm |wget |curl |chmod |sh |bash |/bin|/etc|reboot|dd |mkfs", msg_lower):
                return "TELNET_EXPLOIT", "CRITICAL"
            return "TELNET_CMD", "HIGH"
        if type_lower == "telnet_brute":
            return "TELNET_BRUTE_FORCE", "HIGH"
        return "TELNET_SCAN", "HIGH"

    # ── MQTT ──────────────────────────────────────────────────
    if "mqtt" in type_lower:
        if re.search(r"exec|reboot|update|firmware|drop|delete|rm |wget |curl ", msg_lower):
            return "MQTT_EXPLOIT", "CRITICAL"
        if re.search(r"\.\./|%00|null|0x", msg_lower):
            return "MQTT_INJECTION", "HIGH"
        if re.search(r"topic=", msg_lower):
            return "MQTT_PUBLISH", "MEDIUM"
        return "MQTT_ATTACK", "MEDIUM"

    # ── FTP ───────────────────────────────────────────────────
    if "ftp" in type_lower:
        if re.search(r"user=|pass=", msg_lower):
            return "FTP_BRUTE_FORCE", "HIGH"
        if re.search(r"retr|stor|dele|site", msg_lower):
            return "FTP_EXPLOIT", "CRITICAL"
        return "FTP_SCAN", "HIGH"

    # ── DNS ───────────────────────────────────────────────────
    if "dns" in type_lower:
        if re.search(r"tunneling|exploit", msg_lower):
            return "DNS_TUNNELING", "CRITICAL"
        return "DNS_QUERY", "MEDIUM"

    # ── GENERIC EXPLOIT ───────────────────────────────────────
    if re.search(r"exploit|shellcode|overflow|rop |gadget|payload", msg_lower):
        return "EXPLOIT_ATTEMPT", "CRITICAL"

    return "UNKNOWN_ACTIVITY", "LOW"

# ================= VALIDATE IP =================
def is_valid_ip(ip: str) -> bool:
    """Vérifie si c'est une IPv4 valide."""
    if not ip:
        return False
    pattern = r"^\d{1,3}(\.\d{1,3}){3}$"
    if not re.match(pattern, ip):
        return False
    return all(0 <= int(p) <= 255 for p in ip.split("."))

def is_valid_hostname(host: str) -> bool:
    """Accepte les noms de domaine."""
    if not host:
        return False
    return bool(re.match(r'^[a-zA-Z0-9._\-]{3,100}$', host))

def resolve_ip(raw_ip: str) -> str:
    """Résout et valide une adresse IP."""
    if is_valid_ip(raw_ip):
        return raw_ip
    if is_valid_hostname(raw_ip):
        return raw_ip
    return "unknown"


def add_log(type_, ip, msg, verified=True):
    """
    Ajoute un log dans la base de données.
    
    Args:
        type_: Type d'attaque/action
        ip: Adresse IP source
        msg: Message descriptif
        verified: Indicateur si le log est authentifié (HMAC valide)
    """
    attack_type, severity = classify_attack(type_, msg)

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    time_now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    c.execute("""
        INSERT INTO logs (time, type, ip, msg, severity, verified)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (time_now, attack_type, ip, msg, severity, 1 if verified else 0))

    conn.commit()
    conn.close()

    log_entry = {
        "time":     time_now,
        "type":     attack_type,
        "ip":       ip,
        "msg":      msg,
        "severity": severity,
        "verified": verified
    }

    # Émettre via WebSocket
    socketio.emit("new_log", log_entry)
    return log_entry

# ================= HOME =================
@app.route("/")
def home():
    return send_from_directory(".", "dashboard.html")

# ================= RECEIVE FROM ESP32 (SECURED) =================
@app.route("/log", methods=["POST", "OPTIONS"])
def log():
    """
    Endpoint sécurisé pour recevoir les logs de l'ESP32.
    Vérifie: HMAC, Timestamp, Nonce (anti-rejeu).
    """
    # Handle CORS preflight
    if request.method == "OPTIONS":
        response = jsonify({"status": "ok"})
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add("Access-Control-Allow-Headers", "Content-Type")
        response.headers.add("Access-Control-Allow-Methods", "POST")
        return response
    
    try:
        # Récupérer les données JSON
        data = request.get_json(force=True, silent=True)
        
        if not data:
            return jsonify({"status": "error", "msg": "Invalid JSON"}), 400
        
        # ────────────────────────────────────────────────────────
        # 🔐 ÉTAPE 1: VÉRIFIER LA SIGNATURE HMAC
        # ────────────────────────────────────────────────────────
        signature = data.get("hmac", "")
        if not signature:
            print("❌ HMAC missing")
            return jsonify({"status": "error", "msg": "HMAC signature required"}), 401
        
        if not verify_hmac_signature(data, signature):
            print("❌ HMAC INVALID")
            add_log("SECURITY_ALERT", request.remote_addr, 
                   "Invalid HMAC signature - possible tampering", verified=False)
            return jsonify({"status": "error", "msg": "Invalid HMAC signature"}), 401
        
        
        timestamp = data.get("timestamp", 0)
        if not verify_timestamp(timestamp):
            print(f"❌ Timestamp rejected: {timestamp}")
            add_log("SECURITY_ALERT", request.remote_addr, 
                   f"Timestamp out of window: {timestamp}", verified=False)
            return jsonify({"status": "error", "msg": "Timestamp out of acceptable window"}), 401
        
        
        nonce = data.get("nonce", "")
        raw_ip = data.get("ip", request.remote_addr)
        ip = resolve_ip(raw_ip)
        
        if not verify_nonce(nonce, timestamp, ip):
            add_log("REPLAY_ATTACK", ip, 
                   f"Replay attack detected - nonce: {nonce}", verified=False)
            return jsonify({"status": "error", "msg": "Replay attack detected"}), 401
        
        
        type_ = data.get("type", "unknown").strip()
        msg   = data.get("msg",  "").strip()
        
        # Ajouter le log (verified=True)
        add_log(type_, ip, msg, verified=True)
        
        print(f"✅ Verified log: {type_} from {ip}")
        
        # Nettoyer périodiquement les nonces
        if len(used_nonces) > 1000:
            cleanup_old_nonces()
        
        return jsonify({"status": "ok", "message": "Log verified and stored"}), 200

    except Exception as e:
        print(f"❌ Error processing log: {str(e)}")
        return jsonify({"status": "error", "msg": str(e)}), 500


@app.route("/logs")
def logs():
    """Récupère les derniers logs."""
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("""
        SELECT type, ip, msg, time, severity, verified
        FROM logs
        ORDER BY id DESC
        LIMIT 100
    """)
    rows = c.fetchall()
    conn.close()

    response = jsonify([
        {
            "type":     r[0],
            "ip":       r[1],
            "msg":      r[2],
            "time":     r[3],
            "severity": r[4],
            "verified": bool(r[5])
        }
        for r in rows
    ])
    response.headers.add("Access-Control-Allow-Origin", "*")
    return response


@app.route("/stats")
def stats():
    """Statistiques des attaques."""
    conn = sqlite3.connect(DB)
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM logs WHERE verified = 1")
    total = c.fetchone()[0]
    
    c.execute("SELECT COUNT(*) FROM logs WHERE verified = 0")
    unverified = c.fetchone()[0]

    c.execute("SELECT severity, COUNT(*) FROM logs WHERE verified = 1 GROUP BY severity")
    severity = dict(c.fetchall())

    c.execute("""
        SELECT type, COUNT(*)
        FROM logs
        WHERE verified = 1
        GROUP BY type
        ORDER BY COUNT(*) DESC
    """)
    top_types = dict(c.fetchall())

    c.execute("""
        SELECT ip, COUNT(*)
        FROM logs
        WHERE ip != 'unknown'
          AND ip != '192.168.25.217'
          AND verified = 1
        GROUP BY ip
        ORDER BY COUNT(*) DESC
        LIMIT 10
    """)
    top_ips = dict(c.fetchall())

    conn.close()

    response = jsonify({
        "total_attacks": total,
        "unverified_logs": unverified,
        "severity":      severity,
        "top_types":     top_types,
        "top_ips":       top_ips,
        "status":        "ACTIVE"
    })
    response.headers.add("Access-Control-Allow-Origin", "*")
    return response

@app.route("/clear", methods=["POST", "OPTIONS"])
def clear():
    """Vider la base de données."""
    if request.method == "OPTIONS":
        response = jsonify({"status": "ok"})
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add("Access-Control-Allow-Headers", "Content-Type")
        response.headers.add("Access-Control-Allow-Methods", "POST")
        return response
    
    try:
        conn = sqlite3.connect(DB)
        c = conn.cursor()
        c.execute("DELETE FROM logs")
        c.execute("DELETE FROM nonces")
        conn.commit()
        conn.close()
        
        # Nettoyer la mémoire
        global used_nonces
        used_nonces = {}
        
        response = jsonify({"status": "ok", "msg": "DB cleared"})
        response.headers.add("Access-Control-Allow-Origin", "*")
        return response
    except Exception as e:
        response = jsonify({"status": "error", "msg": str(e)})
        response.headers.add("Access-Control-Allow-Origin", "*")
        return response, 500


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    response = jsonify({
        "status": "healthy",
        "timestamp": datetime.datetime.now().isoformat(),
        "security": "HMAC-SHA256 enabled",
        "anti_replay": "Active"
    })
    response.headers.add("Access-Control-Allow-Origin", "*")
    return response


def scheduled_cleanup():
    """Tâche périodique de nettoyage des nonces."""
    import threading
    cleanup_old_nonces()
    # Relancer dans 10 minutes
    threading.Timer(NONCE_CLEANUP_INTERVAL, scheduled_cleanup).start()


if __name__ == "__main__":
    print("🔥 SOC Honeypot SECURED running → http://0.0.0.0:5000")
    print("🔐 Security features:")
    print("   - HMAC-SHA256 authentication")
    print("   - Timestamp validation (±5 min)")
    print("   - Anti-replay protection (nonce)")
    print("📡 Waiting for ESP32 logs...")
    print("🌐 Dashboard available at http://localhost:5000")
    
    # Démarrer le nettoyage périodique
    scheduled_cleanup()
    
socketio.run(app, host="0.0.0.0", port=5000, debug=False)