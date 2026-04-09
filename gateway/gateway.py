import socket
import threading
import subprocess
import time
import hmac
import hashlib
import os
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- CONFIGURATION ---
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
SPA_WINDOW = 30
DATA_TRANSFER_WINDOW = 300 

app = Flask(__name__)

# State management
authorized_ips = {}
active_sessions = {}  # Stores the Challenge AND Gateway's DH Private Key

# Stores derived session keys for authenticated nodes
active_session_keys = {}  # node_id -> session_key bytes

# Track seen SPA timestamps to detect replays
seen_spa_tokens = {}  # token -> first_seen_time
SPA_TOKEN_EXPIRY = 60  # seconds to keep tokens in memory

# Track re-auth attempts per node
reauth_counts = {}  # node_id -> {"count": int, "last_seen": float}
MAX_REAUTH_BEFORE_FLAG = 3
MAX_REAUTH_BEFORE_BLOCK = 5

# Pre-approved device registry — in production this would be a database or HSM-backed store
DEVICE_REGISTRY = {
    "FANET-UAV-001": {"role": "scout", "clearance": "level-1", 
                        "public_key": """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArb+d0RQ5/FVNWflYXSNO
efpiwoV0RlGvQBvFPQbWxsdQlDEd1yy1rG/USPosJImP2MtL7vI9bHOHC7cd5yHV
EsqOSNZOgZlR29LAiRgu3IQbnwgEINez8JBAlP5szRIr5cnwkVoZwbZCLDEeAqRF
oagDVqrUehK2NNZaXcyhBzqts76qpKy5C4jdc3tuIvsBrayx4Kmqk6VCHfz0nY5Y
TJMRaDPPw+YsYMenNnz5Icr844y6L294Tm0CBmNNJWA0GoqRRlPuHaj5IwONdURY
JwPdr6pyRWw2bhaYIYxrV9+PcBSNzjHrXP9iXWL6Bth6TzANlOhpvQ4odMmrnfSt
fwIDAQAB
-----END PUBLIC KEY-----"""},
    "FANET-UAV-002": {"role": "relay",  "clearance": "level-1"},
}

# --- FIREWALL MANAGEMENT ---
def setup_firewall():
    print("[*] Setting up firewall rules... dropping all TCP traffic to port 5000.")
    subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"], stderr=subprocess.DEVNULL)
    subprocess.run(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"])

def block_ip(ip):
    print(f"\n[!] Blocking IP {ip} permanently due to failed TPM attestation.")
    subprocess.run(["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"])

def open_port_temporarily(ip):
    print(f"\n[+] SPA Validated! Opening port {APP_PORT} for {ip} for {SPA_WINDOW}s")
    subprocess.run(["iptables", "-I", "INPUT", "1", "-p", "tcp", "-s", ip,
                    "--dport", str(APP_PORT), "-j", "ACCEPT"])
    authorized_ips[ip] = {"expires": time.time() + SPA_WINDOW, "spa_replay": False, "authenticated": False}

    def close_port():
        time.sleep(SPA_WINDOW)
        ip_state = authorized_ips.get(ip, {})

        # If authenticated, the extended window thread will handle closing
        if ip_state.get("authenticated"):
            print(f"\n[*] SPA window expired for {ip} but session is authenticated — skipping close.")
            return

        # Not authenticated in time — close normally
        print(f"\n[-] SPA Window expired. Closing port {APP_PORT} for {ip}")
        subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "-s", ip,
                        "--dport", str(APP_PORT), "-j", "ACCEPT"])
        if ip in authorized_ips:
            del authorized_ips[ip]

    threading.Thread(target=close_port).start()

def extend_port_for_session(ip):
    print(f"\n[+] Authentication successful — extending port for {ip} to {DATA_TRANSFER_WINDOW}s")
    if ip in authorized_ips:
        authorized_ips[ip]["expires"] = time.time() + DATA_TRANSFER_WINDOW
        authorized_ips[ip]["authenticated"] = True  # signals SPA thread to stand down

    def close_port():
        time.sleep(DATA_TRANSFER_WINDOW)
        # Check expiry in case another auth extended it again
        ip_state = authorized_ips.get(ip)
        if ip_state and time.time() >= ip_state["expires"]:
            print(f"\n[-] Data transfer window expired. Closing port {APP_PORT} for {ip}")
            subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "-s", ip,
                            "--dport", str(APP_PORT), "-j", "ACCEPT"])
            if ip in authorized_ips:
                del authorized_ips[ip]
        else:
            print(f"\n[*] Port close skipped for {ip} — window was extended.")

    threading.Thread(target=close_port).start()

# Cleanup thread to remove expired sessions that never authenticated
def cleanup_expired_sessions():
    while True:
        time.sleep(10)
        now = time.time()
        expired = [
            node_id for node_id, session in active_sessions.items()
            if now > session.get("expires", 0)
        ]
        for node_id in expired:
            print(f"[!] Session expired for {node_id} — never authenticated, cleaning up.")
            del active_sessions[node_id]
        
        REAUTH_RESET_AFTER = 600  # 10 minutes of inactivity resets count
        stale_reauth = [
            node_id for node_id, entry in reauth_counts.items()
            if node_id not in active_sessions
            and time.time() - entry.get("last_seen", 0) > REAUTH_RESET_AFTER
        ]
        for node_id in stale_reauth:
            print(f"[*] Clearing reauth count for inactive node {node_id} after inactivity.")
            del reauth_counts[node_id]

# --- SPA LISTENER (UDP) ---
def spa_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SPA_PORT))
    print(f"[*] SPA Listener active on UDP {SPA_PORT}.")
    
    while True:
        data, addr = sock.recvfrom(1024)
        ip = addr[0]
        try:
            parts = data.decode().split(":")
            if len(parts) != 3:
                continue
            node_id, timestamp, signature = parts
            
            message = f"{node_id}:{timestamp}".encode()
            expected_hmac = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
            
            if abs(time.time() - float(timestamp)) > 5:
                print(f"[!] SPA packet expired from {ip}, ignoring.")
                continue

            if not hmac.compare_digest(expected_hmac, signature):
                print(f"[!] SPA HMAC invalid from {ip}, ignoring.")
                continue

            token = f"{node_id}:{timestamp}"

            # Clean up expired tokens first
            expired = [t for t, ts in seen_spa_tokens.items()
                if time.time() - ts > SPA_TOKEN_EXPIRY]
            for t in expired:
                del seen_spa_tokens[t]

            if token in seen_spa_tokens:
                print(f"[!] REPLAY DETECTED — SPA token already used by {node_id} from {ip}")
                # Open the port but flag the replay — let trust score penalize it
                open_port_temporarily(ip)
                authorized_ips[ip]["spa_replay"] = True
                continue

            # Fresh valid token — mark it and open port normally
            seen_spa_tokens[token] = time.time()

            if ip not in authorized_ips:
                open_port_temporarily(ip)

        except Exception as e:
            print(f"[!] SPA listener error: {e}")

# --- ZERO-TRUST / ECDHE ENDPOINTS ---
@app.route('/challenge', methods=['POST'])
def get_challenge():
    node_id = request.json.get('node_id')
    
    # 1. Generate Nonce
    challenge = os.urandom(32).hex()
    
    # 2. Generate Ephemeral ECDH Key Pair for the Gateway
    gw_dh_priv = ec.generate_private_key(ec.SECP256R1())
    gw_dh_pub_pem = gw_dh_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    
    # Store private state
    active_sessions[node_id] = {
        "challenge": challenge,
        "dh_priv": gw_dh_priv,
        "expires": time.time() + 30  # Challenge valid for 30 seconds
    }
    
    return jsonify({"challenge": challenge, "gateway_dh_pub": gw_dh_pub_pem})

@app.route('/authenticate', methods=['POST'])
def authenticate():
    try:
        data = request.json
        if not data:
            return jsonify({"decision": "DENY", "reason": "Empty request body"}), 400

        node_id = data.get('node_id')
        signature_hex = data.get('signature')
        drone_dh_pub_pem = data.get('drone_dh_pub')

        if not all([node_id, signature_hex, drone_dh_pub_pem]):
            return jsonify({"decision": "DENY", "reason": "Missing required fields"}), 400

        drone_dh_pub_pem = drone_dh_pub_pem.encode()

        session = active_sessions.get(node_id)
        if not session:
            return jsonify({"decision": "DENY", "reason": "No active session"}), 403
        
        if time.time() > session.get("expires", 0):
            del active_sessions[node_id]
            return jsonify({"decision": "DENY", "reason": "Session expired"}), 403

        # --- STEP 1: TPM SIGNATURE VERIFICATION ONLY (no key derivation yet) ---
        try:
            # Reject unknown nodes immediately — no pinned key means no trust
            device = DEVICE_REGISTRY.get(node_id)
            if not device or "public_key" not in device:
                print(f"[-] Unknown node {node_id} — no pinned key in registry")
                block_ip(request.remote_addr)
                if node_id in active_sessions:
                    del active_sessions[node_id]
                return jsonify({
                    "trust_score": 0,
                    "tpm_verified": False,
                    "decision": "DENY",
                    "action": "IP_BLOCKED",
                    "reasons": ["Unknown node — no pinned public key in registry"]
                }), 403

            # Verify against PINNED key — not whatever the client sent
            pinned_key = serialization.load_pem_public_key(
                device["public_key"].strip().encode()
            )
            signature = bytes.fromhex(signature_hex)
            message_to_verify = bytes.fromhex(session["challenge"]) + drone_dh_pub_pem

            pinned_key.verify(
                signature,
                message_to_verify,
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            tpm_verified = True
            print(f"[+] TPM signature verified against pinned key for {node_id}")

        except Exception as e:
            print(f"[-] TPM Verification failed: {e}")
            tpm_verified = False

        # --- STEP 2: HARD BLOCK IF TPM FAILED (before any crypto work) ---
        if not tpm_verified:
            block_ip(request.remote_addr)
            if node_id in active_sessions:
                del active_sessions[node_id]
            return jsonify({
                "trust_score": 0,
                "tpm_verified": False,
                "decision": "DENY",
                "action": "IP_BLOCKED",
                "reasons": ["TPM hardware attestation failed — IP blocked"]
            }), 403

        # --- STEP 3: TRUST SCORE (still no key derivation) ---
        trust_score = 40
        reasons = ["TPM hardware attestation passed (+40)"]

        if node_id in DEVICE_REGISTRY:
            trust_score += 20
            reasons.append(f"Known node in registry: role={DEVICE_REGISTRY[node_id]['role']} (+20)")
        else:
            reasons.append("Node NOT in registry (+0)")

        ip_state = authorized_ips.get(request.remote_addr, {})
        if isinstance(ip_state, dict) and not ip_state.get("spa_replay", True):
            trust_score += 20
            reasons.append("No SPA replay detected (+20)")
        else:
            reasons.append("SPA replay flagged — token reuse detected (+0)")
            print(f"[!] WARNING: Possible replay attack from {request.remote_addr}")

        entry = reauth_counts.get(node_id, {"count": 0, "last_seen": 0})
        entry["count"] += 1
        entry["last_seen"] = time.time()
        reauth_counts[node_id] = entry
        count = entry["count"]

        if count <= MAX_REAUTH_BEFORE_FLAG:
            trust_score += 20
            reasons.append(f"Re-auth count normal: {count}/{MAX_REAUTH_BEFORE_FLAG} (+20)")
        elif count >= MAX_REAUTH_BEFORE_BLOCK:
            trust_score -= 80
            reasons.append(f"Re-auth count elevated: {count}/{MAX_REAUTH_BEFORE_BLOCK} (-80)")
        else:
            reasons.append(f"Excessive re-auth attempts: {count} — node flagged (+0)")
            print(f"[!] WARNING: {node_id} has authenticated {count} times, possible attack")

        # --- STEP 4: DECIDE BEFORE TOUCHING ECDHE ---
        if trust_score > 80:
            decision = "ALLOW"
            action = "ACCESS_GRANTED"
        elif trust_score >= 60:
            decision = "CHALLENGE"
            action = "REINITIATE_SPA"
            reasons.append("Score insufficient — SPA re-authentication required")
        else:
            decision = "DENY"
            action = "IP_BLOCKED"
            block_ip(request.remote_addr)

        print(f"\n[*] Trust Adjudication Breakdown:")
        for r in reasons:
            print(f"    {r}")
        print(f"[*] Decision: {decision} — Action: {action}")

        # --- STEP 5: ONLY DERIVE SESSION KEY IF ACTUALLY ALLOWED ---
        if decision == "ALLOW":
            try:
                drone_dh_pub = serialization.load_pem_public_key(drone_dh_pub_pem)
                shared_secret = session["dh_priv"].exchange(ec.ECDH(), drone_dh_pub)
                session_key = HKDF(
                    algorithm=hashes.SHA256(),
                    length=32,
                    salt=bytes.fromhex(session["challenge"]),
                    info=b"fanet-session-key"
                ).derive(shared_secret)

                active_session_keys[node_id] = session_key

                extend_port_for_session(request.remote_addr)
                print(f"\n[🔐] ECDHE Key Exchange Successful!")
                print(f"[🔐] Derived AES-256 Session Key: {session_key.hex()[:16]}... (Hidden)")
            except Exception as e:
                # Key derivation failed after ALLOW — rare but handle it
                print(f"[!] ECDHE key derivation failed: {e}")
                if node_id in active_sessions:
                    del active_sessions[node_id]
                return jsonify({
                    "decision": "DENY",
                    "reason": "Session key derivation failed"
                }), 500

        if node_id in active_sessions:
            del active_sessions[node_id]

        return jsonify({
            "trust_score": trust_score,
            "tpm_verified": tpm_verified,
            "decision": decision,
            "action": action,
            "reasons": reasons
        })

    except Exception as e:
        print(f"[!] Unhandled error in /authenticate: {e}")
        return jsonify({"decision": "DENY", "reason": f"Internal server error: {str(e)}"}), 500

@app.route('/telemetry', methods=['POST'])
def telemetry():
    try:
        data = request.json
        if not data:
            return jsonify({"status": "error", "reason": "Empty body"}), 400

        node_id = data.get('node_id')
        nonce_hex = data.get('nonce')
        ciphertext_hex = data.get('ciphertext')

        if not all([node_id, nonce_hex, ciphertext_hex]):
            return jsonify({"status": "error", "reason": "Missing fields"}), 400

        session_key = active_session_keys.get(node_id)
        if not session_key:
            return jsonify({"status": "error", "reason": "No active session key — re-authenticate"}), 403

        # Decrypt using AES-256-GCM
        aesgcm = AESGCM(session_key)
        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)

        plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        telemetry_data = plaintext.decode()

        print(f"\n[📡] Telemetry received from {node_id}:")
        print(f"     {telemetry_data}")

        # Send an encrypted ACK back
        ack_nonce = os.urandom(12)
        ack_message = f"ACK:{node_id}:telemetry_received".encode()
        ack_ciphertext = aesgcm.encrypt(ack_nonce, ack_message, None)

        return jsonify({
            "status": "ok",
            "ack_nonce": ack_nonce.hex(),
            "ack_ciphertext": ack_ciphertext.hex()
        })

    except Exception as e:
        print(f"[!] Telemetry decryption failed: {e}")
        return jsonify({"status": "error", "reason": "Decryption failed — invalid key or tampered data"}), 403

if __name__ == '__main__':
    setup_firewall()
    threading.Thread(target=spa_listener, daemon=True).start()
    threading.Thread(target=cleanup_expired_sessions, daemon=True).start()
    app.run(host='0.0.0.0', port=APP_PORT, debug=False)