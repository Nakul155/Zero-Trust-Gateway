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

# --- CONFIGURATION ---
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
SPA_WINDOW = 30 

app = Flask(__name__)

# State management
authorized_ips = {}
active_sessions = {}  # Now stores the Challenge AND Gateway's DH Private Key

# --- FIREWALL MANAGEMENT ---
def setup_firewall():
    print("[*] Setting up firewall rules... dropping all TCP traffic to port 5000.")
    subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"], stderr=subprocess.DEVNULL)
    subprocess.run(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"])

def open_port_temporarily(ip):
    print(f"\n[+] SPA Validated! Opening port {APP_PORT} for {ip} for {SPA_WINDOW}s")
    subprocess.run(["iptables", "-I", "INPUT", "1", "-p", "tcp", "-s", ip, "--dport", str(APP_PORT), "-j", "ACCEPT"])
    authorized_ips[ip] = time.time() + SPA_WINDOW
    
    def close_port():
        time.sleep(SPA_WINDOW)
        print(f"\n[-] SPA Window expired. Closing port {APP_PORT} for {ip}")
        subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "-s", ip, "--dport", str(APP_PORT), "-j", "ACCEPT"])
        if ip in authorized_ips: del authorized_ips[ip]
            
    threading.Thread(target=close_port).start()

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
            if len(parts) != 3: continue
            node_id, timestamp, signature = parts
            
            message = f"{node_id}:{timestamp}".encode()
            expected_hmac = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
            
            if abs(time.time() - float(timestamp)) > 5: continue
                
            if hmac.compare_digest(expected_hmac, signature) and ip not in authorized_ips:
                open_port_temporarily(ip)
        except Exception as e: pass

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
        "dh_priv": gw_dh_priv
    }
    
    return jsonify({"challenge": challenge, "gateway_dh_pub": gw_dh_pub_pem})

@app.route('/authenticate', methods=['POST'])
def authenticate():
    data = request.json
    node_id = data.get('node_id')
    signature_hex = data.get('signature')
    public_key_pem = data.get('public_key').encode()
    drone_dh_pub_pem = data.get('drone_dh_pub').encode()
    
    session = active_sessions.get(node_id)
    if not session:
        return jsonify({"decision": "DENY", "reason": "No active session"}), 403
        
    try:
        # 1. Verify the TPM Hardware Signature
        # Note: We verify that the drone signed BOTH the challenge AND its own DH key!
        # This prevents Man-in-the-Middle attackers from replacing the DH key.
        public_key = serialization.load_pem_public_key(public_key_pem)
        signature = bytes.fromhex(signature_hex)
        
        message_to_verify = bytes.fromhex(session["challenge"]) + drone_dh_pub_pem
        
        public_key.verify(
            signature,
            message_to_verify,
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        tpm_verified = True
        
        # 2. Compute the Diffie-Hellman Shared Secret
        drone_dh_pub = serialization.load_pem_public_key(drone_dh_pub_pem)
        shared_secret = session["dh_priv"].exchange(ec.ECDH(), drone_dh_pub)
        
        # 3. Derive the Final AES-256 Session Key using HKDF
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=bytes.fromhex(session["challenge"]),
            info=b"fanet-session-key"
        ).derive(shared_secret)
        
        print(f"\n[🔐] ECDHE Key Exchange Successful!")
        print(f"[🔐] Derived AES-256 Session Key: {session_key.hex()[:16]}... (Hidden)")

    except Exception as e:
        print(f"[-] TPM Verification failed: {e}")
        tpm_verified = False

    # Trust Score Logic
    trust_score = 0
    if tpm_verified: trust_score += 35
    if request.remote_addr in authorized_ips: trust_score += 20
    trust_score += 15 
    
    decision = "ALLOW" if trust_score >= 70 else "DENY"
    
    if node_id in active_sessions: del active_sessions[node_id] 
    
    return jsonify({
        "trust_score": trust_score,
        "tpm_verified": tpm_verified,
        "decision": decision
    })

if __name__ == '__main__':
    setup_firewall()
    threading.Thread(target=spa_listener, daemon=True).start()
    app.run(host='0.0.0.0', port=APP_PORT, debug=False)