import socket
import threading
import subprocess
import time
import hmac
import hashlib
import os
from flask import Flask, request, jsonify
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization

# --- CONFIGURATION ---
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
SPA_WINDOW = 30 # seconds the port stays open

app = Flask(__name__)

# State management
authorized_ips = {}
active_challenges = {}

# --- FIREWALL MANAGEMENT ---
def setup_firewall():
    print("[*] Setting up firewall rules... dropping all TCP traffic to port 5000.")
    # Flush existing rule if it exists, then append the DROP rule
    subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"], stderr=subprocess.DEVNULL)
    subprocess.run(["iptables", "-A", "INPUT", "-p", "tcp", "--dport", str(APP_PORT), "-j", "DROP"])

def open_port_temporarily(ip):
    print(f"\n[+] SPA Validated! Opening port {APP_PORT} for {ip} for {SPA_WINDOW}s")
    # Insert ACCEPT rule at the top of the chain (overrides the DROP rule)
    subprocess.run(["iptables", "-I", "INPUT", "1", "-p", "tcp", "-s", ip, "--dport", str(APP_PORT), "-j", "ACCEPT"])
    authorized_ips[ip] = time.time() + SPA_WINDOW
    
    # Background thread to close the port after the window expires
    def close_port():
        time.sleep(SPA_WINDOW)
        print(f"\n[-] SPA Window expired. Closing port {APP_PORT} for {ip}")
        subprocess.run(["iptables", "-D", "INPUT", "-p", "tcp", "-s", ip, "--dport", str(APP_PORT), "-j", "ACCEPT"])
        if ip in authorized_ips:
            del authorized_ips[ip]
            
    threading.Thread(target=close_port).start()

# --- SPA LISTENER (UDP) ---
def spa_listener():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", SPA_PORT))
    print(f"[*] SPA Listener active on UDP {SPA_PORT}. Web ports are hidden.")
    
    while True:
        data, addr = sock.recvfrom(1024)
        ip = addr[0]
        try:
            # Expected format: node_id:timestamp:hmac_signature
            parts = data.decode().split(":")
            if len(parts) != 3: continue
            
            node_id, timestamp, signature = parts
            
            # Recreate HMAC to verify authenticity
            message = f"{node_id}:{timestamp}".encode()
            expected_hmac = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
            
            # Check time window (prevent replay attacks - 5 second tolerance)
            if abs(time.time() - float(timestamp)) > 5:
                print(f"[!] Replay attack or stale packet detected from {ip}")
                continue
                
            if hmac.compare_digest(expected_hmac, signature):
                if ip not in authorized_ips:
                    open_port_temporarily(ip)
            else:
                print(f"[!] Invalid HMAC signature from {ip}")
        except Exception as e:
            pass

# --- ZERO-TRUST / TPM AUTH ENDPOINTS ---
@app.route('/challenge', methods=['POST'])
def get_challenge():
    node_id = request.json.get('node_id')
    challenge = os.urandom(32).hex()
    active_challenges[node_id] = challenge
    return jsonify({"challenge": challenge})

@app.route('/authenticate', methods=['POST'])
def authenticate():
    data = request.json
    node_id = data.get('node_id')
    signature_hex = data.get('signature')
    public_key_pem = data.get('public_key').encode()
    
    challenge = active_challenges.get(node_id)
    if not challenge:
        return jsonify({"decision": "DENY", "reason": "No active challenge found"}), 403
        
    try:
        # Verify the RSA Signature
        public_key = serialization.load_pem_public_key(public_key_pem)
        signature = bytes.fromhex(signature_hex)
        
        public_key.verify(
            signature,
            bytes.fromhex(challenge),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        tpm_verified = True
    except Exception as e:
        tpm_verified = False

    # Calculate Trust Score (Mimicking the MAS/DHR Policy Engine)
    trust_score = 0
    if tpm_verified: trust_score += 35
    if request.remote_addr in authorized_ips: trust_score += 20
    trust_score += 15 # Simulated known device registry points
    
    # Adjudicator logic (threshold from your architecture)
    decision = "ALLOW" if trust_score >= 70 else "DENY"
    
    # Clean up the used challenge
    if node_id in active_challenges:
        del active_challenges[node_id] 
    
    return jsonify({
        "trust_score": trust_score,
        "tpm_verified": tpm_verified,
        "decision": decision
    })

if __name__ == '__main__':
    setup_firewall()
    threading.Thread(target=spa_listener, daemon=True).start()
    # Run Flask on all interfaces so the Docker network can route to it
    app.run(host='0.0.0.0', port=APP_PORT, debug=False)