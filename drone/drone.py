import socket
import time
import hmac
import hashlib
import requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# --- CONFIGURATION ---
GATEWAY_IP = "172.20.0.10"  # The Docker network IP of the Gateway
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
NODE_ID = "FANET-UAV-001"

# Simulate TPM 2.0 Key generation in software for the prototype
print(f"[*] Initializing Node: {NODE_ID}")
print("[*] Simulating TPM 2.0 Key Generation (RSA-2048)...")
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key_pem = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode()

def send_spa_packet():
    # 1. Generate Timestamp
    timestamp = str(time.time())
    
    # 2. Create HMAC Signature
    message = f"{NODE_ID}:{timestamp}".encode()
    signature = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
    
    # 3. Assemble Payload
    spa_payload = f"{NODE_ID}:{timestamp}:{signature}".encode()
    
    print(f"\n[*] Sending SPA Packet (HMAC-SHA256) to UDP {GATEWAY_IP}:{SPA_PORT}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    sock.close()

def authenticate_with_gateway():
    base_url = f"http://{GATEWAY_IP}:{APP_PORT}"
    
    # Step 1: Request Challenge
    print(f"\n[*] Requesting Challenge from Zero-Trust Gateway ({base_url})...")
    try:
        resp = requests.post(f"{base_url}/challenge", json={"node_id": NODE_ID}, timeout=3)
        resp.raise_for_status()
        challenge_hex = resp.json()["challenge"]
        print(f"[+] Received Challenge Nonce: {challenge_hex[:16]}...")
    except requests.exceptions.RequestException as e:
        print("\n[-] Connection failed. The port is likely closed or the SPA packet was rejected!")
        return

    # Step 2: Sign Challenge (Simulating hardware TPM RSASSA-PKCS1v15)
    print("[*] Signing challenge with 'TPM' private key...")
    signature = private_key.sign(
        bytes.fromhex(challenge_hex),
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    # Step 3: Send Proof
    print("[*] Submitting cryptographic proof to Policy Engine...")
    payload = {
        "node_id": NODE_ID,
        "signature": signature.hex(),
        "public_key": public_key_pem
    }
    
    try:
        auth_resp = requests.post(f"{base_url}/authenticate", json=payload)
        print("\n" + "="*40)
        print(" ZERO TRUST ADJUDICATOR RESULT ")
        print("="*40)
        
        result_data = auth_resp.json()
        print(f" Trust Score:  {result_data.get('trust_score')}")
        print(f" TPM Verified: {result_data.get('tpm_verified')}")
        print(f" Decision:     {result_data.get('decision')}")
        print("="*40)
    except Exception as e:
         print(f"[-] Error during authentication phase: {e}")

if __name__ == '__main__':
    send_spa_packet()
    
    # Crucial: Give the Gateway container a brief moment to apply the iptables rule
    print("[*] Waiting 1.5 seconds for network firewall state to update...")
    time.sleep(1.5) 
    
    authenticate_with_gateway()