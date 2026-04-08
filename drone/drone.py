import socket
import time
import hmac
import hashlib
import requests
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# --- CONFIGURATION ---
GATEWAY_IP = "172.20.0.10"  
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
NODE_ID = "FANET-UAV-001"

print(f"[*] Initializing Node: {NODE_ID}")
print("[*] Simulating TPM 2.0 Identity Generation (RSA-2048)...")
tpm_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
tpm_public_key_pem = tpm_private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode()

def send_spa_packet():
    timestamp = str(time.time())
    message = f"{NODE_ID}:{timestamp}".encode()
    signature = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
    spa_payload = f"{NODE_ID}:{timestamp}:{signature}".encode()
    
    print(f"\n[*] Sending SPA Packet (HMAC-SHA256) to UDP {GATEWAY_IP}:{SPA_PORT}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    sock.close()

def authenticate_with_gateway():
    base_url = f"http://{GATEWAY_IP}:{APP_PORT}"
    
    # Step 1: Request Challenge and Gateway's DH Public Key
    print(f"\n[*] Requesting Challenge and Gateway ECDH Key...")
    resp = requests.post(f"{base_url}/challenge", json={"node_id": NODE_ID}, timeout=3)
    resp.raise_for_status()
    data = resp.json()
    challenge_hex = data["challenge"]
    gw_dh_pub_pem = data["gateway_dh_pub"].encode()
    print(f"[+] Received Challenge Nonce: {challenge_hex[:16]}...")

    # Step 2: Generate Ephemeral ECDH Key Pair for the Drone
    print("[*] Generating Ephemeral ECDH Key Pair for Session...")
    drone_dh_priv = ec.generate_private_key(ec.SECP256R1())
    drone_dh_pub_pem = drone_dh_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Step 3: Sign BOTH the Challenge AND the Drone's DH Public Key
    # This proves the drone generated this specific DH key and prevents MITM
    print("[*] Using TPM to sign (Challenge + DH Public Key)...")
    message_to_sign = bytes.fromhex(challenge_hex) + drone_dh_pub_pem
    signature = tpm_private_key.sign(
        message_to_sign,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    # Step 4: Compute the Shared Secret and Session Key Locally!
    gw_dh_pub = serialization.load_pem_public_key(gw_dh_pub_pem)
    shared_secret = drone_dh_priv.exchange(ec.ECDH(), gw_dh_pub)
    
    session_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes.fromhex(challenge_hex),
        info=b"fanet-session-key"
    ).derive(shared_secret)

    print(f"[🔐] Derived AES-256 Session Key: {session_key.hex()[:16]}... (Hidden)")
    
    # Step 5: Send the Cryptographic Proof back to the Zero-Trust Adjudicator
    print("\n[*] Submitting Identity and DH Public Key to Policy Engine...")
    payload = {
        "node_id": NODE_ID,
        "drone_dh_pub": drone_dh_pub_pem.decode(),
        "signature": signature.hex(),
        "public_key": tpm_public_key_pem
    }
    
    auth_resp = requests.post(f"{base_url}/authenticate", json=payload)
    result_data = auth_resp.json()
    
    print("\n" + "="*40)
    print(" ZERO TRUST ADJUDICATOR RESULT ")
    print("="*40)
    print(f" Trust Score:  {result_data.get('trust_score')}")
    print(f" TPM Verified: {result_data.get('tpm_verified')}")
    print(f" Decision:     {result_data.get('decision')}")
    print("="*40)

if __name__ == '__main__':
    send_spa_packet()
    print("[*] Waiting 1.5 seconds for network firewall state to update...")
    time.sleep(1.5) 
    authenticate_with_gateway()