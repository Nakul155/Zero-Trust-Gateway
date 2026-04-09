import socket
import time
import hmac
import hashlib
import requests
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding, ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- CONFIGURATION ---
GATEWAY_IP = "172.20.0.10"  
SPA_PORT = 62201
APP_PORT = 5000
SHARED_HMAC_KEY = b"super_secret_fanet_key"
NODE_ID = "FANET-UAV-001"

KEY_PATH = "/app/keys/tpm_key.pem"

print(f"[*] Initializing Node: {NODE_ID}")

if os.path.exists(KEY_PATH):
    print("[*] Loading existing TPM key from persistent volume...")
    with open(KEY_PATH, "rb") as f:
        tpm_private_key = serialization.load_pem_private_key(f.read(), password=None)
    print("[+] TPM key loaded — identity is consistent across reboots")
else:
    print("[*] No existing key found — generating new TPM RSA-2048 key...")
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    tpm_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(KEY_PATH, "wb") as f:
        f.write(tpm_private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    print("[+] New TPM key generated and saved to persistent volume")

# Derive public key AFTER tpm_private_key is set — works for both branches
tpm_public_key_pem = tpm_private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
).decode()

# Only print on first run when key was just generated
if not os.path.exists(KEY_PATH.replace(".pem", "_registered.flag")):
    print(f"\n[📌] FIRST RUN — Pin this public key in gateway DEVICE_REGISTRY for {NODE_ID}:")
    print(tpm_public_key_pem)
    print("[📌] Then restart the gateway container.\n")
    # Create a flag file so we don't print on subsequent runs
    open(KEY_PATH.replace(".pem", "_registered.flag"), "w").close()

def send_spa_packet():
    timestamp = str(time.time())
    message = f"{NODE_ID}:{timestamp}".encode()
    signature = hmac.new(SHARED_HMAC_KEY, message, hashlib.sha256).hexdigest()
    spa_payload = f"{NODE_ID}:{timestamp}:{signature}".encode()
    
    print(f"\n[*] Sending SPA Packet (HMAC-SHA256) to UDP {GATEWAY_IP}:{SPA_PORT}...")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    sock.close()

def send_telemetry(session_key):
    base_url = f"http://{GATEWAY_IP}:{APP_PORT}"

    # Simulate UAV telemetry payload
    telemetry_payload = (
        f"NODE:{NODE_ID} | "
        f"LAT:19.0760 | LON:72.8777 | "
        f"ALT:120m | SPD:15m/s | "
        f"BATT:87% | STATUS:NOMINAL"
    ).encode()

    # Encrypt with AES-256-GCM
    aesgcm = AESGCM(session_key)
    nonce = os.urandom(12)  # 96-bit nonce, unique per message
    ciphertext = aesgcm.encrypt(nonce, telemetry_payload, None)

    print(f"\n[📡] Sending encrypted telemetry...")
    print(f"     Plaintext : {telemetry_payload.decode()}")
    print(f"     Nonce     : {nonce.hex()[:16]}...")
    print(f"     Ciphertext: {ciphertext.hex()[:32]}...")

    resp = requests.post(f"{base_url}/telemetry", json={
        "node_id": NODE_ID,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex()
    })

    result = resp.json()
    if result.get("status") == "ok":
        # Decrypt the ACK from gateway
        ack_nonce = bytes.fromhex(result["ack_nonce"])
        ack_ciphertext = bytes.fromhex(result["ack_ciphertext"])
        ack_plaintext = aesgcm.decrypt(ack_nonce, ack_ciphertext, None)
        print(f"[✓] Gateway ACK (decrypted): {ack_plaintext.decode()}")
    else:
        print(f"[✗] Telemetry rejected: {result.get('reason')}")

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
    print("[*] Using TPM to sign (Challenge + DH Public Key)...")
    message_to_sign = bytes.fromhex(challenge_hex) + drone_dh_pub_pem
    signature = tpm_private_key.sign(
        message_to_sign,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    # Step 4: Send the Cryptographic Proof to the Zero-Trust Adjudicator
    # NOTE: Session key is NOT derived yet — wait for gateway decision first
    print("\n[*] Submitting Identity and DH Public Key to Policy Engine...")
    payload = {
        "node_id": NODE_ID,
        "drone_dh_pub": drone_dh_pub_pem.decode(),
        "signature": signature.hex()
        # "public_key": tpm_public_key_pem
    }

    auth_resp = requests.post(f"{base_url}/authenticate", json=payload)
    result_data = auth_resp.json()

    print("\n" + "="*40)
    print(" ZERO TRUST ADJUDICATOR RESULT ")
    print("="*40)
    print(f" Trust Score:  {result_data.get('trust_score')}")
    print(f" TPM Verified: {result_data.get('tpm_verified')}")
    print(f" Decision:     {result_data.get('decision')}")
    print(f" Action:       {result_data.get('action')}")
    print("-------- Reasoning --------")
    for reason in result_data.get('reasons', []):
        print(f"  • {reason}")
    print("="*40)

    decision = result_data.get('decision')

    # Step 5: Only derive session key if gateway granted access
    if decision == 'ALLOW':
        print("\n[*] Access granted — deriving session key...")
        gw_dh_pub = serialization.load_pem_public_key(gw_dh_pub_pem)
        shared_secret = drone_dh_priv.exchange(ec.ECDH(), gw_dh_pub)
        session_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=bytes.fromhex(challenge_hex),
            info=b"fanet-session-key"
        ).derive(shared_secret)
        print(f"[🔐] Derived AES-256 Session Key: {session_key.hex()[:16]}... (Hidden)")

        send_telemetry(session_key)

    # Step 6: Handle step-up authentication
    elif decision == 'CHALLENGE':
        print("\n[!] Gateway issued CHALLENGE — re-initiating SPA handshake...")
        time.sleep(1)
        send_spa_packet()
        print("[*] Waiting for firewall state to update...")
        time.sleep(1.5)
        print("[*] Re-attempting authentication after SPA renewal...")
        authenticate_with_gateway()

    elif decision == 'DENY':
        print("\n[✗] Access permanently denied — IP has been blocked by gateway.")

if __name__ == '__main__':
    print(f"[*] TPM Public Key (pin this in gateway registry):")
    print(tpm_public_key_pem)
    send_spa_packet()
    print("[*] Waiting 1.5 seconds for network firewall state to update...")
    time.sleep(1.5) 
    authenticate_with_gateway()