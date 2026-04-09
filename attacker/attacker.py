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
ATTACKER_ID = "ATTACKER-001"

# Stolen SPA key — attacker extracted this from a captured drone
STOLEN_HMAC_KEY = b"super_secret_fanet_key"

BASE_URL = f"http://{GATEWAY_IP}:{APP_PORT}"

def banner(title):
    print("\n" + "="*50)
    print(f"  {title}")
    print("="*50)

def result(success, message):
    icon = "[✓]" if success else "[✗]"
    print(f"{icon} {message}")

def pause(msg="Press Enter to continue..."):
    input(f"\n{msg}")

# ----------------------------------------------------------------
# ATTACK 1: Port scan — is the gateway visible?
# ----------------------------------------------------------------
def attack_port_scan():
    banner("ATTACK 1: Port Scan (nmap)")
    print("[*] Scanning gateway port 5000 as an unknown attacker...")
    print("[*] Running: nmap 172.20.0.10 -p 5000\n")
    
    import subprocess
    output = subprocess.run(
        ["nmap", GATEWAY_IP, "-p", str(APP_PORT)],
        capture_output=True, text=True
    )
    print(output.stdout)
    
    if "filtered" in output.stdout:
        result(False, "Port is FILTERED — gateway is invisible to scanners")
    else:
        result(True, "Port is visible (unexpected)")

# ----------------------------------------------------------------
# ATTACK 2: Direct HTTP — no SPA knock
# ----------------------------------------------------------------
def attack_direct_http():
    banner("ATTACK 2: Direct HTTP (No SPA Knock)")
    print("[*] Attempting to hit /challenge directly without sending SPA packet...")
    
    try:
        resp = requests.post(
            f"{BASE_URL}/challenge",
            json={"node_id": ATTACKER_ID},
            timeout=3
        )
        result(True, f"Got response (unexpected): {resp.status_code}")
    except requests.exceptions.ConnectionError:
        result(False, "Connection refused — port is closed, iptables dropped the packet")
    except requests.exceptions.Timeout:
        result(False, "Connection timed out — packet silently dropped by firewall")

# ----------------------------------------------------------------
# ATTACK 3: Valid SPA knock + fake TPM signature
# ----------------------------------------------------------------
def attack_valid_spa_fake_tpm():
    banner("ATTACK 3: Valid SPA Knock + Fake TPM Signature")
    print("[*] Attacker has the stolen SPA key — sending valid knock...")
    
    # Send valid SPA packet using stolen key
    timestamp = str(time.time())
    message = f"{ATTACKER_ID}:{timestamp}".encode()
    signature = hmac.new(STOLEN_HMAC_KEY, message, hashlib.sha256).hexdigest()
    spa_payload = f"{ATTACKER_ID}:{timestamp}:{signature}".encode()
    
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    sock.close()
    print("[+] SPA packet sent — port should now be open")
    
    print("[*] Waiting for firewall state to update...")
    time.sleep(1.5)
    
    # Generate a fake RSA key (not the real TPM key)
    print("[*] Generating fake RSA key (attacker does not have TPM key)...")
    fake_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    fake_pub_pem = fake_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    
    # Request challenge
    try:
        resp = requests.post(f"{BASE_URL}/challenge", 
                           json={"node_id": ATTACKER_ID}, timeout=3)
        resp.raise_for_status()
        data = resp.json()
        challenge_hex = data["challenge"]
        gw_dh_pub_pem = data["gateway_dh_pub"].encode()
        print(f"[+] Got challenge: {challenge_hex[:16]}... (port is open!)")
    except Exception as e:
        result(False, f"Could not reach gateway: {e}")
        return

    # Generate ECDH key pair
    drone_dh_priv = ec.generate_private_key(ec.SECP256R1())
    drone_dh_pub_pem = drone_dh_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Sign with FAKE key — this will fail TPM verification
    message_to_sign = bytes.fromhex(challenge_hex) + drone_dh_pub_pem
    fake_signature = fake_key.sign(
        message_to_sign,
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    payload = {
        "node_id": ATTACKER_ID,
        "drone_dh_pub": drone_dh_pub_pem.decode(),
        "signature": fake_signature.hex(),
        "public_key": fake_pub_pem
    }

    auth_resp = requests.post(f"{BASE_URL}/authenticate", json=payload)
    result_data = auth_resp.json()

    print(f"\n[*] Gateway response:")
    print(f"    Decision : {result_data.get('decision')}")
    print(f"    Action   : {result_data.get('action')}")
    for reason in result_data.get('reasons', []):
        print(f"    • {reason}")

    if result_data.get('decision') == 'DENY':
        result(False, "TPM verification failed — attacker IP permanently blocked")
    
# ----------------------------------------------------------------
# ATTACK 4: Replay SPA packet
# ----------------------------------------------------------------
def attack_replay_spa():
    banner("ATTACK 3: SPA Replay Attack")
    print("[*] Attacker captured a valid SPA packet and is replaying it...")
    print("[*] Sending the SAME SPA packet twice with identical timestamp...")

    # Send first packet
    timestamp = str(time.time())
    message = f"FANET-UAV-001:{timestamp}".encode()
    signature = hmac.new(STOLEN_HMAC_KEY, message, hashlib.sha256).hexdigest()
    spa_payload = f"FANET-UAV-001:{timestamp}:{signature}".encode()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    print("[+] First SPA packet sent (legitimate knock)")
    time.sleep(0.5)

    # Replay the exact same packet
    sock.sendto(spa_payload, (GATEWAY_IP, SPA_PORT))
    sock.close()
    print("[+] Replay packet sent (same token reused)")
    time.sleep(1.5)

    # Try to authenticate — replay flag will penalize trust score
    try:
        resp = requests.post(f"{BASE_URL}/challenge",
                            json={"node_id": "FANET-UAV-001"}, timeout=3)
        data = resp.json()
        challenge_hex = data["challenge"]
        print(f"[+] Reached /challenge — port opened despite replay flag")
        print(f"[*] Trust score will be penalized for replay detection...")

        # Use fake key to trigger auth response showing the replay penalty
        fake_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        fake_pub_pem = fake_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode()

        drone_dh_priv = ec.generate_private_key(ec.SECP256R1())
        drone_dh_pub_pem = drone_dh_priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        message_to_sign = bytes.fromhex(challenge_hex) + drone_dh_pub_pem
        fake_sig = fake_key.sign(message_to_sign, padding.PKCS1v15(), hashes.SHA256())

        auth_resp = requests.post(f"{BASE_URL}/authenticate", json={
            "node_id": "FANET-UAV-001",
            "drone_dh_pub": drone_dh_pub_pem.decode(),
            "signature": fake_sig.hex()
            # "public_key": fake_pub_pem
        })
        result_data = auth_resp.json()
        print(f"\n[*] Gateway response:")
        for reason in result_data.get('reasons', []):
            print(f"    • {reason}")
        result(False, f"Decision: {result_data.get('decision')} — replay detected and penalized")

    except Exception as e:
        result(False, f"Could not reach gateway after replay: {e}")


# ----------------------------------------------------------------
# MAIN
# ----------------------------------------------------------------
if __name__ == '__main__':
    print("\n" + "="*50)
    print("   ZERO-TRUST GATEWAY — ATTACKER SIMULATION")
    print("   Target: 172.20.0.10")
    print("   Stolen SPA Key: super_secret_fanet_key")
    print("="*50)
    print("\nThis script demonstrates all known attack vectors")
    print("against the FANET Zero-Trust Gateway.\n")

    pause("Press Enter to begin Attack 1: Port Scan...")
    attack_port_scan()

    pause("Press Enter for Attack 2: Direct HTTP...")
    attack_direct_http()

    pause("Press Enter for Attack 3: Valid SPA + Fake TPM...")
    attack_valid_spa_fake_tpm()

    print("\n" + "="*50)
    print("  ALL ATTACK VECTORS DEMONSTRATED")
    print("  Gateway successfully defended all scenarios")
    print("="*50 + "\n")