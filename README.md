# Hardware-Attested Zero-Trust Gateway

**A Software-Defined Security Perimeter for FANETs (Flying Ad-Hoc Networks)**

This project implements a highly secure, energy-efficient Zero-Trust Architecture designed for UAVs. It combines network-level stealth, hardware-bound cryptographic identity, dynamic policy adjudication, and encrypted telemetry to protect critical infrastructure from unauthorized access and network-level scanning.

## 🛡️ Core Security Architecture

This gateway operates on four distinct security perimeters:

1. **The Invisible Network (SPA):** Utilizing Single Packet Authorization (HMAC-SHA256) and kernel-level `iptables` manipulation, the gateway remains completely invisible to port scanners (`nmap`). The server literally drops all packets until a cryptographically valid "knock" is received via UDP. Replay protection ensures each SPA token can only be used once within a 60-second window.
2. **Hardware Root of Trust (TPM 2.0):** Employs a simulated Infineon SLB9670 TPM chip (`swtpm`). The drone's identity is bound to an RSA-2048 private key locked securely inside the silicon. The private key never enters system RAM. A failed TPM verification results in an immediate hard block — the node's IP is permanently banned via `iptables` with no score calculation attempted.
3. **Perfect Forward Secrecy (ECDHE):** Once hardware identity is verified and the trust score grants access, the node and gateway perform an Elliptic Curve Diffie-Hellman key exchange (signed by the TPM) to derive a secure AES-256-GCM session key. The session key is only derived **after** the trust decision — rejected nodes never trigger any cryptographic work.
4. **Zero-Trust Adjudicator (ZTA):** A centralized policy engine evaluates four independent signals to calculate a dynamic Trust Score before granting application access. The score drives tiered decisions — not a binary allow/deny. Authenticated sessions are granted an extended data transfer window, separate from the initial SPA knock window.
5. **Encrypted Telemetry Channel:** Once a session key is established, all UAV telemetry is encrypted with AES-256-GCM. The gateway decrypts, logs, and acknowledges each payload with an encrypted ACK — proving both sides hold the identical derived key.

---

## 📊 Trust Score Model

TPM verification is the hard prerequisite — failure results in an immediate IP block with no score calculated. If TPM passes, the following four signals contribute to the score:

| Signal | Points | Description |
|---|---|---|
| TPM Hardware Attestation | +40 | RSA-2048 signature verified against challenge + DH public key |
| Known Node in Registry | +20 | `node_id` found in the pre-approved device registry |
| No SPA Replay Detected | +20 | SPA token has not been seen before (replay protection) |
| Normal Re-auth Count | +20 | Node has not exceeded the re-authentication threshold |
| **Maximum** | **100** | |

### Tiered Decisions

| Score | Decision | Action |
|---|---|---|
| > 80 | `ALLOW` | Port extended to 300s data transfer window, session key derived |
| 60–80 | `CHALLENGE` | Node must re-initiate SPA and re-authenticate |
| < 60 | `DENY` | IP permanently blocked via `iptables` |
| 0 (TPM fail) | `DENY` | Immediate hard block, no score calculated |

---

## 📁 Project Structure

```text
zero-trust-capstone/
├── docker-compose.yml       # Defines the isolated 172.20.0.x network
├── README.md
├── gateway/
│   ├── Dockerfile           # Installs iptables, Python, and Flask
│   └── gateway.py           # The Zero-Trust Adjudicator and SPA Listener
└── drone/
    ├── Dockerfile           # Installs swtpm, tpm2-tools, and cryptography
    ├── start_drone.sh       # Provisions the virtual TPM keys on boot
    └── drone.py             # The UAV client script
```

---

## ⚙️ Prerequisites

* **Docker Desktop** (Windows/Mac) or Docker Engine (Linux)
* Docker Compose

*No Python installation is required on the host machine. All dependencies, including the TPM emulator and firewall tools, are entirely containerized.*

---

## 🚀 Quick Start Guide

**1. Build and start the Zero-Trust Network**

Open your terminal in the root project folder and run:
```bash
docker-compose up --build -d
```
*This provisions the virtual network, initializes the TPM hardware simulator, and boots the Gateway in complete lockdown mode.*

**2. Open two terminal windows side-by-side**

* **Terminal 1 (Gateway View):** Watch the real-time gateway logs.
  ```bash
  docker logs -f gateway_node
  ```
* **Terminal 2 (Drone/Attacker View):** Access the drone's isolated environment.
  ```bash
  docker exec -it drone_node bash
  ```

---

## 🎬 Demonstration Walkthrough

Perform these steps inside **Terminal 2** (the Drone container) to observe the full architecture in action.

### Phase 1: The Invisible Perimeter
Attempt to scan the gateway as an unauthorized attacker:
```bash
nmap 172.20.0.10 -p 5000
```
> **Result:** The port state is `filtered`. The gateway is completely invisible.

### Phase 2: Hardware Knock & Full Authentication
Execute the authorized drone sequence:
```bash
python3 drone.py
```
> **Result:**
> 1. The Drone sends the SPA HMAC-SHA256 packet over UDP.
> 2. The Gateway (Terminal 1) validates the token, checks for replays, and dynamically opens the firewall.
> 3. The Drone requests a challenge nonce and the Gateway's ephemeral ECDH public key.
> 4. The Drone generates its own ephemeral ECDH key pair and signs both the challenge and its DH public key using the hardware TPM — preventing MITM key substitution.
> 5. The Gateway verifies the TPM signature, calculates the 4-signal trust score, and issues a decision.
> 6. **Only on ALLOW:** Both nodes independently derive the identical AES-256-GCM session key via ECDHE + HKDF.
> 7. The Drone sends encrypted telemetry. The Gateway decrypts it, logs the plaintext, and returns an encrypted ACK.
> 8. The port window is extended to 300 seconds for the authenticated data transfer session.

### Phase 3: Demonstrate the CHALLENGE Flow
Comment out `send_spa_packet()` in `drone.py`'s `__main__` block and re-run:
```bash
python3 drone.py
```
> **Result:** The trust score drops (no SPA signal), the Gateway issues a `CHALLENGE`, and the drone automatically re-initiates the SPA handshake before retrying authentication.

### Phase 4: Demonstrate a Rogue Node Block
Change `NODE_ID = "FANET-UAV-999"` in `drone.py` and corrupt the signature by modifying one byte, then re-run:
```bash
python3 drone.py
```
> **Result:** TPM verification fails. The Gateway immediately blocks the IP via `iptables` and returns a hard `DENY` with score 0 — no trust calculation is performed.

### Phase 5: The SPA Timeout
After a successful run, wait **30 seconds** without authenticating (or simply don't run `drone.py`):
> **Result:** The Gateway logs that the SPA window has expired and removes the firewall rule. Run the `nmap` scan again to prove the port returns to `filtered`.

---

## 🔒 Security Design Decisions

**Why TPM failure is a hard block, not a score penalty:**
The TPM is the hardware root of trust. A node that cannot prove cryptographic identity bound to physical silicon is either spoofed, compromised, or rogue. No amount of network context should override this — so the gateway skips all score calculation and blocks the IP immediately.

**Why ECDHE is deferred until after the trust decision:**
Elliptic curve operations are computationally expensive. Performing them on every request — including requests that will be denied — opens the gateway to CPU exhaustion attacks. The session key is only derived for nodes that have already earned an ALLOW decision.

**Why the SPA window and session window are separate:**
The SPA window (30s) is a narrow authentication corridor — it exists only to prevent the TCP port from being permanently open after a knock. The session window (300s) is a data transfer lease granted only after full authentication. Conflating them would either lock out slow authenticators or leave the port open too long before credentials are verified.

**Why re-auth count resets after inactivity rather than on success:**
Resetting the counter immediately after each successful authentication would allow an attacker to brute-force in cycles — authenticate, wait for reset, repeat. The 10-minute inactivity window means the counter only clears when the node has genuinely stopped activity, not just between individual auth attempts.

---

## 🛑 Threat Model & Known Limitations

* **DDoS via Compromised SPA Key:** While the TPM protects the RSA identity key, the symmetric SPA key resides in software RAM. If physically extracted from a crashed drone, an attacker could launch a localized UDP flood. *Mitigation: Store the SPA key in TPM NVRAM sealed to PCR states.*
* **No PKI / Certificate Authority:** The drone's RSA public key is submitted alongside the authentication request. In production, this would be replaced with a CA-signed certificate to prevent key substitution by a MITM positioned before the SPA layer.
* **Single Re-auth Recursion:** The CHALLENGE handler in `drone.py` recurses once to retry after re-initiating SPA. In production, this would include a retry cap and exponential backoff.
* **Simulation Environment:** This model uses `swtpm` for software emulation to achieve CI/CD portability. In a physical deployment, this is replaced by an SPI-attached hardware TPM (e.g. Infineon SLB9670).
* **Flask over HTTP:** The `/challenge` and `/authenticate` endpoints operate over plain HTTP within the isolated Docker network. In production, mutual TLS (mTLS) would protect the key exchange messages in transit.
* **Byzantine Faults:** The trust score adjudication is single-node. A distributed deployment using Dynamic Heterogeneous Redundancy (DHR) would require a 2/3 majority across policy engines — if multiple are compromised simultaneously, the trust score could be artificially inflated.

---

## 📚 References

Based on the ITU-T guidelines for FANET security and principles of Dynamic Heterogeneous Redundancy (DHR).