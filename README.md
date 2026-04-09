# Hardware-Attested Zero-Trust Gateway

**A Software-Defined Security Perimeter for FANETs (Flying Ad-Hoc Networks)**

This project implements a highly secure, energy-efficient Zero-Trust Architecture designed for UAVs. It combines network-level stealth, hardware-bound cryptographic identity, dynamic policy adjudication, and encrypted telemetry to protect critical infrastructure from unauthorized access and network-level scanning.

---

## 🛡️ Core Security Architecture

This gateway operates on five distinct security perimeters:

1. **The Invisible Network (SPA):** Utilizing Single Packet Authorization (HMAC-SHA256) and kernel-level `iptables` manipulation, the gateway remains completely invisible to port scanners (`nmap`). All TCP traffic to port 5000 is dropped until a cryptographically valid UDP knock is received. SPA tokens are single-use — replay detection flags reused tokens and penalizes the trust score.

2. **Hardware Root of Trust (TPM 2.0):** Employs a simulated Infineon SLB9670 TPM chip (`swtpm`). The drone's RSA-2048 identity key is generated once and persisted to a Docker volume — surviving container rebuilds, exactly as a real TPM retains keys across reboots. The gateway verifies signatures against a **pinned public key** stored in the device registry — not whatever key the client submits. This closes the PKI substitution attack entirely.

3. **Perfect Forward Secrecy (ECDHE):** Once hardware identity is verified and the trust score grants access, both nodes perform an Elliptic Curve Diffie-Hellman Ephemeral key exchange (signed by the TPM) to derive a secure AES-256-GCM session key. Critically, the session key is only derived **after** the trust decision — rejected nodes trigger zero cryptographic work on the gateway.

4. **Zero-Trust Adjudicator (ZTA):** A centralized policy engine evaluates four independent signals to produce a dynamic trust score. The score drives tiered access decisions — not a binary allow/deny. Authenticated sessions receive an extended data transfer window, separate from the initial SPA knock window. The SPA window thread explicitly hands off to the session window thread on successful authentication, preventing the two from racing.

5. **Encrypted Telemetry Channel:** Once a session key is established, all UAV telemetry is encrypted with AES-256-GCM using a unique 96-bit nonce per message. The gateway decrypts, logs, and returns an encrypted ACK — proving both sides independently derived the identical session key.

---

## 📊 Trust Score Model

TPM verification is the hard prerequisite — failure results in an immediate IP block with no score calculated. If TPM passes, four signals contribute:

| Signal | Points | Description |
|---|---|---|
| TPM Hardware Attestation | +40 | RSA-2048 signature verified against **pinned** registry key |
| Known Node in Registry | +20 | `node_id` found in the pre-approved device registry |
| No SPA Replay Detected | +20 | SPA token has not been seen before in the 60s window |
| Normal Re-auth Count | +20 | Node has not exceeded re-authentication threshold (3) |
| **Maximum** | **100** | |

### Tiered Decisions

| Score | Decision | Action |
|---|---|---|
| ≥ 80 | `ALLOW` | ECDHE performed, session key derived, port extended to 300s |
| 60–79 | `CHALLENGE` | Node must re-initiate SPA and re-authenticate |
| < 60 | `DENY` | IP permanently blocked via `iptables` |
| 0 (TPM fail) | `DENY` | Immediate hard block, no score calculated |

### Re-auth Escalation

| Re-auth Count | Effect |
|---|---|
| 1–3 | Normal — +20 to score |
| 4 | Flagged — +0, warning logged |
| ≥ 5 | Penalized — −80 to score, forces DENY and IP block |
| After 10min inactivity | Count resets automatically |

---

## 📁 Project Structure

```text
zero-trust-capstone/
├── docker-compose.yml       # Defines the isolated 172.20.0.x network + drone_keys volume
├── README.md
├── gateway/
│   ├── Dockerfile           # Installs iptables, Python, Flask
│   └── gateway.py           # Zero-Trust Adjudicator, SPA Listener, Telemetry Endpoint
├── drone/
│   ├── Dockerfile           # Installs swtpm, tpm2-tools, cryptography
│   ├── start_drone.sh       # Provisions the virtual TPM keys on boot
│   └── drone.py             # UAV client — SPA, auth, ECDHE, telemetry
└── attacker/
    ├── Dockerfile           # Installs nmap, Python, requests
    └── attacker.py          # Demonstrates all known attack vectors failing
```

---

## ⚙️ Prerequisites

* **Docker Desktop** (Windows/Mac) or Docker Engine (Linux)
* Docker Compose

*No Python installation is required on the host machine. All dependencies including the TPM emulator, firewall tools, and cryptography libraries are entirely containerized.*

---

## 🚀 Quick Start Guide

**1. Build and start the Zero-Trust Network**
```bash
docker-compose -p zerotrust up --build -d
```
*This provisions the virtual network, initializes the TPM hardware simulator, boots the Gateway in complete lockdown mode, and creates the persistent key volume.*

**2. First run — register the drone's TPM key**

On first boot the drone generates a persistent RSA-2048 key and prints it:
```bash
docker exec -it drone_node python3 drone.py
```
Copy the printed public key into `gateway/gateway.py` under `DEVICE_REGISTRY["FANET-UAV-001"]["public_key"]`, then restart the gateway:
```bash
docker-compose -p zerotrust restart gateway
```
This only needs to be done once — the key persists in the `fanet_drone_keys` volume across all future rebuilds.

**3. Open three terminal windows**

* **Terminal 1 (Gateway):** Watch real-time gateway logs.
  ```bash
  docker logs -f gateway_node
  ```
* **Terminal 2 (Drone):** Access the drone container.
  ```bash
  docker exec -it drone_node bash
  ```
* **Terminal 3 (Attacker):** Access the attacker container.
  ```bash
  docker exec -it attacker_node bash
  ```

---

## 🎬 Demonstration Walkthrough

### Phase 1: The Invisible Perimeter
In **Terminal 2 or 3**, scan the gateway as an unknown attacker:
```bash
nmap 172.20.0.10 -p 5000
```
> **Result:** Port state is `filtered` — the gateway is completely invisible.

### Phase 2: Full Attack Simulation
In **Terminal 3** (attacker container), run the attacker script:
```bash
python3 attacker.py
```
The script walks through each attack vector with a pause between each:

> **Attack 1 — Port Scan:** `nmap` confirms the port is `filtered`.
>
> **Attack 2 — Direct HTTP:** Connection refused — port is closed without a valid SPA knock.
>
> **Attack 3 — Valid SPA + Fake TPM:** Attacker uses the stolen SPA key to open the port, then submits a forged signature. Gateway verifies against the **pinned** registry key — signature mismatch → TPM fails → IP permanently blocked.

### Phase 3: Legitimate Drone Authentication
In **Terminal 2** (drone container):
```bash
python3 drone.py
```
> 1. Drone sends SPA HMAC-SHA256 packet over UDP.
> 2. Gateway validates token, checks for replay, opens port for 30s.
> 3. Drone requests challenge nonce + gateway ECDH public key.
> 4. Drone generates ephemeral ECDH keypair, signs (challenge + DH pub) with TPM key.
> 5. Gateway verifies signature against pinned key, calculates 4-signal trust score.
> 6. Score ≥ 80 → ALLOW → port extended to 300s session window.
> 7. Both nodes independently derive identical AES-256-GCM session key via ECDHE + HKDF.
> 8. Drone sends encrypted telemetry. Gateway decrypts, logs plaintext, returns encrypted ACK.

### Phase 4: CHALLENGE Flow
Comment out `send_spa_packet()` in `drone.py`'s `__main__` block and re-run:
```bash
python3 drone.py
```
> SPA signal missing → score drops → CHALLENGE issued → drone automatically
> re-initiates SPA → re-authenticates → ALLOW.

### Phase 5: SPA Window Timeout
After a successful run, wait **30 seconds** without authenticating:
> Gateway logs SPA window expiry, removes the firewall rule.
> Run `nmap` again — port returns to `filtered`.

---

## 🔑 Key Management

The drone's TPM identity key is persisted in a named Docker volume:

```bash
docker volume inspect fanet_drone_keys  # see where it lives on the host
docker volume rm fanet_drone_keys       # force key regeneration on next run
```

The key is generated once on first run and reused on all subsequent runs — rebuilding the image does **not** regenerate the key as long as the volume exists. This mirrors real TPM behaviour where keys survive firmware updates and OS reinstalls.

---

## 🔒 Security Design Decisions

**Why TPM failure is a hard block, not a score penalty:**
A node that cannot prove cryptographic identity bound to physical silicon is either spoofed, compromised, or rogue. No network context should override this — the gateway skips all score calculation and blocks the IP immediately.

**Why the gateway uses pinned keys instead of submitted keys:**
Accepting the public key from the client payload allows an attacker to submit their own key alongside a valid self-consistent signature — and verification will pass. Pinning keys in the registry means only a node that physically possesses the enrolled TPM private key can ever pass verification.

**Why ECDHE is deferred until after the trust decision:**
Elliptic curve operations are computationally expensive. Performing them on requests that will be denied opens the gateway to CPU exhaustion attacks. The session key is only derived for nodes that have already earned an ALLOW decision.

**Why the SPA window and session window are separate:**
The SPA window (30s) is a narrow authentication corridor. The session window (300s) is a data transfer lease granted only after full authentication. The SPA close thread checks the `authenticated` flag before closing — if auth succeeded, it stands down and lets the session thread manage the port lifecycle.

**Why re-auth count resets after inactivity rather than on success:**
Resetting immediately after each success would allow cyclic brute-forcing. The 10-minute inactivity window means the counter only clears when the node has genuinely gone quiet — not just between individual attempts.

---

## 🛑 Threat Model & Known Limitations

* **Compromised SPA Key:** The SPA key alone provides no meaningful attack surface. Any connection following a valid knock immediately fails TPM verification against the pinned registry key, permanently blocking the attacker's IP. The layered architecture means TPM acts as the backstop for any SPA-layer weakness — a compromised SPA key is operationally useless without the corresponding TPM private key, which never leaves the silicon.

* **Botnet SPA Flood:** A botnet with the stolen SPA key could send valid knocks from unique IPs. Each bot IP is permanently blocked after a single failed TPM verification — the attack is self-defeating and self-limiting. The attacker burns every bot IP in one sweep with nothing to show for it.

* **No mTLS on Auth Endpoints:** The `/challenge` and `/authenticate` endpoints operate over plain HTTP within the isolated Docker network. In production, mutual TLS would protect the key exchange messages in transit.

* **Single Re-auth Recursion:** The CHALLENGE handler in `drone.py` recurses once. The re-auth ceiling of 5 attempts enforced by the trust score provides the hard limit — beyond that the node is blocked regardless.

* **Simulation Environment:** Uses `swtpm` for software emulation to achieve CI/CD portability. In a physical deployment this is replaced by an SPI-attached hardware TPM (e.g. Infineon SLB9670) with the private key stored in protected silicon — never exposed to the OS.

* **Byzantine Faults:** The trust score adjudication is single-node. A distributed deployment using Dynamic Heterogeneous Redundancy (DHR) would require a 2/3 majority across policy engines — if multiple are compromised simultaneously, the trust score could be artificially inflated.

---

## 📚 References

Based on the ITU-T guidelines for FANET security and principles of Dynamic Heterogeneous Redundancy (DHR).