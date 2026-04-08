# Hardware-Attested Zero-Trust Gateway

**A Software-Defined Security Perimeter for FANETs (Flying Ad-Hoc Networks)**

This project implements a highly secure, energy-efficient Zero-Trust Architecture designed for UAVs. It combines network-level stealth, hardware-bound cryptographic identity, and dynamic policy adjudication to protect critical infrastructure from unauthorized access and network-level scanning.

## 🛡️ Core Security Architecture

This gateway operates on three distinct security perimeters:

1. **The Invisible Network (SPA):** Utilizing Single Packet Authorization (HMAC-SHA256) and kernel-level `iptables` manipulation, the gateway remains completely invisible to port scanners (`nmap`). The server literally drops all packets until a cryptographically valid "knock" is received via UDP.
2. **Hardware Root of Trust (TPM 2.0):** Employs a simulated Infineon SLB9670 TPM chip (`swtpm`). The drone's identity is bound to an RSA-2048 private key locked securely inside the silicon. The private key never enters system RAM.
3. **Perfect Forward Secrecy (ECDHE):** Once hardware identity is verified, the node and gateway perform an Elliptic Curve Diffie-Hellman key exchange (signed by the TPM) to derive a secure AES-256 session key, protecting data in transit from passive eavesdropping.
4. **Zero-Trust Adjudicator (ZTA):** A centralized policy engine evaluates the hardware signature, network context, and device registry to calculate a dynamic Trust Score before granting application access.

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

## ⚙️ Prerequisites

* **Docker Desktop** (Windows/Mac) or Docker Engine (Linux).
* Docker Compose.

*No Python installation is required on the host machine. All dependencies, including the TPM emulator and firewall tools, are entirely containerized.*

## 🚀 Quick Start Guide

**1. Build and start the Zero-Trust Network**
Open your terminal in the root project folder and run:
```bash
docker-compose up --build -d
```
*This provisions the virtual network, initializes the TPM hardware simulator, and boots the Gateway in complete lockdown mode.*

**2. Open two terminal windows side-by-side**
* **Terminal 1 (Server View):** Watch the real-time gateway logs.
  ```bash
  docker logs -f gateway_node
  ```
* **Terminal 2 (Client/Attacker View):** Access the drone's isolated environment.
  ```bash
  docker exec -it drone_node bash
  ```

## 🎬 Demonstration Walkthrough

Perform these steps inside **Terminal 2** (the Drone container) to observe the architecture in action.

### Phase 1: The Invisible Perimeter
Attempt to scan the gateway as an unauthorized attacker:
```bash
nmap 172.20.0.10 -p 5000
```
> **Result:** The port state is `filtered`. The server is invisible.

### Phase 2: Hardware Knock & Authentication
Execute the authorized drone sequence:
```bash
python3 drone.py
```
> **Result:** > 1. The Drone sends the SPA HMAC packet.
> 2. The Gateway (Terminal 1) validates it and dynamically opens the firewall.
> 3. The Drone requests a challenge, generates an ECDH key, and signs it using the hardware TPM.
> 4. The Gateway adjudicates the request, resulting in an `ALLOW` decision.
> 5. Both nodes independently derive the identical AES-256 Session Key.

### Phase 3: The Timeout
Wait exactly **30 seconds**. 
> **Result:** The Gateway will log that the SPA window has expired and closes the firewall rule. Run the `nmap` scan again to prove the door is locked.

## 🛑 Threat Model & Known Limitations

* **DDoS via Compromised SPA Key:** While the TPM protects the RSA identity key, the symmetric SPA key resides in software RAM. If physically extracted from a crashed drone, an attacker could launch a localized UDP flood. *Mitigation: Store the SPA key in TPM NVRAM sealed to PCR states.*
* **Simulation Environment:** This model uses `swtpm` for software emulation to achieve CI/CD portability. In a physical deployment, this is replaced by an SPI-attached hardware TPM.
* **Byzantine Faults:** The final DHR/MAS database consensus relies on a 2/3 majority. If multiple backend policy engines are compromised simultaneously, the trust score could be artificially inflated.

## 📚 References
Based on the ITU-T guidelines for FANET security and principles of Dynamic Heterogeneous Redundancy (DHR).