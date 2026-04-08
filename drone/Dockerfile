FROM ubuntu:22.04

# Install TPM 2.0 emulator, python, and network testing tools
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y python3 python3-pip swtpm tpm2-tools iproute2 curl nmap dos2unix && rm -rf /var/lib/apt/lists/*
RUN pip3 install cryptography requests

WORKDIR /app
COPY drone.py .
COPY start_drone.sh .

# Fix Windows line endings and make script executable
RUN dos2unix start_drone.sh && chmod +x start_drone.sh

# Run the setup script automatically
CMD ["./start_drone.sh"]