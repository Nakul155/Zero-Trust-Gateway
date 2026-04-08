FROM ubuntu:22.04

# Install python and firewall tools
RUN apt-get update && apt-get install -y python3 python3-pip iptables iproute2 nmap && rm -rf /var/lib/apt/lists/*
RUN pip3 install flask cryptography requests

WORKDIR /app
COPY gateway.py .

# Run the gateway script automatically
CMD ["python3", "-u", "gateway.py"]