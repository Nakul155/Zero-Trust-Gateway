FROM ubuntu:22.04

RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y \
    python3 python3-pip nmap curl && rm -rf /var/lib/apt/lists/*
RUN pip3 install requests cryptography

WORKDIR /app
COPY attacker.py .

CMD ["tail", "-f", "/dev/null"]