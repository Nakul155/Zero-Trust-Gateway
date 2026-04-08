#!/bin/bash
echo "[*] Starting Virtual TPM 2.0 Emulator..."
mkdir -p /tmp/mytpm
swtpm socket --tpmstate dir=/tmp/mytpm --tpm2 --server port=2321 --ctrl type=tcp,port=2322 -d
export TPM2TOOLS_TCTI="swtpm:port=2321"

echo "[*] Provisioning TPM Keys..."
tpm2_createprimary -c primary.ctx
tpm2_create -C primary.ctx -G rsa2048 -u drone.pub -r drone.priv
tpm2_load -C primary.ctx -u drone.pub -r drone.priv -c drone.ctx
tpm2_evictcontrol -C o -c drone.ctx 0x81000001

echo "[*] TPM Ready. Keeping container alive for demonstration..."
tail -f /dev/null