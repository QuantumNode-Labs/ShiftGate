#!/usr/bin/env bash
set -euo pipefail

VAULT_ROOT="/var/lib/shiftgate"
SERVER_DIR="${VAULT_ROOT}/server"
CREDS_DIR="${VAULT_ROOT}/credentials"
OPS_DIR="${VAULT_ROOT}/operators"
RECORDS_DIR="${VAULT_ROOT}/records"
SOCK_DIR="/run/shiftgate"
SOCK_PATH="${SOCK_DIR}/api.sock"
OP_LABEL="${SHIFTGATE_OPERATOR:-admin}"

mkdir -p "${SERVER_DIR}" "${CREDS_DIR}" "${OPS_DIR}" "${RECORDS_DIR}" "${SOCK_DIR}"

if [ ! -f "${SERVER_DIR}/server-kem.csks" ]; then
    echo "=================================================================="
    echo " Initializing new ShiftGate Vault (NIST Category 5 Hybrid)"
    echo "=================================================================="
    shiftgate-keygen init \
        --server-dir "${SERVER_DIR}" \
        --credentials-dir "${CREDS_DIR}" \
        --operators-dir "${OPS_DIR}" \
        --operator "${OP_LABEL}" \
        --socket-path "${SOCK_PATH}"
    echo ""
    echo " Operator Keyfile & Passphrase written to host volume:"
    echo "   ./docker-vault/operators/${OP_LABEL}/shiftgate-${OP_LABEL}.sgk"
    echo "   ./docker-vault/operators/${OP_LABEL}/PASSPHRASE.txt"
    echo " Capability Gateway listening on: http://127.0.0.1:8080"
    echo "=================================================================="
fi

chown -R shiftgate:shiftgate "${SERVER_DIR}" "${CREDS_DIR}" "${RECORDS_DIR}"
chown shiftgate:www-data "${SOCK_DIR}"
chmod 0750 "${SOCK_DIR}"
chmod 0750 "${SERVER_DIR}"
chmod 0640 "${SERVER_DIR}/nginx-shiftgate.conf"
chgrp www-data "${SERVER_DIR}" "${SERVER_DIR}/nginx-shiftgate.conf"

export CREDENTIALS_DIRECTORY="${CREDS_DIR}"
export SG_SOCKET_PATH="${SOCK_PATH}"
export SG_SERVER_DIR="${SERVER_DIR}"
export SG_RECORDS_DIR="${RECORDS_DIR}"

gosu shiftgate /usr/local/bin/shiftgate-daemon &
DAEMON_PID=$!

# Wait for Unix domain socket before starting Nginx
for _ in $(seq 1 30); do
    if [ -S "${SOCK_PATH}" ]; then
        chgrp www-data "${SOCK_PATH}"
        chmod 0660 "${SOCK_PATH}"
        break
    fi
    sleep 0.1
done

nginx -g "daemon off;" &
NGINX_PID=$!

trap 'kill -TERM "${NGINX_PID}" "${DAEMON_PID}" 2>/dev/null || true' INT TERM
wait -n "${DAEMON_PID}" "${NGINX_PID}"

