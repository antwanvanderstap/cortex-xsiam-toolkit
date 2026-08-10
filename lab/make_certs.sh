#!/usr/bin/env bash
# Generate a lab CA and a server certificate for mock_xsiam.py.
#
#   ./lab/make_certs.sh 192.168.1.50 lab-xsiam.local
#
# Produces, in lab/certs/:
#   ca.pem       — the CA. Point `ca_bundle:` at this in credentials.yaml.
#   server.pem   — server certificate, signed by that CA.
#   server.key   — server private key.
#
# Why a CA rather than one self-signed cert: it lets you rehearse both TLS
# paths for real. `ca_bundle: .../ca.pem` must succeed; removing it must fail
# with the same error a corporate intercepting proxy produces. A bare
# self-signed cert can only ever demonstrate the failure.
set -euo pipefail

HOST="${1:-127.0.0.1}"
DNS_NAME="${2:-lab-xsiam.local}"
OUT="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$OUT"

# SAN must carry the exact host the client connects to. A cert whose SAN does
# not match is the single most common self-inflicted lab TLS failure, and it
# looks identical to interception.
if [[ "$HOST" =~ ^[0-9.]+$ ]]; then
  SAN="IP:${HOST},DNS:${DNS_NAME},DNS:localhost,IP:127.0.0.1"
else
  SAN="DNS:${HOST},DNS:${DNS_NAME},DNS:localhost,IP:127.0.0.1"
fi

echo "→ CA"
openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes \
  -keyout "$OUT/ca.key" -out "$OUT/ca.pem" \
  -subj "/CN=Lab XSIAM CA" 2>/dev/null

echo "→ server key + CSR   (SAN: $SAN)"
openssl req -newkey rsa:2048 -sha256 -nodes \
  -keyout "$OUT/server.key" -out "$OUT/server.csr" \
  -subj "/CN=${DNS_NAME}" 2>/dev/null

echo "→ signing"
openssl x509 -req -in "$OUT/server.csr" -days 825 -sha256 \
  -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" -CAcreateserial \
  -out "$OUT/server.pem" \
  -extfile <(printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" "$SAN") \
  2>/dev/null

rm -f "$OUT/server.csr" "$OUT/ca.srl"
chmod 600 "$OUT"/*.key

echo
echo "done. In ~/.xsoar/credentials.yaml:"
echo
echo "  lab:"
echo "    base_url: \"https://${HOST}:8443\""
echo "    ca_bundle: \"$OUT/ca.pem\""
echo
echo "Serve with:"
echo "  python lab/mock_xsiam.py --cert $OUT/server.pem --key $OUT/server.key"
