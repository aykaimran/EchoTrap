#!/usr/bin/env bash
# =============================================================================
# EchoTrap - PKI generator
# Builds a private Certificate Authority and issues:
#   - server cert (for the secure gateway)   -> signed by our CA, with SANs
#   - client cert (for the hardened app)     -> signed by our CA (mTLS)
#   - rogue  cert (for the evil proxy --tls)  -> self-signed, NOT signed by CA
#
# Run from Git Bash:   bash generate_certs.sh
# Requires: openssl (bundled with Git for Windows).
# =============================================================================
set -euo pipefail

# Git Bash (MSYS) rewrites arguments that look like Unix paths, which corrupts
# OpenSSL's "/C=US/O=..." subject strings. Disable that conversion.
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL="*"

DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR"
cd "$DIR"

DAYS=365
SAN="subjectAltName=DNS:api.echotrap.local,DNS:localhost,IP:127.0.0.1"

# Write extension config to real files. (Windows-native OpenSSL cannot read
# bash process-substitution paths like /dev/fd/63.)
cat > server_ext.cnf <<EOF
$SAN
basicConstraints=CA:FALSE
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
EOF
cat > client_ext.cnf <<EOF
basicConstraints=CA:FALSE
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
EOF
trap 'rm -f server_ext.cnf client_ext.cnf' EXIT

echo "==> 1/4  Creating Certificate Authority (CA)"
openssl req -x509 -newkey rsa:4096 -sha256 -days "$DAYS" -nodes \
  -keyout ca.key -out ca.crt \
  -subj "/C=US/O=EchoTrap Lab/CN=EchoTrap Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

echo "==> 2/4  Issuing SERVER certificate (gateway)"
openssl req -newkey rsa:4096 -nodes -keyout server.key -out server.csr \
  -subj "/C=US/O=EchoTrap Lab/CN=api.echotrap.local"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days "$DAYS" -sha256 -out server.crt \
  -extfile server_ext.cnf

echo "==> 3/4  Issuing CLIENT certificate (mTLS)"
openssl req -newkey rsa:4096 -nodes -keyout client.key -out client.csr \
  -subj "/C=US/O=EchoTrap Lab/CN=echotrap-client"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days "$DAYS" -sha256 -out client.crt \
  -extfile client_ext.cnf

echo "==> 4/4  Creating ROGUE self-signed cert (for the failed-hack demo)"
# Note: impersonates the same hostname, but is signed by nobody we trust.
openssl req -x509 -newkey rsa:4096 -sha256 -days "$DAYS" -nodes \
  -keyout evil.key -out evil.crt \
  -subj "/C=US/O=Totally Legit Co/CN=api.echotrap.local" \
  -addext "$SAN"

echo "==> 5/5  Phase 3: server public-key pin + MIS-ISSUED cert (compromised-CA demo)"
# Pin = SHA-256 of the server certificate's public key (SPKI), hex.
openssl x509 -in server.crt -pubkey -noout | openssl pkey -pubin -outform der   | openssl dgst -sha256 | sed 's/^.*= *//' > server.pin
# A certificate for the SAME hostname, signed by OUR CA, but with a DIFFERENT
# key - what an attacker holds if the CA is compromised or mis-issues.
openssl req -newkey rsa:2048 -nodes -keyout mis.key -out mis.csr   -subj "/C=US/O=EchoTrap Lab/CN=api.echotrap.local"
openssl x509 -req -in mis.csr -CA ca.crt -CAkey ca.key -CAcreateserial   -days "$DAYS" -sha256 -out mis.crt -extfile server_ext.cnf

rm -f server.csr client.csr mis.csr

echo ""
echo "==> Verifying the chain of trust"
echo -n "server.crt vs our CA : "; openssl verify -CAfile ca.crt server.crt
echo -n "client.crt vs our CA : "; openssl verify -CAfile ca.crt client.crt
echo -n "evil.crt   vs our CA : "; openssl verify -CAfile ca.crt evil.crt || true
echo -n "mis.crt    vs our CA : "; openssl verify -CAfile ca.crt mis.crt
echo "   ^ mis.crt chains to our CA (passes!) but its key is NOT the pinned one."
echo "server.pin           : $(cat server.pin)"
echo "mis.crt  key hash    : $(openssl x509 -in mis.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 | sed 's/^.*= *//')"
echo ""
echo "Done. Files written to: $DIR"
ls -1 "$DIR"
