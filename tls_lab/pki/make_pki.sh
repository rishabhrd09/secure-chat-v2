#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"
OUT="out"
rm -rf "$OUT"
mkdir -p "$OUT"

BASE="/C=IN/ST=Telangana/L=Hyderabad/O=Secure Chat Foundation/OU=TLS Lab"

echo "[*] Creating a local ECDSA P-256 root CA"
openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/root-ca.key"
chmod 600 "$OUT/root-ca.key"
openssl req -x509 -new -sha256 -days 3650 \
  -key "$OUT/root-ca.key" \
  -subj "$BASE/CN=Secure Chat Foundation Root CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" \
  -out "$OUT/root-ca.crt"

gen_leaf() {
  local name="$1" dns="$2"
  openssl ecparam -name prime256v1 -genkey -noout -out "$OUT/$name.key"
  chmod 600 "$OUT/$name.key"
  openssl req -new -sha256 -key "$OUT/$name.key" \
    -subj "$BASE/CN=$dns" -out "$OUT/$name.csr"
  openssl x509 -req -sha256 -days 365 \
    -in "$OUT/$name.csr" \
    -CA "$OUT/root-ca.crt" -CAkey "$OUT/root-ca.key" -CAcreateserial \
    -extfile <(cat <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth,clientAuth
subjectAltName=DNS:$dns
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
) \
    -out "$OUT/$name.crt"
}

echo "[*] Creating Alice and Bob leaf certificates"
gen_leaf alice alice.local
gen_leaf bob bob.local
openssl verify -CAfile "$OUT/root-ca.crt" "$OUT/alice.crt" "$OUT/bob.crt"
echo "[✓] Lab PKI written to $OUT/ (private keys are git-ignored)"
