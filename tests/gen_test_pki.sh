#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CERT_DIR="$SCRIPT_DIR/interop/certs"
FIX_DIR="$SCRIPT_DIR/fixtures"
mkdir -p "$CERT_DIR" "$FIX_DIR"

# 1. Root CA (Ed25519)
openssl genpkey -algorithm ED25519 -out "$CERT_DIR/ca.key"
openssl req -x509 -new -key "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
  -days 3650 -subj "/CN=SPARKTLS Embedded Test Root CA/O=SPARKTLS" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# 2. Server cert (Ed25519, SAN: DNS:localhost, DNS:test.local, IP:127.0.0.1)
openssl genpkey -algorithm ED25519 -out "$CERT_DIR/server.key"
openssl req -new -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
  -subj "/CN=localhost/O=SPARKTLS"
cat > "$CERT_DIR/server_ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:test.local,IP:127.0.0.1
EOF
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/server.crt" -days 3650 -extfile "$CERT_DIR/server_ext.cnf"

# 3. Client cert for mTLS (Ed25519)
openssl genpkey -algorithm ED25519 -out "$CERT_DIR/client.key"
openssl req -new -key "$CERT_DIR/client.key" -out "$CERT_DIR/client.csr" \
  -subj "/CN=embedded-client/O=SPARKTLS"
cat > "$CERT_DIR/client_ext.cnf" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
openssl x509 -req -in "$CERT_DIR/client.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/client.crt" -days 3650 -extfile "$CERT_DIR/client_ext.cnf"

# 4. Untrusted CA + Server (negative test)
openssl genpkey -algorithm ED25519 -out "$CERT_DIR/untrusted_ca.key"
openssl req -x509 -new -key "$CERT_DIR/untrusted_ca.key" -out "$CERT_DIR/untrusted_ca.crt" \
  -days 3650 -subj "/CN=Untrusted Test CA/O=Evil" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign"

openssl genpkey -algorithm ED25519 -out "$CERT_DIR/untrusted_server.key"
openssl req -new -key "$CERT_DIR/untrusted_server.key" -out "$CERT_DIR/untrusted_server.csr" \
  -subj "/CN=localhost/O=Evil"
openssl x509 -req -in "$CERT_DIR/untrusted_server.csr" -CA "$CERT_DIR/untrusted_ca.crt" -CAkey "$CERT_DIR/untrusted_ca.key" \
  -CAcreateserial -out "$CERT_DIR/untrusted_server.crt" -days 3650 -extfile "$CERT_DIR/server_ext.cnf"

# Convert to DER for Ada fixture generation
for name in ca server client untrusted_ca untrusted_server; do
  openssl x509 -in "$CERT_DIR/${name}.crt" -outform DER -out "$CERT_DIR/${name}.der"
done
for name in server client untrusted_server; do
  openssl pkcs8 -topk8 -nocrypt -in "$CERT_DIR/${name}.key" -outform DER -out "$CERT_DIR/${name}.key.der"
done

# Emit ZFP-compatible Ada fixture package tests/fixtures/test_pki.ads
python3 - <<PY
import pathlib

cert_dir = pathlib.Path("$CERT_DIR")
fix_path = pathlib.Path("$FIX_DIR/test_pki.ads")

def fmt_bytes(data: bytes, name: str, typ: str = None) -> str:
    if typ is None:
        typ = f"Byte_Seq (0 .. {len(data) - 1})"
    lines = [f"   {name} : aliased constant {typ} :="]
    hexes = [f"16#{b:02X}#" for b in data]
    chunks = [", ".join(hexes[i:i+10]) for i in range(0, len(hexes), 10)]
    lines.append("     (" + (",\n      ".join(chunks)) + ");")
    return "\n".join(lines)

ca_der = (cert_dir / "ca.der").read_bytes()
srv_der = (cert_dir / "server.der").read_bytes()
cli_der = (cert_dir / "client.der").read_bytes()
unt_der = (cert_dir / "untrusted_server.der").read_bytes()

# Ed25519 PKCS#8 DER ends with the 32-byte raw seed
srv_seed = (cert_dir / "server.key.der").read_bytes()[-32:]
cli_seed = (cert_dir / "client.key.der").read_bytes()[-32:]
unt_seed = (cert_dir / "untrusted_server.key.der").read_bytes()[-32:]

content = f"""--  Auto-generated Ed25519 test PKI fixtures (ZFP/light compatible, zero heap)
with SPARKTLS; use SPARKTLS;

package Test_PKI is

{fmt_bytes(ca_der, "CA_Cert_DER")}

{fmt_bytes(srv_der, "Server_Cert_DER")}

{fmt_bytes(srv_seed, "Server_Key_Seed", "Bytes_32")}

{fmt_bytes(cli_der, "Client_Cert_DER")}

{fmt_bytes(cli_seed, "Client_Key_Seed", "Bytes_32")}

{fmt_bytes(unt_der, "Untrusted_Server_Cert_DER")}

{fmt_bytes(unt_seed, "Untrusted_Server_Key_Seed", "Bytes_32")}

end Test_PKI;
"""
fix_path.write_text(content)
print(f"Generated {fix_path}: CA={len(ca_der)} B, Server={len(srv_der)} B, Client={len(cli_der)} B")
PY
