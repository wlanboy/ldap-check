#!/usr/bin/env bash
# Lokaler OpenLDAP mit LDAPS und StartTLS zum Testen von ldap-check.
#   scripts/ldap-testserver.sh start   Zertifikate erzeugen (falls nötig) und Container starten
#   scripts/ldap-testserver.sh stop    Container stoppen
set -euo pipefail

NAME=ldap-check-testserver
IMAGE=osixia/openldap:1.5.0
LDAP_PORT=${LDAP_PORT:-13389}
LDAPS_PORT=${LDAPS_PORT:-13636}
HOSTNAME_FQDN=ldap.example.org
CERT_DIR="$(cd "$(dirname "$0")/.." && pwd)/.testserver/certs"

make_certs() {
    [[ -f "$CERT_DIR/ldap.crt" ]] && return
    mkdir -p "$CERT_DIR"
    cd "$CERT_DIR"
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
        -keyout ca.key -out ca.crt -subj "/CN=ldap-check Test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
    openssl req -newkey rsa:2048 -nodes -keyout ldap.key -out ldap.csr \
        -subj "/CN=$HOSTNAME_FQDN" 2>/dev/null
    cat > ext.cnf <<EOF
subjectAltName=DNS:$HOSTNAME_FQDN,DNS:localhost,IP:127.0.0.1
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid
EOF
    openssl x509 -req -in ldap.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
        -out ldap.crt -days 200 -extfile ext.cnf 2>/dev/null
    rm -f ldap.csr ext.cnf ca.srl
    # Der Container liest die Dateien als eigener User.
    chmod 644 ldap.key
    echo "Zertifikate erzeugt in $CERT_DIR"
}

# Entfernt den Container und wartet, bis Docker den Namen freigegeben hat.
remove_container() {
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    for _ in $(seq 20); do
        docker container inspect "$NAME" >/dev/null 2>&1 || return 0
        sleep 0.5
    done
}

case "${1:-start}" in
start)
    make_certs
    remove_container
    docker run -d --rm --name "$NAME" -h "$HOSTNAME_FQDN" \
        -p "$LDAP_PORT:389" -p "$LDAPS_PORT:636" \
        -e LDAP_TLS_VERIFY_CLIENT=never \
        -e LDAP_TLS_CA_CRT_FILENAME=ca.crt \
        -e LDAP_TLS_CRT_FILENAME=ldap.crt \
        -e LDAP_TLS_KEY_FILENAME=ldap.key \
        -v "$CERT_DIR:/container/service/slapd/assets/certs:ro" \
        "$IMAGE" --copy-service >/dev/null
    printf "Warte auf slapd"
    for _ in $(seq 60); do
        if docker exec -e LDAPTLS_REQCERT=never "$NAME" \
            ldapsearch -x -H ldaps://localhost -b "" -s base >/dev/null 2>&1; then
            echo " bereit"
            break
        fi
        printf "."
        sleep 1
    done
    echo "Container $NAME gestartet, LDAP auf $LDAP_PORT, LDAPS auf $LDAPS_PORT"
    echo "Prüfen mit:"
    echo "  uv run main.py ldaps://localhost:$LDAPS_PORT --ca-file $CERT_DIR/ca.crt"
    echo "  uv run main.py ldap://localhost:$LDAP_PORT --starttls --ca-file $CERT_DIR/ca.crt"
    ;;
stop)
    remove_container
    echo "Container $NAME gestoppt"
    ;;
*)
    echo "Aufruf: $0 start|stop" >&2
    exit 2
    ;;
esac
