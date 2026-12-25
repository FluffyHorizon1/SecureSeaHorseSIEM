#!/bin/bash
# =============================================================================
# SecureSeaHorse SIEM v6.0.0 -- Linux Installer
# =============================================================================
# Usage:
#   sudo ./install_linux.sh server    # Install server only
#   sudo ./install_linux.sh client    # Install client only
#   sudo ./install_linux.sh both      # Install both
#   sudo ./install_linux.sh uninstall # Remove everything
#   sudo ./install_linux.sh build     # Build from source and install
#   sudo ./install_linux.sh certs     # Ensure CA, server, and one client cert
#   sudo ./install_linux.sh certs init-ca
#   sudo ./install_linux.sh certs reissue-server
#   sudo ./install_linux.sh certs issue-client <common-name>
#   sudo ./install_linux.sh certs revoke <certificate>
#   sudo ./install_linux.sh certs crl
# =============================================================================
# Certificate layout (under $PREFIX/certs, or $SEAHORSE_PREFIX/certs):
#   ca.crt, ca.key          CA certificate and key. Reused if already present.
#   ca/                     serial, index.txt, openssl.cnf, issued copies
#   server.crt, server.key  server leaf (DNS and IP subjectAltName)
#   client.crt, client.key  one client leaf for this host (unique CN)
#   clients/<cn>.crt|.key   extra client leaves from `certs issue-client`
#   crl.pem                 PEM CRL (no revoked certificates until `revoke`)
# SEAHORSE_SERVER_SANS="DNS:siem.example,IP:10.0.0.5" adds server names.
# SEAHORSE_CERT_CONFIRM=replace-ca is required for `certs init-ca` when a CA
# already exists. SEAHORSE_REISSUE=1 reissues an existing extra client cert.
# =============================================================================

set -e

VERSION="6.0.0"
PREFIX="${SEAHORSE_PREFIX:-/opt/seahorse}"
SERVICE_USER="seahorse"
SCRIPT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

log()    { echo -e "${GREEN}[+]${NC} $1"; }
warn()   { echo -e "${YELLOW}[!]${NC} $1"; }
error()  { echo -e "${RED}[!]${NC} $1"; exit 1; }
header() { echo -e "\n${BLUE}=== $1 ===${NC}\n"; }

check_prereqs() {
    if [ "$(id -u)" -ne 0 ]; then
        error "This installer must be run as root (sudo)."
    fi
    log "Checking prerequisites..."
    for cmd in cmake g++ make openssl; do
        if ! command -v "$cmd" &>/dev/null; then
            warn "$cmd not found. Attempting to install..."
            if command -v apt-get &>/dev/null; then
                apt-get update -qq && apt-get install -y -qq "$cmd" 2>/dev/null || true
            elif command -v yum &>/dev/null; then
                yum install -y -q "$cmd" 2>/dev/null || true
            fi
        fi
    done
    if [ ! -f /usr/include/openssl/ssl.h ] && [ ! -f /usr/local/include/openssl/ssl.h ]; then
        log "Installing OpenSSL development headers..."
        if command -v apt-get &>/dev/null; then
            apt-get install -y -qq libssl-dev 2>/dev/null || true
        elif command -v yum &>/dev/null; then
            yum install -y -q openssl-devel 2>/dev/null || true
        fi
    fi
    if command -v pg_config &>/dev/null; then
        log "PostgreSQL found: $(pg_config --version)"
    else
        warn "PostgreSQL not found. DB features will be disabled (CSV-only mode)."
    fi
}

create_user() {
    if ! id "$SERVICE_USER" &>/dev/null; then
        log "Creating service user: $SERVICE_USER"
        useradd --system --no-create-home --shell /bin/false "$SERVICE_USER"
    else
        log "Service user $SERVICE_USER already exists."
    fi
}

build_from_source() {
    header "Building from Source"
    SERVER_BUILD="$SCRIPT_DIR/server/build"
    CLIENT_BUILD="$SCRIPT_DIR/client/build"
    mkdir -p "$SERVER_BUILD" "$CLIENT_BUILD"
    cd "$SERVER_BUILD"
    log "Running CMake..."
    cmake "$SCRIPT_DIR/server" -DCMAKE_BUILD_TYPE=Release && make -j"$(nproc)"
    log "Server built. Building client..."
    cd "$CLIENT_BUILD"
    cmake "$SCRIPT_DIR/client" -DCMAKE_BUILD_TYPE=Release
    log "Compiling..."
    make -j"$(nproc)"
    log "Build complete."
    cd "$SCRIPT_DIR"
}

install_server() {
    header "Installing Server"
    ensure_prefix
    mkdir -p "$PREFIX/server/bin" "$PREFIX/server/config/feeds" \
             "$PREFIX/server/certs" "$PREFIX/server/scripts" \
             "$PREFIX/server/logs" "$PREFIX/server/data"

    if [ -f "$SCRIPT_DIR/server/build/SeaHorseServer" ]; then
        cp "$SCRIPT_DIR/server/build/SeaHorseServer" "$PREFIX/server/bin/seahorse-server"
    else
        warn "Server binary not found in build/. Run with 'build' option first."
    fi

    if [ ! -f "$PREFIX/server/config/server.conf" ]; then
        cp "$SCRIPT_DIR/server/config/server.conf" "$PREFIX/server/config/"
        log "Installed default server.conf"
    else
        cp "$SCRIPT_DIR/server/config/server.conf" "$PREFIX/server/config/server.conf.new"
        warn "Existing server.conf preserved. New saved as server.conf.new"
    fi
    [ ! -f "$PREFIX/server/config/rules.conf" ] && cp "$SCRIPT_DIR/server/config/rules.conf" "$PREFIX/server/config/"

    # Runtime data: sigma rules, feed samples, USB whitelist, update manifest
    mkdir -p "$PREFIX/server/config/sigma" "$PREFIX/server/updates"
    cp -n "$SCRIPT_DIR/server/config/sigma/"*.yml "$PREFIX/server/config/sigma/" 2>/dev/null || true
    cp -n "$SCRIPT_DIR/server/feeds/"*.csv "$PREFIX/server/config/feeds/" 2>/dev/null || true
    [ ! -f "$PREFIX/server/config/usb_whitelist.csv" ] && cp "$SCRIPT_DIR/server/config/usb_whitelist.csv" "$PREFIX/server/config/" || true
    cp -n "$SCRIPT_DIR/server/updates/manifest.json" "$PREFIX/server/updates/" 2>/dev/null || true

    chown -R "$SERVICE_USER:$SERVICE_USER" "$PREFIX/server"
    chmod 750 "$PREFIX/server/bin/seahorse-server" 2>/dev/null || true
    chmod 600 "$PREFIX/server/config/server.conf"
    chmod 700 "$PREFIX/server/certs"
    # certs may have run first. Publish into the directory this install just created.
    if [ -f "$PREFIX/certs/ca.crt" ] || [ -f "$PREFIX/certs/crl.pem" ]; then
        CERT_DIR="$PREFIX/certs"
        CA_DIR="$CERT_DIR/ca"
        publish_copies
    fi

    cat > /etc/systemd/system/seahorse-server.service << EOF
[Unit]
Description=SecureSeaHorse SIEM Server
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
WorkingDirectory=$PREFIX/server
ExecStart=$PREFIX/server/bin/seahorse-server --config $PREFIX/server/config/server.conf
Restart=always
RestartSec=10
LimitNOFILE=65535
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
# Writes are allowed only under logs/ and data/. server.conf paths for
# log_file, csv_output, alert_log, and the RBAC store files must be absolute
# paths under those two directories.
ReadWritePaths=$PREFIX/server/logs $PREFIX/server/data
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    log "Server installed. Next: place certs in $PREFIX/server/certs/ then: systemctl enable --now seahorse-server"
}

install_client() {
    header "Installing Client Agent"
    ensure_prefix
    mkdir -p "$PREFIX/client/bin" "$PREFIX/client/config" "$PREFIX/client/certs" "$PREFIX/client/logs"

    if [ -f "$SCRIPT_DIR/client/build/SeaHorseClient" ]; then
        cp "$SCRIPT_DIR/client/build/SeaHorseClient" "$PREFIX/client/bin/seahorse-client"
    else
        warn "Client binary not found in build/. Run with 'build' option first."
    fi

    if [ ! -f "$PREFIX/client/config/client.conf" ]; then
        cp "$SCRIPT_DIR/client/config/client.conf" "$PREFIX/client/config/"
    else
        cp "$SCRIPT_DIR/client/config/client.conf" "$PREFIX/client/config/client.conf.new"
    fi

    chown -R root:root "$PREFIX/client"
    chmod 750 "$PREFIX/client/bin/seahorse-client" 2>/dev/null || true
    chmod 600 "$PREFIX/client/config/client.conf"
    chmod 700 "$PREFIX/client/certs"
    if [ -f "$PREFIX/certs/ca.crt" ] || [ -f "$PREFIX/certs/crl.pem" ]; then
        CERT_DIR="$PREFIX/certs"
        CA_DIR="$CERT_DIR/ca"
        publish_copies
    fi

    cat > /etc/systemd/system/seahorse-client.service << EOF
[Unit]
Description=SecureSeaHorse SIEM Agent
After=network.target

[Service]
Type=simple
ExecStart=$PREFIX/client/bin/seahorse-client --config $PREFIX/client/config/client.conf
Restart=always
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    log "Client installed. Next: place certs + set server_ip, then: systemctl enable --now seahorse-client"
}

do_uninstall() {
    header "Uninstalling SecureSeaHorse"
    systemctl stop seahorse-server seahorse-client 2>/dev/null || true
    systemctl disable seahorse-server seahorse-client 2>/dev/null || true
    rm -f /etc/systemd/system/seahorse-{server,client}.service
    systemctl daemon-reload

    warn "Remove $PREFIX? [y/N]"
    read -r a
    [ "$a" = "y" ] || [ "$a" = "Y" ] && rm -rf "$PREFIX" && log "Removed $PREFIX"

    warn "Remove service user $SERVICE_USER? [y/N]"
    read -r a
    [ "$a" = "y" ] || [ "$a" = "Y" ] && userdel "$SERVICE_USER" 2>/dev/null && log "Removed $SERVICE_USER"

    log "Uninstall complete."
}

# Certificate state for the `certs` subcommands. Paths are absolute.
CERT_DIR=""
CA_DIR=""
DNS_SANS=()
IP_SANS=()

# The install root has to stay traversable by the seahorse service user.
# 0700 here means `certs` before `server` locks the unit out of WorkingDirectory.
ensure_prefix() {
    mkdir -p "$PREFIX"
    chmod 755 "$PREFIX"
    PREFIX="$(cd "$PREFIX" && pwd)"
}

certs_prepare() {
    if [ "$PREFIX" = "/opt/seahorse" ] && [ "$(id -u)" -ne 0 ]; then
        error "Writing /opt/seahorse requires root. Set SEAHORSE_PREFIX to use another directory."
    fi
    case "$PREFIX" in
        *[[:space:]]*) error "Certificate prefix cannot contain spaces: $PREFIX" ;;
    esac
    ensure_prefix
    umask 077
    CERT_DIR="$PREFIX/certs"
    CA_DIR="$CERT_DIR/ca"
    mkdir -p "$CERT_DIR" "$CA_DIR/newcerts"
    chmod 700 "$CERT_DIR" "$CA_DIR" "$CA_DIR/newcerts"
}

certs_usage() {
    echo "Usage: $0 certs [ensure|init-ca|reissue-server|issue-client <cn>|revoke <cert>|crl]"
    echo "  (no subcommand)   Create the CA only if missing, then any missing leaf and an initial CRL."
    echo "  init-ca           Create a CA. If one exists, set SEAHORSE_CERT_CONFIRM=replace-ca."
    echo "  reissue-server    Issue a new server leaf from the existing CA."
    echo "  issue-client <cn> Issue a client leaf with that common name."
    echo "  revoke <cert>     Revoke a certificate and write a new CRL."
    echo "  crl               Write a CRL from the CA index."
    echo "Server subjectAltName defaults: hostname, localhost, seahorse-server, 127.0.0.1."
    echo "Add names with SEAHORSE_SERVER_SANS=DNS:host.example,IP:10.0.0.5"
    echo "The default client leaf is CN=device-7001 (DNS and URI SANs for that id)."
}

validate_cn() {
    case "$1" in
        [A-Za-z0-9]*) ;;
        *) return 1 ;;
    esac
    case "$1" in
        *[!A-Za-z0-9._-]*) return 1 ;;
    esac
    [ "${#1}" -le 64 ]
}

# A DNS name may have any number of labels. Each label is at most 63
# characters; the whole name is at most 253. The machine hostname is
# optional: a name that does not fit is skipped. An explicit SAN is not.
dns_name_ok() {
    local name="$1" label rest
    [ -n "$name" ] || return 1
    [ "${#name}" -le 253 ] || return 1
    case "$name" in
        [A-Za-z0-9]*) ;;
        *) return 1 ;;
    esac
    case "$name" in
        *[!A-Za-z0-9.-]*|*..*|*.|.*) return 1 ;;
    esac
    rest="$name"
    while [ -n "$rest" ]; do
        label="${rest%%.*}"
        [ -n "$label" ] && [ "${#label}" -le 63 ] || return 1
        case "$label" in
            -*|*-) return 1 ;;
        esac
        case "$rest" in
            *.*) rest="${rest#*.}" ;;
            *) rest="" ;;
        esac
    done
    return 0
}

try_add_dns() {
    local name="$1"
    dns_name_ok "$name" || return 0
    add_dns "$name"
}

add_dns() {
    local name="$1"
    [ -n "$name" ] || return 0
    dns_name_ok "$name" || error "Refusing DNS name '$name'."
    local existing
    for existing in "${DNS_SANS[@]+"${DNS_SANS[@]}"}"; do
        [ "$existing" = "$name" ] && return 0
    done
    DNS_SANS+=("$name")
}

add_ip() {
    local ip="$1"
    [ -n "$ip" ] || return 0
    case "$ip" in
        *[!0-9A-Fa-f:.]*) error "Refusing IP address '$ip'." ;;
    esac
    local existing
    for existing in "${IP_SANS[@]+"${IP_SANS[@]}"}"; do
        [ "$existing" = "$ip" ] && return 0
    done
    IP_SANS+=("$ip")
}

add_san_token() {
    local tok="$1"
    case "$tok" in
        DNS:*) add_dns "${tok#DNS:}" ;;
        IP:*) add_ip "${tok#IP:}" ;;
        *.*.*.*) add_ip "$tok" ;;
        *:*) add_ip "$tok" ;;
        *) add_dns "$tok" ;;
    esac
}

reset_server_sans() {
    DNS_SANS=()
    IP_SANS=()
    add_dns "seahorse-server"
    add_dns "localhost"
    local short_name fqdn
    short_name="$(hostname -s 2>/dev/null || true)"
    fqdn="$(hostname -f 2>/dev/null || true)"
    try_add_dns "$short_name"
    if [ -n "$fqdn" ] && [ "$fqdn" != "$short_name" ]; then
        try_add_dns "$fqdn"
    fi
    add_ip "127.0.0.1"
    if [ -n "${SEAHORSE_SERVER_SANS:-}" ]; then
        local part
        local IFS=','
        for part in $SEAHORSE_SERVER_SANS; do
            part="${part//[[:space:]]/}"
            [ -n "$part" ] || continue
            add_san_token "$part"
        done
    fi
}

ca_files_present() {
    [ -f "$CERT_DIR/ca.crt" ] && [ -f "$CERT_DIR/ca.key" ]
}

write_openssl_cnf() {
    local client_cn="$1"
    reset_server_sans
    local cnf="$CA_DIR/openssl.cnf"
    {
        echo "[ ca ]"
        echo "default_ca = CA_default"
        echo
        echo "[ CA_default ]"
        echo "dir               = $CA_DIR"
        echo "certs             = \$dir"
        echo "database          = \$dir/index.txt"
        echo "new_certs_dir     = \$dir/newcerts"
        echo "certificate       = $CERT_DIR/ca.crt"
        echo "serial            = \$dir/serial"
        echo "crlnumber         = \$dir/crlnumber"
        echo "crl               = $CERT_DIR/crl.pem"
        echo "private_key       = $CERT_DIR/ca.key"
        echo "default_days      = 365"
        echo "default_crl_days  = 30"
        echo "default_md        = sha256"
        echo "preserve          = no"
        echo "policy            = policy_loose"
        echo "unique_subject    = no"
        echo "copy_extensions   = none"
        echo "name_opt          = ca_default"
        echo "cert_opt          = ca_default"
        echo "crl_extensions    = crl_ext"
        echo
        echo "[ policy_loose ]"
        echo "countryName            = optional"
        echo "stateOrProvinceName    = optional"
        echo "localityName           = optional"
        echo "organizationName       = optional"
        echo "organizationalUnitName = optional"
        echo "commonName             = supplied"
        echo "emailAddress           = optional"
        echo
        echo "[ req ]"
        echo "default_bits       = 2048"
        echo "distinguished_name = req_dn"
        echo "default_md         = sha256"
        echo "prompt             = no"
        echo "x509_extensions    = v3_ca"
        echo
        echo "[ req_dn ]"
        echo "CN = SeaHorse-CA"
        echo "O  = SecureSeaHorse"
        echo "C  = US"
        echo
        echo "[ v3_ca ]"
        echo "subjectKeyIdentifier = hash"
        echo "authorityKeyIdentifier = keyid:always"
        echo "basicConstraints = critical, CA:TRUE"
        echo "keyUsage = critical, keyCertSign, cRLSign"
        echo
        echo "[ v3_server ]"
        echo "basicConstraints = critical, CA:FALSE"
        echo "keyUsage = critical, digitalSignature, keyEncipherment"
        echo "extendedKeyUsage = serverAuth"
        echo "subjectKeyIdentifier = hash"
        echo "authorityKeyIdentifier = keyid,issuer"
        echo "subjectAltName = @server_san"
        echo
        echo "[ server_san ]"
        local i=1 name
        for name in "${DNS_SANS[@]}"; do
            echo "DNS.$i = $name"
            i=$((i + 1))
        done
        i=1
        for name in "${IP_SANS[@]}"; do
            echo "IP.$i = $name"
            i=$((i + 1))
        done
        echo
        echo "[ v3_client ]"
        echo "basicConstraints = critical, CA:FALSE"
        echo "keyUsage = critical, digitalSignature"
        echo "extendedKeyUsage = clientAuth"
        echo "subjectKeyIdentifier = hash"
        echo "authorityKeyIdentifier = keyid,issuer"
        # device-<id> is the form mtls_device_bind=enforce accepts. DNS
        # device-<id>.agent.seahorse wins over CN. Other names stay a plain
        # DNS SAN so issue-client can still mint an unbound leaf.
        local san_line="DNS:$client_cn"
        # Up to 9 digits stays inside the signed 32-bit device id range.
        if [[ "$client_cn" =~ ^device-([1-9][0-9]{0,8})$ ]]; then
            local id="${BASH_REMATCH[1]}"
            san_line="DNS:device-${id}.agent.seahorse,URI:urn:seahorse:device:${id}"
        fi
        echo "subjectAltName = $san_line"
        echo
        echo "[ crl_ext ]"
        echo "authorityKeyIdentifier = keyid:always"
    } > "$cnf"
    chmod 600 "$cnf"
}

ensure_ca_db() {
    mkdir -p "$CA_DIR/newcerts"
    chmod 700 "$CA_DIR" "$CA_DIR/newcerts"
    [ -f "$CA_DIR/index.txt" ] || : > "$CA_DIR/index.txt"
    if [ ! -f "$CA_DIR/index.txt.attr" ]; then
        echo "unique_subject = no" > "$CA_DIR/index.txt.attr"
    fi
    [ -f "$CA_DIR/serial" ] || echo "1000" > "$CA_DIR/serial"
    [ -f "$CA_DIR/crlnumber" ] || echo "1000" > "$CA_DIR/crlnumber"
}

create_ca() {
    write_openssl_cnf "agent"
    openssl req -x509 -newkey rsa:4096 -nodes -days 3650 \
        -keyout "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" \
        -config "$CA_DIR/openssl.cnf" -extensions v3_ca \
        -subj "/CN=SeaHorse-CA/O=SecureSeaHorse/C=US"
    chmod 600 "$CERT_DIR/ca.key"
    chmod 644 "$CERT_DIR/ca.crt"
    log "Created CA: $CERT_DIR/ca.crt (valid 10 years)."
}

ensure_ca() {
    if ca_files_present; then
        log "Using existing CA: $CERT_DIR/ca.crt"
        return 0
    fi
    if [ -f "$CERT_DIR/ca.crt" ] || [ -f "$CERT_DIR/ca.key" ]; then
        error "CA is incomplete (need both ca.crt and ca.key). Refusing to replace a partial CA."
    fi
    create_ca
}

require_ca() {
    ca_files_present || error "CA not found under $CERT_DIR. Run: $0 certs"
}

issue_leaf() {
    local kind="$1" cn="$2" key="$3" crt="$4"
    local ext="v3_client"
    [ "$kind" = "server" ] && ext="v3_server"
    local csr
    csr="$(mktemp "$CA_DIR/pending.XXXXXX")"
    openssl genrsa -out "$key" 2048
    chmod 600 "$key"
    openssl req -new -key "$key" -out "$csr" \
        -subj "/CN=${cn}/O=SecureSeaHorse/C=US"
    write_openssl_cnf "$cn"
    openssl ca -batch -notext -config "$CA_DIR/openssl.cnf" \
        -extensions "$ext" -in "$csr" -out "$crt"
    chmod 644 "$crt"
    rm -f "$csr"
}

# Publish one file by writing a temporary file in the destination directory
# and renaming it into place. Readers of the destination never see a partial file.
copy_atomic() {
    local src="$1" dest="$2" mode="$3"
    local dir base tmp
    dir="$(dirname "$dest")"
    base="$(basename "$dest")"
    tmp="$(mktemp "$dir/.${base}.XXXXXX")"
    if ! cp -f "$src" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    if ! chmod "$mode" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    mv -f "$tmp" "$dest"
}

publish_copies() {
    if [ -d "$PREFIX/server/certs" ]; then
        copy_atomic "$CERT_DIR/ca.crt" "$PREFIX/server/certs/ca.crt" 644
        if [ -f "$CERT_DIR/server.crt" ] && [ -f "$CERT_DIR/server.key" ]; then
            copy_atomic "$CERT_DIR/server.crt" "$PREFIX/server/certs/server.crt" 644
            copy_atomic "$CERT_DIR/server.key" "$PREFIX/server/certs/server.key" 600
        fi
        if [ -f "$CERT_DIR/crl.pem" ]; then
            copy_atomic "$CERT_DIR/crl.pem" "$PREFIX/server/certs/crl.pem" 644
        fi
        chmod 600 "$PREFIX/server/certs/"*.key 2>/dev/null || true
        chmod 644 "$PREFIX/server/certs/"*.crt 2>/dev/null || true
        [ -f "$PREFIX/server/certs/crl.pem" ] && chmod 644 "$PREFIX/server/certs/crl.pem"
        if [ "$(id -u)" -eq 0 ] && id "$SERVICE_USER" &>/dev/null; then
            chown -R "$SERVICE_USER:$SERVICE_USER" "$PREFIX/server/certs"
        fi
    fi
    if [ -d "$PREFIX/client/certs" ]; then
        copy_atomic "$CERT_DIR/ca.crt" "$PREFIX/client/certs/ca.crt" 644
        if [ -f "$CERT_DIR/client.crt" ] && [ -f "$CERT_DIR/client.key" ]; then
            copy_atomic "$CERT_DIR/client.crt" "$PREFIX/client/certs/client.crt" 644
            copy_atomic "$CERT_DIR/client.key" "$PREFIX/client/certs/client.key" 600
        fi
        if [ -f "$CERT_DIR/crl.pem" ]; then
            copy_atomic "$CERT_DIR/crl.pem" "$PREFIX/client/certs/crl.pem" 644
        fi
        chmod 600 "$PREFIX/client/certs/"*.key 2>/dev/null || true
        chmod 644 "$PREFIX/client/certs/"*.crt 2>/dev/null || true
        [ -f "$PREFIX/client/certs/crl.pem" ] && chmod 644 "$PREFIX/client/certs/crl.pem"
    fi
}

write_crl() {
    certs_prepare
    require_ca
    ensure_ca_db
    write_openssl_cnf "agent"
    local tmp
    tmp="$(mktemp "$CERT_DIR/crl.XXXXXX")"
    openssl ca -config "$CA_DIR/openssl.cnf" -batch -gencrl -out "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$CERT_DIR/crl.pem"
    publish_copies
    log "CRL written to $CERT_DIR/crl.pem"
    log "Checking stays off until crl_path is set."
    log "Server: crl_path = $PREFIX/server/certs/crl.pem (owned by $SERVICE_USER)."
    log "Agent:  crl_path = $PREFIX/client/certs/crl.pem."
    log "Do not point crl_path at $CERT_DIR/crl.pem. That directory is mode 700 and the service user cannot read it."
    log "The CRL nextUpdate is 30 days out. Replace the published file before then. The server and the agent re-read it on the next handshake, so a restart is not required."
    log "Replace a published crl.pem atomically: write a temporary file in the same directory, then mv it into place. A handshake can see a half-written overwrite."
}

ensure_initial_crl() {
    if [ -f "$CERT_DIR/crl.pem" ]; then
        log "CRL already present: $CERT_DIR/crl.pem"
        return 0
    fi
    write_crl
}

index_has_serial() {
    local serial="$1"
    awk -F '\t' -v s="$serial" '$4 == s { found = 1 } END { exit found ? 0 : 1 }' "$CA_DIR/index.txt"
}

import_cert_if_untracked() {
    local cert="$1"
    local serial enddate exp subj
    serial="$(openssl x509 -in "$cert" -noout -serial | sed 's/^serial=//' | tr '[:lower:]' '[:upper:]')"
    if index_has_serial "$serial"; then
        return 0
    fi
    enddate="$(openssl x509 -in "$cert" -noout -enddate | sed 's/^notAfter=//')"
    exp="$(date -u -d "$enddate" +%y%m%d%H%M%SZ)"
    subj="$(openssl x509 -in "$cert" -noout -subject -nameopt compat)"
    subj="${subj#subject=}"
    subj="${subj# }"
    printf 'V\t%s\t\t%s\tunknown\t%s\n' "$exp" "$serial" "$subj" >> "$CA_DIR/index.txt"
    log "Recorded certificate serial $serial in the CA index."
}

issue_server_leaf() {
    rm -f "$CERT_DIR/server.crt" "$CERT_DIR/server.key"
    issue_leaf server "seahorse-server" "$CERT_DIR/server.key" "$CERT_DIR/server.crt"
    log "Issued server certificate: $CERT_DIR/server.crt"
}

issue_default_client() {
    # Sample client.conf device_id is 7001. mtls_device_bind defaults to
    # enforce and refuses a certificate with no device id (the old shared
    # CN seahorse-client). issue-client still mints any other common name.
    local cn="device-7001"
    rm -f "$CERT_DIR/client.crt" "$CERT_DIR/client.key"
    issue_leaf client "$cn" "$CERT_DIR/client.key" "$CERT_DIR/client.crt"
    log "Issued client certificate CN=$cn: $CERT_DIR/client.crt"
}

ensure_certs() {
    header "Ensuring TLS Certificates"
    certs_prepare
    ensure_ca
    ensure_ca_db
    if [ -f "$CERT_DIR/server.crt" ] && [ -f "$CERT_DIR/server.key" ]; then
        log "Server certificate exists; leaving it in place."
    else
        issue_server_leaf
    fi
    if [ -f "$CERT_DIR/client.crt" ] && [ -f "$CERT_DIR/client.key" ]; then
        log "Client certificate exists; leaving it in place."
    else
        issue_default_client
    fi
    ensure_initial_crl
    publish_copies
    log "Certificates are in $CERT_DIR"
    log "Keep ca.key private. Copy ca.crt to every agent. Leaves are valid for 365 days."
}

backup_ca_material() {
    local stamp dest
    stamp="$(date +%Y%m%d%H%M%S)"
    dest="$CERT_DIR/ca-backup-$stamp"
    mkdir -p "$dest"
    [ -f "$CERT_DIR/ca.crt" ] && mv "$CERT_DIR/ca.crt" "$dest/"
    [ -f "$CERT_DIR/ca.key" ] && mv "$CERT_DIR/ca.key" "$dest/"
    if [ -d "$CA_DIR" ]; then
        mv "$CA_DIR" "$dest/ca"
    fi
    local f
    for f in server.crt server.key client.crt client.key crl.pem; do
        [ -f "$CERT_DIR/$f" ] && mv "$CERT_DIR/$f" "$dest/"
    done
    [ -d "$CERT_DIR/clients" ] && mv "$CERT_DIR/clients" "$dest/clients"
    mkdir -p "$CA_DIR/newcerts"
    log "Previous CA material moved to $dest"
}

init_ca() {
    header "Creating Certificate Authority"
    certs_prepare
    if [ -f "$CERT_DIR/ca.crt" ] || [ -f "$CERT_DIR/ca.key" ]; then
        if [ "${SEAHORSE_CERT_CONFIRM:-}" != "replace-ca" ]; then
            error "A CA already exists at $CERT_DIR. Refusing to replace it. Set SEAHORSE_CERT_CONFIRM=replace-ca to create a new CA."
        fi
        backup_ca_material
    fi
    create_ca
    ensure_ca_db
    issue_server_leaf
    issue_default_client
    ensure_initial_crl
    publish_copies
    warn "A new CA was created. Agents need the new ca.crt before they can connect."
}

reissue_server() {
    header "Re-issuing Server Certificate"
    certs_prepare
    require_ca
    ensure_ca_db
    if [ -f "$CERT_DIR/server.crt" ]; then
        local stamp dest
        stamp="$(date +%Y%m%d%H%M%S)"
        dest="$CA_DIR/prev-server-$stamp.crt"
        cp -f "$CERT_DIR/server.crt" "$dest"
        chmod 644 "$dest"
        log "Previous server certificate saved to $dest"
    fi
    issue_server_leaf
    publish_copies
    log "If cert_pin_sha256 is set, update it to the new server certificate."
}

issue_client_cmd() {
    local cn="${1:-}"
    [ -n "$cn" ] || error "Usage: $0 certs issue-client <common-name>"
    validate_cn "$cn" || error "Common name must be 1-64 characters: letters, digits, dot, underscore, hyphen."
    header "Issuing Client Certificate"
    certs_prepare
    require_ca
    ensure_ca_db
    mkdir -p "$CERT_DIR/clients"
    chmod 700 "$CERT_DIR/clients"
    if [ -f "$CERT_DIR/clients/$cn.crt" ] && [ -f "$CERT_DIR/clients/$cn.key" ] && [ "${SEAHORSE_REISSUE:-}" != "1" ]; then
        log "Client certificate already exists: $CERT_DIR/clients/$cn.crt"
        return 0
    fi
    rm -f "$CERT_DIR/clients/$cn.crt" "$CERT_DIR/clients/$cn.key"
    issue_leaf client "$cn" "$CERT_DIR/clients/$cn.key" "$CERT_DIR/clients/$cn.crt"
    log "Issued client certificate CN=$cn"
    log "  cert: $CERT_DIR/clients/$cn.crt"
    log "  key:  $CERT_DIR/clients/$cn.key"
    log "On the agent, install ca.crt plus this certificate and key as client.crt and client.key."
}

revoke_cert() {
    local cert="${1:-}"
    [ -n "$cert" ] && [ -f "$cert" ] || error "Usage: $0 certs revoke <certificate-file>"
    header "Revoking Certificate"
    certs_prepare
    require_ca
    ensure_ca_db
    write_openssl_cnf "agent"
    if ! openssl verify -no_check_time -CAfile "$CERT_DIR/ca.crt" "$cert" >/dev/null 2>&1; then
        error "Refusing to revoke $cert: it was not issued by $CERT_DIR/ca.crt"
    fi
    import_cert_if_untracked "$cert"
    openssl ca -config "$CA_DIR/openssl.cnf" -batch -revoke "$cert"
    write_crl
}

certs_command() {
    local sub="${1:-ensure}"
    case "$sub" in
        ensure) ensure_certs ;;
        init-ca) init_ca ;;
        reissue-server) reissue_server ;;
        issue-client)
            shift
            issue_client_cmd "${1:-}"
            ;;
        revoke)
            shift
            revoke_cert "${1:-}"
            ;;
        crl) write_crl ;;
        help|-h|--help) certs_usage ;;
        *)
            certs_usage
            error "Unknown certs command: $sub"
            ;;
    esac
}

echo ""
echo "========================================================"
echo "  SecureSeaHorse SIEM v${VERSION} -- Linux Installer"
echo "========================================================"
echo ""

case "${1:-help}" in
    server)    check_prereqs; create_user; install_server ;;
    client)    check_prereqs; install_client ;;
    both)      check_prereqs; create_user; install_server; install_client ;;
    build)     check_prereqs; build_from_source; create_user; install_server; install_client ;;
    certs)
        shift
        certs_command "$@"
        ;;
    uninstall) do_uninstall ;;
    *)
        echo "Usage: sudo $0 {server|client|both|build|certs|uninstall}"
        echo "  server     Install server (requires pre-built binary)"
        echo "  client     Install client agent (requires pre-built binary)"
        echo "  both       Install server and client"
        echo "  build      Build from source then install"
        echo "  certs      Ensure a CA, server leaf, client leaf, and initial CRL"
        echo "  uninstall  Remove all components"
        certs_usage
        exit 0 ;;
esac

echo ""
log "Done."
