#!/bin/bash
# =============================================================================
# SecureSeaHorse SIEM v5.1.2 -- Linux Installer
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
#   sudo ./install_linux.sh certs reissue-client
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

VERSION="5.1.2"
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

have_libpq_headers() {
    local dir
    dir="$(pg_config --includedir 2>/dev/null || true)"
    [ -n "$dir" ] && [ -f "$dir/libpq-fe.h" ]
}

# check_prereqs [agent-only]: the agent does not use PostgreSQL.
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
    if [ "${1:-}" = "agent-only" ]; then
        return 0
    fi
    if ! have_libpq_headers; then
        log "Installing PostgreSQL client development headers..."
        if command -v apt-get &>/dev/null; then
            apt-get install -y -qq libpq-dev 2>/dev/null || true
        elif command -v yum &>/dev/null; then
            yum install -y -q libpq-devel 2>/dev/null || true
        fi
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
    # Separate commands: set -e ignores a failure on the left of &&, and an
    # older program in build/ would then be installed as the new one.
    if ! cmake "$SCRIPT_DIR/server" -DCMAKE_BUILD_TYPE=Release; then
        error "The server cannot be configured; see the CMake error above. It needs the development files of OpenSSL 3 and of the PostgreSQL client: libpq-dev (Debian, Ubuntu) or libpq-devel (RHEL). A host that only runs the agent does not need them: build client/ on its own, then run '$0 client'."
    fi
    make -j"$(nproc)"
    log "Server built. Building client..."
    cd "$CLIENT_BUILD"
    cmake "$SCRIPT_DIR/client" -DCMAKE_BUILD_TYPE=Release
    log "Compiling..."
    make -j"$(nproc)"
    cd "$SCRIPT_DIR"
    [ -f "$SERVER_BUILD/SeaHorseServer" ] || error "The build left no $SERVER_BUILD/SeaHorseServer."
    [ -f "$CLIENT_BUILD/SeaHorseClient" ] || error "The build left no $CLIENT_BUILD/SeaHorseClient."
    log "Build complete."
}

# Rename the new program into place. Copying onto the program of a running
# service fails with "Text file busy". Sets PROGRAM_REPLACED.
install_program() {
    local src="$1" dest="$2"
    if [ -e "$dest" ]; then
        PROGRAM_REPLACED=1
    fi
    copy_atomic "$src" "$dest" 750
}

install_server() {
    header "Installing Server"
    PROGRAM_REPLACED=0
    ensure_prefix
    mkdir -p "$PREFIX/server/bin" "$PREFIX/server/config/feeds" \
             "$PREFIX/server/certs" "$PREFIX/server/scripts" \
             "$PREFIX/server/logs" "$PREFIX/server/data"

    if [ -f "$SCRIPT_DIR/server/build/SeaHorseServer" ]; then
        install_program "$SCRIPT_DIR/server/build/SeaHorseServer" "$PREFIX/server/bin/seahorse-server"
    else
        warn "Server binary not found in build/. Run with 'build' option first."
    fi

    if [ ! -f "$PREFIX/server/config/server.conf" ]; then
        cp "$SCRIPT_DIR/server/config/server.conf" "$PREFIX/server/config/"
        log "Installed default server.conf"
    else
        cp "$SCRIPT_DIR/server/config/server.conf" "$PREFIX/server/config/server.conf.new"
        warn "Existing server.conf preserved. New saved as server.conf.new"
        # Only a warning: writing "warn" here would switch device binding off
        # without the operator having decided it.
        if ! grep -qE '^[[:space:]]*mtls_device_bind[[:space:]]*=' "$PREFIX/server/config/server.conf"; then
            warn "It has no mtls_device_bind line, which means enforce: agents whose certificate carries no device id (CN=seahorse-client from 5.1.1 and older) are refused after the restart."
            warn "For such a fleet, set mtls_device_bind to warn before restarting, give each agent a certificate ($0 certs issue-client device-<id>), then set it to enforce. See 'Upgrading to 5.1.2' in docs/USER_MANUAL.md."
        fi
    fi
    [ ! -f "$PREFIX/server/config/rules.conf" ] && cp "$SCRIPT_DIR/server/config/rules.conf" "$PREFIX/server/config/"

    # Runtime data: sigma rules, feed samples, USB whitelist, update manifest
    mkdir -p "$PREFIX/server/config/sigma" "$PREFIX/server/updates"
    cp -n "$SCRIPT_DIR/server/config/sigma/"*.yml "$PREFIX/server/config/sigma/" 2>/dev/null || true
    cp -n "$SCRIPT_DIR/server/feeds/"*.csv "$PREFIX/server/config/feeds/" 2>/dev/null || true
    [ ! -f "$PREFIX/server/config/usb_whitelist.csv" ] && cp "$SCRIPT_DIR/server/config/usb_whitelist.csv" "$PREFIX/server/config/" || true
    cp -n "$SCRIPT_DIR/server/updates/manifest.json" "$PREFIX/server/updates/" 2>/dev/null || true

    # server.conf names these relative to the unit's WorkingDirectory. Links,
    # and not absolute values in a new server.conf, also cover a server.conf
    # that an earlier version installed and this one preserves.
    local name
    for name in rules.conf feeds sigma; do
        if [ ! -e "$PREFIX/server/$name" ] && [ ! -L "$PREFIX/server/$name" ]; then
            ln -s "config/$name" "$PREFIX/server/$name"
        fi
    done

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
    warn_expiring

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
    if [ "$PROGRAM_REPLACED" = "1" ]; then
        warn "Server program replaced. A running server keeps using the old one until: systemctl restart seahorse-server"
    else
        log "Server installed. Next: place certs in $PREFIX/server/certs/ then: systemctl enable --now seahorse-server"
    fi
}

install_client() {
    header "Installing Client Agent"
    PROGRAM_REPLACED=0
    ensure_prefix
    mkdir -p "$PREFIX/client/bin" "$PREFIX/client/config" "$PREFIX/client/certs" "$PREFIX/client/logs"

    if [ -f "$SCRIPT_DIR/client/build/SeaHorseClient" ]; then
        install_program "$SCRIPT_DIR/client/build/SeaHorseClient" "$PREFIX/client/bin/seahorse-client"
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
    warn_expiring

    cat > /etc/systemd/system/seahorse-client.service << EOF
[Unit]
Description=SecureSeaHorse SIEM Agent
After=network.target

[Service]
Type=simple
# client.conf names its certificates, its log and its state directory relative
# to this directory.
WorkingDirectory=$PREFIX/client
ExecStart=$PREFIX/client/bin/seahorse-client --config $PREFIX/client/config/client.conf
Restart=always
RestartSec=10
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    if [ "$PROGRAM_REPLACED" = "1" ]; then
        warn "Agent program replaced. A running agent keeps using the old one until: systemctl restart seahorse-client"
    else
        log "Client installed. Next: place certs + set server_ip, then: systemctl enable --now seahorse-client"
    fi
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
    echo "Usage: $0 certs [ensure|init-ca|reissue-server|reissue-client|issue-client <cn>|revoke <cert>|crl]"
    echo "  (no subcommand)   Create the CA only if missing, then any missing leaf and an initial CRL."
    echo "  init-ca           Create a CA. If one exists, set SEAHORSE_CERT_CONFIRM=replace-ca."
    echo "  reissue-server    Issue a new server leaf from the existing CA."
    echo "  reissue-client    Issue a new certificate for this host's own agent (device_id in its client.conf)."
    echo "  issue-client <cn> Issue a client leaf with that common name."
    echo "  revoke <cert>     Revoke a certificate and write a new CRL."
    echo "  crl               Write a CRL from the CA index."
    echo "Server subjectAltName defaults: hostname, localhost, seahorse-server, 127.0.0.1."
    echo "Add names with SEAHORSE_SERVER_SANS=DNS:host.example,IP:10.0.0.5"
    echo "The default client leaf is CN=device-<device_id of the installed client.conf>, or device-7001."
    echo "A published certificate or key is replaced only by reissue-server, reissue-client and init-ca."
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
    ca_files_present || error "CA not found under $CERT_DIR. Run this on the host that holds the CA, or create one: $0 certs"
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

# Which published files this run may replace. A command that is asked to
# replace them sets these. Everything else only fills empty places: the copy in
# use may be a renewed certificate, another device's, or the operator's own key.
REPLACE_CA=0
REPLACE_SERVER=0
REPLACE_CLIENT=0

present() { [ -e "$1" ] || [ -L "$1" ]; }

# Whether the program that reads this directory trusts the CA in CERT_DIR. An
# agent host can hold a CA of its own from an earlier `certs` run while its
# agent uses files from the server's CA. Nothing from the wrong CA works there.
trusts_this_ca() {
    if [ ! -f "$CERT_DIR/ca.crt" ] || ! present "$1/ca.crt"; then
        return 0
    fi
    openssl verify -no_check_time -CAfile "$1/ca.crt" "$CERT_DIR/ca.crt" >/dev/null 2>&1
}

# Called before a pair is reissued, while the one in use is still there.
require_trusted_ca() {
    local dir="$1"
    if [ -d "$dir" ] && ! trusts_this_ca "$dir"; then
        error "$dir/ca.crt is not the CA in $CERT_DIR, so a certificate issued here would be refused. Issue it on the host that holds that CA. Nothing was changed."
    fi
}

# A certificate and its key are published together or not at all.
publish_pair() {
    local dir="$1" name="$2" replace="$3" command="$4"
    local crt="$CERT_DIR/$name.crt" key="$CERT_DIR/$name.key"
    if [ ! -f "$crt" ] || [ ! -f "$key" ]; then
        return 0
    fi
    if ! trusts_this_ca "$dir"; then
        warn "No $name certificate published to $dir: its ca.crt is not the CA in $CERT_DIR."
        return 0
    fi
    if [ "$replace" != "1" ] && { present "$dir/$name.crt" || present "$dir/$name.key"; }; then
        if ! cmp -s "$crt" "$dir/$name.crt" || ! cmp -s "$key" "$dir/$name.key"; then
            log "Kept $dir/$name.crt and $name.key. They differ from $crt. To replace them: $0 $command"
        fi
        return 0
    fi
    copy_atomic "$key" "$dir/$name.key" 600
    copy_atomic "$crt" "$dir/$name.crt" 644
}

publish_ca() {
    local dir="$1"
    if [ ! -f "$CERT_DIR/ca.crt" ]; then
        return 0
    fi
    if [ "$REPLACE_CA" != "1" ] && present "$dir/ca.crt"; then
        if ! cmp -s "$CERT_DIR/ca.crt" "$dir/ca.crt"; then
            log "Kept $dir/ca.crt. It differs from $CERT_DIR/ca.crt."
        fi
        return 0
    fi
    copy_atomic "$CERT_DIR/ca.crt" "$dir/ca.crt" 644
}

# publish_crl replace|missing
publish_crl() {
    local mode="$1" dir
    if [ ! -f "$CERT_DIR/crl.pem" ]; then
        return 0
    fi
    for dir in "$PREFIX/server/certs" "$PREFIX/client/certs"; do
        if [ ! -d "$dir" ] || { [ "$mode" != "replace" ] && present "$dir/crl.pem"; }; then
            continue
        fi
        if trusts_this_ca "$dir"; then
            copy_atomic "$CERT_DIR/crl.pem" "$dir/crl.pem" 644
        else
            warn "No CRL published to $dir: its ca.crt is not the CA in $CERT_DIR."
        fi
    done
    own_server_certs
}

# The server runs as the service user and reads its certificates as that user.
own_server_certs() {
    if [ -d "$PREFIX/server/certs" ] && [ "$(id -u)" -eq 0 ] && id "$SERVICE_USER" &>/dev/null; then
        chown -R "$SERVICE_USER:$SERVICE_USER" "$PREFIX/server/certs"
    fi
}

publish_copies() {
    if [ -d "$PREFIX/server/certs" ]; then
        publish_ca "$PREFIX/server/certs"
        publish_pair "$PREFIX/server/certs" server "$REPLACE_SERVER" "certs reissue-server"
        chmod 600 "$PREFIX/server/certs/"*.key 2>/dev/null || true
        chmod 644 "$PREFIX/server/certs/"*.crt 2>/dev/null || true
    fi
    if [ -d "$PREFIX/client/certs" ]; then
        publish_ca "$PREFIX/client/certs"
        publish_pair "$PREFIX/client/certs" client "$REPLACE_CLIENT" "certs reissue-client"
        chmod 600 "$PREFIX/client/certs/"*.key 2>/dev/null || true
        chmod 644 "$PREFIX/client/certs/"*.crt 2>/dev/null || true
    fi
    publish_crl missing
    own_server_certs
}

# Nothing renews a certificate by itself, and an expired one stops every
# connection, so each run says what is about to run out. Only a certificate
# from the CA on this host can be renewed on this host.
warn_expiring() {
    local crt renew end
    for crt in "$PREFIX/server/certs/ca.crt" "$PREFIX/server/certs/server.crt" \
               "$PREFIX/client/certs/ca.crt" "$PREFIX/client/certs/client.crt"; do
        [ -f "$crt" ] || continue
        case "$crt" in
            */server.crt) renew="Renew it: $0 certs reissue-server" ;;
            */client.crt) renew="Renew it: $0 certs reissue-client" ;;
            *) renew="Replacing the CA means new certificates for the server and every agent." ;;
        esac
        if [ "${crt##*/}" != "ca.crt" ] &&
           ! openssl verify -no_check_time -CAfile "$PREFIX/certs/ca.crt" "$crt" >/dev/null 2>&1; then
            renew="It was not issued by a CA on this host. Renew it where it was issued."
        fi
        if ! end="$(openssl x509 -in "$crt" -noout -enddate 2>/dev/null)"; then
            warn "$crt is not a readable PEM certificate."
        elif ! openssl x509 -in "$crt" -noout -checkend 0 >/dev/null; then
            warn "$crt expired on ${end#notAfter=}. $renew"
        elif ! openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null; then
            warn "$crt expires on ${end#notAfter=}. $renew"
        fi
    done
}

# write_crl replace|missing: whether a CRL that is already published is replaced.
write_crl() {
    local mode="$1"
    certs_prepare
    require_ca
    ensure_ca_db
    write_openssl_cnf "agent"
    local tmp
    tmp="$(mktemp "$CERT_DIR/crl.XXXXXX")"
    openssl ca -config "$CA_DIR/openssl.cnf" -batch -gencrl -out "$tmp"
    chmod 644 "$tmp"
    mv -f "$tmp" "$CERT_DIR/crl.pem"
    publish_crl "$mode"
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
    write_crl missing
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

# Common name of this host's own agent certificate, in DEFAULT_CLIENT_CN.
# mtls_device_bind defaults to enforce and refuses a certificate without the
# device id the agent reports (or with none, like the old shared CN
# seahorse-client). The sample client.conf says 7001.
default_client_cn() {
    local conf="$PREFIX/client/config/client.conf" id=""
    if [ -r "$conf" ]; then
        id="$(sed -n 's/#.*//; s/^[[:space:]]*device_id[[:space:]]*=[[:space:]]*\([^[:space:]]*\).*/\1/p' "$conf" | tail -n 1)"
    fi
    id="${id:-7001}"
    # The agent reads a signed 32-bit number.
    [[ "$id" =~ ^[1-9][0-9]{0,9}$ ]] && [ "$id" -le 2147483647 ] || error "device_id in $conf is '$id', which is not a device number."
    DEFAULT_CLIENT_CN="device-$id"
}

issue_default_client() {
    local cn
    default_client_cn
    cn="$DEFAULT_CLIENT_CN"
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
    default_client_cn
    # A published ca.crt counts too: this host may use a CA kept elsewhere.
    if [ -f "$CERT_DIR/ca.crt" ] || [ -f "$CERT_DIR/ca.key" ] ||
       present "$PREFIX/server/certs/ca.crt" || present "$PREFIX/client/certs/ca.crt"; then
        if [ "${SEAHORSE_CERT_CONFIRM:-}" != "replace-ca" ]; then
            error "A CA already exists at $CERT_DIR or is in use under $PREFIX. Refusing to replace it. Set SEAHORSE_CERT_CONFIRM=replace-ca to create a new CA."
        fi
        backup_ca_material
    fi
    create_ca
    ensure_ca_db
    issue_server_leaf
    issue_default_client
    REPLACE_CA=1
    REPLACE_SERVER=1
    REPLACE_CLIENT=1
    publish_copies
    write_crl replace
    warn "A new CA was created. Agents need the new ca.crt before they can connect."
}

reissue_server() {
    header "Re-issuing Server Certificate"
    certs_prepare
    require_ca
    require_trusted_ca "$PREFIX/server/certs"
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
    REPLACE_SERVER=1
    publish_copies
    if [ -d "$PREFIX/server/certs" ]; then
        log "Restart the server to use it: systemctl restart seahorse-server"
    fi
    log "If cert_pin_sha256 is set, update it to the new server certificate."
}

reissue_client() {
    header "Re-issuing Client Certificate"
    certs_prepare
    require_ca
    require_trusted_ca "$PREFIX/client/certs"
    ensure_ca_db
    default_client_cn
    if [ -f "$CERT_DIR/client.crt" ]; then
        local dest
        dest="$CA_DIR/prev-client-$(date +%Y%m%d%H%M%S).crt"
        cp -f "$CERT_DIR/client.crt" "$dest"
        chmod 644 "$dest"
        log "Previous client certificate saved to $dest. It stays valid until it expires or is revoked."
    fi
    issue_default_client
    REPLACE_CLIENT=1
    publish_copies
    if [ -d "$PREFIX/client/certs" ]; then
        log "Restart the agent on this host to use it: systemctl restart seahorse-client"
    fi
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
    write_crl replace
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
        crl) write_crl replace ;;
        reissue-client) reissue_client ;;
        help|-h|--help) certs_usage; return 0 ;;
        *)
            certs_usage
            error "Unknown certs command: $sub"
            ;;
    esac
    warn_expiring
}

echo ""
echo "========================================================"
echo "  SecureSeaHorse SIEM v${VERSION} -- Linux Installer"
echo "========================================================"
echo ""

case "${1:-help}" in
    server)    check_prereqs; create_user; install_server ;;
    client)    check_prereqs agent-only; install_client ;;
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
