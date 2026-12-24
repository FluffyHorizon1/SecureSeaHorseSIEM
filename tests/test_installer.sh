#!/usr/bin/env bash
# What installer/install_linux.sh leaves on a host: files, units, exit status.
#
# Nothing outside a scratch directory is touched and root is not needed. The
# installer runs from a copy of the tree in which only the systemd unit
# directory is replaced, with stand-ins on PATH for the commands that would
# change the machine or start a compiler. The "programs" are placeholders;
# test_pki.sh covers the certificates and the real server and agent.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
STUBS="$WORK/stubs"
TREE="$WORK/tree"
UNITS="$WORK/units"
FAILS=0
CHECKS=0
BUSY_PID=""

on_exit() {
    [ -z "$BUSY_PID" ] || kill "$BUSY_PID" 2>/dev/null
    rm -rf "$WORK"
}
trap on_exit EXIT

die() { echo "test_installer: $*" >&2; exit 2; }

# check <what must hold> <command...>
check() {
    local what="$1"
    shift
    CHECKS=$((CHECKS + 1))
    if "$@" >/dev/null 2>&1; then
        echo "ok: $what"
    else
        echo "FAIL: $what"
        FAILS=$((FAILS + 1))
    fi
}

not() { ! "$@"; }

mkdir -p "$STUBS" "$TREE/server" "$TREE/client"
cp -r "$ROOT/installer" "$TREE/"
cp -r "$ROOT/server/config" "$ROOT/server/feeds" "$ROOT/server/updates" "$TREE/server/"
cp -r "$ROOT/client/config" "$TREE/client/"
INSTALLER="$TREE/installer/install_linux.sh"
sed -i "s#/etc/systemd/system#$UNITS#g" "$INSTALLER"
grep -q "$UNITS/seahorse-server.service" "$INSTALLER" || die "the unit directory was not replaced"
! grep -q '/etc/systemd' "$INSTALLER" || die "the installer copy still names the real unit directory"

stub() {
    printf '#!/bin/sh\n%s\n' "$2" > "$STUBS/$1"
    chmod +x "$STUBS/$1"
}
stub id 'if [ "$1" = "-u" ]; then echo 0; fi'
for c in systemctl useradd userdel chown apt-get yum; do
    stub "$c" "echo \"$c \$*\" >> \"$WORK/commands.log\""
done

# installer <prefix> <arguments...>: output in $OUT, exit status in $RC.
OUT="$WORK/out"
RC=0
installer() {
    local prefix="$1"
    shift
    mkdir -p "$UNITS"
    PATH="$STUBS:$PATH" SEAHORSE_PREFIX="$prefix" bash "$INSTALLER" "$@" >"$OUT" 2>&1 </dev/null
    RC=$?
}

# Placeholder programs, as a finished build would leave them.
built() {
    mkdir -p "$TREE/server/build" "$TREE/client/build"
    printf '#!/bin/sh\necho %s\n' "$1" > "$TREE/server/build/SeaHorseServer"
    printf '#!/bin/sh\necho %s\n' "$1" > "$TREE/client/build/SeaHorseClient"
}

unit_value() { sed -n "s/^$2=//p" "$UNITS/$1.service"; }

# --- Working directories ----------------------------------------------------
# The shipped .conf files name certificates relative to the working directory.
p="$WORK/fresh"
built new
installer "$p" both
check "a fresh install of both programs succeeds" test "$RC" -eq 0
check "the server unit runs in the server directory" \
    test "$(unit_value seahorse-server WorkingDirectory)" = "$p/server"
check "the agent unit runs in the client directory" \
    test "$(unit_value seahorse-client WorkingDirectory)" = "$p/client"

# --- Rules, feeds and sigma directories -------------------------------------
# server.conf names them relative to the server directory. They are installed
# under config/.
conf_value() { sed -n "s/^$2[[:space:]]*=[[:space:]]*\([^[:space:]#]*\).*/\1/p" "$1"; }
conf="$p/server/config/server.conf"
check "rules_file as shipped is the installed rules.conf" \
    cmp "$p/server/$(conf_value "$conf" rules_file)" "$p/server/config/rules.conf"
check "feeds_dir as shipped holds the installed feeds" \
    test -f "$p/server/$(conf_value "$conf" feeds_dir)/malicious_ips.csv"
check "sigma_rules_dir as shipped holds the installed rules" \
    test -f "$p/server/$(conf_value "$conf" sigma_rules_dir)/linux_persistence_cron.yml"
mv "$p" "$WORK/moved"
check "the links still resolve when the tree is restored elsewhere" \
    test -f "$WORK/moved/server/feeds/malicious_ips.csv"
mv "$WORK/moved" "$p"

: > "$p/server/config/feeds/malicious_ips.csv"
installer "$p" server
check "a sample feed the operator emptied stays empty" \
    test -f "$p/server/config/feeds/malicious_ips.csv" -a ! -s "$p/server/config/feeds/malicious_ips.csv"

# What an operator put at those paths is theirs.
q="$WORK/own-paths"
mkdir -p "$q/server/feeds"
echo "mine" > "$q/server/rules.conf"
echo "ip | 203.0.113.7" > "$q/server/feeds/mine.csv"
ln -s /nonexistent/sigma "$q/server/sigma"
installer "$q" server
check "an install over an operator's own paths succeeds" test "$RC" -eq 0
check "an operator's own rules.conf is kept" test "$(cat "$q/server/rules.conf")" = "mine"
check "an operator's own feeds directory is kept" test "$(ls "$q/server/feeds")" = "mine.csv"
check "an operator's own link is kept" test "$(readlink "$q/server/sigma")" = "/nonexistent/sigma"

# --- Upgrade of a 5.1.1 host ------------------------------------------------
# What that installer left: certificates, no crl.pem, a server.conf without
# the newer keys, and a server that is still running.
old_host() {
    local dir="$1" d
    mkdir -p "$dir/certs" "$dir/server/bin" "$dir/server/config" "$dir/server/certs" \
             "$dir/client/bin" "$dir/client/config" "$dir/client/certs"
    make_pair "$dir/certs/ca" "SeaHorse-CA"
    make_pair "$dir/certs/server" "seahorse-server"
    make_pair "$dir/certs/client" "seahorse-client"
    for d in server client; do
        cp "$dir/certs/ca.crt" "$dir/certs/$d.crt" "$dir/certs/$d.key" "$dir/$d/certs/"
        cp "$ROOT/$d/config/$d.conf" "$dir/$d/config/"
        cp "$(command -v sleep)" "$dir/$d/bin/seahorse-$d"
    done
    sed -i '/^mtls_device_bind/d' "$dir/server/config/server.conf"
}
# make_pair <path without extension> <common name> [days]
make_pair() {
    openssl req -x509 -newkey rsa:2048 -nodes -days "${3:-365}" -subj "/CN=$2" \
        -keyout "$1.key" -out "$1.crt" 2>/dev/null || die "openssl could not create $1"
}

u="$WORK/upgrade"
old_host "$u"
"$u/server/bin/seahorse-server" 300 &
BUSY_PID=$!
rm -f "$UNITS"/*
installer "$u" both
check "an upgrade over a running server succeeds" test "$RC" -eq 0
check "the upgrade reaches the end" grep -q "Done\." "$OUT"
check "the server program is replaced" test "$("$u/server/bin/seahorse-server" 2>/dev/null)" = "new"
check "the agent program is replaced" test "$("$u/client/bin/seahorse-client" 2>/dev/null)" = "new"
check "the running server is not disturbed" kill -0 "$BUSY_PID"
check "no temporary file is left next to the programs" \
    test -z "$(find "$u/server/bin" "$u/client/bin" -name '.*')"
check "both units are written" test -s "$UNITS/seahorse-server.service" -a -s "$UNITS/seahorse-client.service"
check "client.conf.new is written" test -f "$u/client/config/client.conf.new"
check "the operator is told to restart the server" grep -q "systemctl restart seahorse-server" "$OUT"
check "the operator is told to restart the agent" grep -q "systemctl restart seahorse-client" "$OUT"
kill "$BUSY_PID" 2>/dev/null
BUSY_PID=""

installer "$WORK/first" both
check "a first install does not ask for a restart" not grep -q "systemctl restart" "$OUT"

# --- Published certificates and keys ----------------------------------------
# Only a command that says so replaces a pair the programs already use.
sums() { (cd "$1" && sha256sum "${@:2}"); }
cn_of() { openssl x509 -in "$1" -noout -subject -nameopt RFC2253 | sed -E 's/.*CN=([^,]*).*/\1/'; }
key_matches() {
    [ "$(openssl x509 -in "$1.crt" -noout -pubkey)" = "$(openssl pkey -in "$1.key" -pubout)" ]
}

c="$WORK/certs-first"
installer "$c" certs
installer "$c" both
check "certificates made before the install are published to the server" \
    cmp "$c/certs/server.key" "$c/server/certs/server.key"
check "certificates made before the install are published to the agent" \
    cmp "$c/certs/client.key" "$c/client/certs/client.key"
check "the first CRL is published" cmp "$c/certs/crl.pem" "$c/server/certs/crl.pem"

# The operator's own server pair, and the certificate of device 7002.
installer "$c" certs issue-client device-7002
make_pair "$c/server/certs/server" "siem.corp.example"
cp "$c/certs/clients/device-7002.crt" "$c/client/certs/client.crt"
cp "$c/certs/clients/device-7002.key" "$c/client/certs/client.key"
installer "$c" certs issue-client device-7003
own=(server/certs/server.crt server/certs/server.key server/certs/ca.crt
     client/certs/client.crt client/certs/client.key client/certs/ca.crt)
before="$(sums "$c" "${own[@]}")"
unchanged() { [ "$(sums "$c" "${own[@]}")" = "$before" ]; }

installer "$c" both
check "a plain upgrade keeps the certificates and keys in use" unchanged
check "a plain upgrade says which it kept" grep -q "Kept $c/server/certs/server.crt" "$OUT"
crl_before="$(cksum < "$c/server/certs/crl.pem")"
installer "$c" certs crl
check "'certs crl' keeps the certificates and keys in use" unchanged
check "'certs crl' publishes the new CRL to the server" cmp "$c/certs/crl.pem" "$c/server/certs/crl.pem"
check "'certs crl' publishes the new CRL to the agent" cmp "$c/certs/crl.pem" "$c/client/certs/crl.pem"
check "the published CRL is a new one" not test "$(cksum < "$c/server/certs/crl.pem")" = "$crl_before"
installer "$c" certs revoke "$c/certs/clients/device-7003.crt"
check "'certs revoke' succeeds" test "$RC" -eq 0
check "'certs revoke' keeps the certificates and keys in use" unchanged
check "'certs revoke' publishes the new CRL" cmp "$c/certs/crl.pem" "$c/server/certs/crl.pem"
installer "$c" certs
check "'certs' keeps the certificates and keys in use" unchanged
rm "$c/certs/client.crt" "$c/certs/client.key"
installer "$c" certs
check "'certs' issues a missing default certificate" test -f "$c/certs/client.crt"
check "and does not put it over the one in use" unchanged
check "but names the command that would" grep -q "certs reissue-client" "$OUT"

# 5.1.1 left no crl.pem. The server cannot read a key that root still owns.
old_host "$WORK/no-crl"
: > "$WORK/commands.log"
installer "$WORK/no-crl" certs reissue-server
check "a reissued key belongs to the service user, CRL or not" \
    grep -q "^chown -R seahorse:seahorse $WORK/no-crl/server/certs" "$WORK/commands.log"

# A key without a certificate is a pending request, not an empty place.
rm "$c/server/certs/server.crt"
before="$(sums "$c" server/certs/server.key)"
installer "$c" both
check "a certificate is not published next to someone else's key" \
    test ! -e "$c/server/certs/server.crt" -a "$(sums "$c" server/certs/server.key)" = "$before"

before="$(sums "$c" client/certs/client.crt client/certs/client.key)"
installer "$c" certs reissue-server
check "'certs reissue-server' publishes the new pair" cmp "$c/certs/server.key" "$c/server/certs/server.key"
check "the published server certificate and key belong together" key_matches "$c/server/certs/server"
check "'certs reissue-server' keeps the agent's pair" \
    test "$(sums "$c" client/certs/client.crt client/certs/client.key)" = "$before"
check "'certs reissue-server' asks for a server restart" grep -q "systemctl restart seahorse-server" "$OUT"

before="$(sums "$c" server/certs/server.crt server/certs/server.key)"
sed -i 's/^device_id = .*/device_id = 7002   # this host/' "$c/client/config/client.conf"
installer "$c" certs reissue-client
check "'certs reissue-client' succeeds" test "$RC" -eq 0
check "'certs reissue-client' publishes the new pair" cmp "$c/certs/client.key" "$c/client/certs/client.key"
check "the published agent certificate and key belong together" key_matches "$c/client/certs/client"
check "it carries the device id in client.conf" test "$(cn_of "$c/client/certs/client.crt")" = "device-7002"
check "'certs reissue-client' keeps the server's pair" \
    test "$(sums "$c" server/certs/server.crt server/certs/server.key)" = "$before"
check "'certs reissue-client' asks for an agent restart" grep -q "systemctl restart seahorse-client" "$OUT"
before="$(sums "$c" "${own[@]}")"
for id in 2147483648 seven; do
    sed -i "s/^device_id = .*/device_id = $id/" "$c/client/config/client.conf"
    installer "$c" certs reissue-client
    check "'certs reissue-client' refuses device_id $id" test "$RC" -ne 0
done
check "and changes nothing" unchanged
ca="$(cksum < "$c/certs/ca.crt")"
SEAHORSE_CERT_CONFIRM=replace-ca installer "$c" certs init-ca
check "so does 'certs init-ca', before it moves the old CA away" \
    test "$RC" -ne 0 -a "$(cksum < "$c/certs/ca.crt")" = "$ca"
sed -i 's/^device_id = .*/device_id = 7001/' "$c/client/config/client.conf"

SEAHORSE_CERT_CONFIRM=replace-ca installer "$c" certs init-ca
check "a confirmed 'certs init-ca' publishes the new CA and pairs" \
    test "$RC" -eq 0 -a "$(sums "$c/certs" ca.crt server.crt server.key)" = "$(sums "$c/server/certs" ca.crt server.crt server.key)"
check "and the agent's" \
    test "$(sums "$c/certs" ca.crt client.crt client.key)" = "$(sums "$c/client/certs" ca.crt client.crt client.key)"
check "and a CRL from the new CA" cmp "$c/certs/crl.pem" "$c/server/certs/crl.pem"
installer "$c" certs
check "no expiry warning for certificates with a year left" not grep -qi "expire" "$OUT"

# An agent host whose files came from the server's CA, and that has a CA of its
# own from a `certs` run. A pair from that one would cut the agent off.
a="$WORK/agent-host"
installer "$a" client
cp "$c/certs/ca.crt" "$c/certs/client.crt" "$c/certs/client.key" "$c/certs/crl.pem" "$a/client/certs/"
agent_files=(client/certs/ca.crt client/certs/client.crt client/certs/client.key client/certs/crl.pem)
before="$(sums "$a" "${agent_files[@]}")"
agent_unchanged() { [ "$(sums "$a" "${agent_files[@]}")" = "$before" ]; }
installer "$a" certs init-ca
check "'certs init-ca' asks before it replaces a CA from another host" test "$RC" -ne 0
check "and keeps the files in use" agent_unchanged
installer "$a" certs
check "'certs' on an agent host keeps the files from the server's CA" agent_unchanged
installer "$a" certs reissue-client
check "'certs reissue-client' refuses to issue from a CA the agent does not use" test "$RC" -ne 0
check "and keeps the pair in use" agent_unchanged
installer "$a" certs crl
check "'certs crl' does not publish the CRL of another CA" agent_unchanged
rm "$a/client/certs/client.crt" "$a/client/certs/client.key"
installer "$a" client
check "a missing pair is not filled in from another CA" test ! -e "$a/client/certs/client.key"
cat "$a/certs/ca.crt" >> "$a/client/certs/ca.crt"
installer "$a" certs reissue-client
check "a ca.crt that lists both CAs is enough" \
    test "$RC" -eq 0 -a "$(sums "$a/certs" client.key)" = "$(sums "$a/client/certs" client.key)"

make_pair "$c/server/certs/server" "siem.corp.example" 10
openssl req -new -key "$c/client/certs/client.key" -subj "/CN=device-7001" -out "$WORK/old.csr" 2>/dev/null
openssl ca -batch -notext -config "$c/certs/ca/openssl.cnf" -startdate 20200101000000Z -enddate 20210101000000Z \
    -in "$WORK/old.csr" -out "$c/client/certs/client.crt" 2>/dev/null || die "openssl could not issue an expired certificate"
for run in "both" "certs" "certs crl"; do
    # shellcheck disable=SC2086 # a command and its subcommand
    installer "$c" $run
    check "'$run' warns about a published certificate with 10 days left" \
        grep -q "$c/server/certs/server.crt expires on" "$OUT"
    check "'$run' warns about an expired published certificate" \
        grep -q "$c/client/certs/client.crt expired on" "$OUT"
done
check "a certificate from this host's CA is renewed here" \
    grep -q "client.crt expired on .*certs reissue-client" "$OUT"
check "a certificate from another CA is not" \
    grep -q "server.crt expires on .*Renew it where it was issued" "$OUT"

# --- Building from source ---------------------------------------------------
# cmake and make stand-ins: cmake fails for a directory in FAIL_CMAKE, make
# leaves the program the real one would, unless told not to.
stub nproc 'echo 1'
stub g++ 'exit 0'
stub cmake 'case "$1" in */"$FAIL_CMAKE") echo "CMake Error (stand-in)" >&2; exit 1 ;; esac'
stub make '[ "$FAIL_MAKE" = 1 ] && exit 2
[ "$FAIL_MAKE" = silent ] && exit 0
case "$PWD" in */server/build) n=SeaHorseServer ;; *) n=SeaHorseClient ;; esac
printf "#!/bin/sh\necho built\n" > "$n"'
stub pg_config '[ "$1" = --includedir ] && echo "$PG_INCLUDE"'
export FAIL_CMAKE=none FAIL_MAKE=0 PG_INCLUDE="$WORK/pg"
mkdir -p "$PG_INCLUDE"
: > "$PG_INCLUDE/libpq-fe.h"

b="$WORK/build"
rm -rf "$TREE/server/build" "$TREE/client/build"
: > "$WORK/commands.log"
installer "$b" build
check "'build' succeeds when both programs build" test "$RC" -eq 0
check "'build' installs the programs it built" test "$("$b/server/bin/seahorse-server")" = "built"
check "'build' installs no package when the headers are there" not grep -q "libpq" "$WORK/commands.log"

# A program of an earlier build must not pass for the new one.
built stale
installer "$WORK/b2" client
FAIL_CMAKE=server installer "$WORK/b2" build
check "'build' fails when the server cannot be configured" test "$RC" -ne 0
check "it does not say that the server was built" not grep -q "Server built" "$OUT"
check "it names the PostgreSQL package that is needed" grep -q "libpq-dev" "$OUT"
check "it installs nothing" test ! -e "$WORK/b2/server"
FAIL_CMAKE=client installer "$WORK/b2" build
check "'build' fails when the agent cannot be configured" test "$RC" -ne 0
FAIL_MAKE=1 installer "$WORK/b2" build
check "'build' fails when the compiler fails" test "$RC" -ne 0
rm -rf "$TREE/server/build" "$TREE/client/build"
FAIL_MAKE=silent installer "$WORK/b2" build
check "'build' fails when a program is missing afterwards" test "$RC" -ne 0

rm "$PG_INCLUDE/libpq-fe.h"
: > "$WORK/commands.log"
installer "$WORK/b3" build
check "missing PostgreSQL client headers are installed for 'build'" \
    grep -qE "install .*libpq-(dev|devel)" "$WORK/commands.log"
check "no message promises a build without PostgreSQL" not grep -q "CSV-only" "$INSTALLER"
: > "$WORK/commands.log"
installer "$WORK/b3" client
check "an agent-only install does not ask for PostgreSQL" not grep -qi "libpq\|postgres" "$WORK/commands.log" "$OUT"

# --- mtls_device_bind in a preserved server.conf ----------------------------
# No such line means enforce, which refuses certificates without a device id.
m="$WORK/bind"
old_host "$m"
sum="$(cksum < "$m/server/config/server.conf")"
installer "$m" server
check "a preserved server.conf without mtls_device_bind gets a warning" \
    grep -q "has no mtls_device_bind line" "$OUT"
check "the warning names the way to reissue certificates" grep -q "issue-client device-<id>" "$OUT"
check "the installer does not edit the preserved server.conf" \
    test "$(cksum < "$m/server/config/server.conf")" = "$sum"
echo "# mtls_device_bind = warn" >> "$m/server/config/server.conf"
installer "$m" server
check "a commented-out line does not count" grep -q "has no mtls_device_bind line" "$OUT"
echo "  mtls_device_bind=enforce" >> "$m/server/config/server.conf"
installer "$m" server
check "no warning once the line is there" not grep -q "has no mtls_device_bind line" "$OUT"
installer "$WORK/m2" server
check "no warning on a first install" not grep -q "has no mtls_device_bind line" "$OUT"

check "the installer can be run as ./installer/install_linux.sh" test -x "$ROOT/installer/install_linux.sh"

echo "test_installer: $((CHECKS - FAILS)) of $CHECKS checks passed"
[ "$FAILS" -eq 0 ]
