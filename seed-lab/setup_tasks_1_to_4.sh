#!/usr/bin/env bash
# =============================================================================
#  SEED DNSSEC Lab - automated Tasks 1 to 4
#
#  Builds a complete chain of trust inside the SEED-lab Docker network:
#
#    Task 1  example.edu (10.9.0.65)  generate ZSK+KSK, sign zone, load into BIND
#    Task 2  edu         (10.9.0.60)  add DS(example.edu), generate keys, sign, load
#    Task 3  root        (10.9.0.30)  add DS(edu), generate keys, sign, load
#    Task 4  local DNS   (10.9.0.53)  configure root KSK as trust anchor, enable
#                                     dnssec-validation, verify the AD flag
#
#  Prerequisites
#    * SEED lab containers running:
#        cd seed-labs/category-network/DNSSEC/Labsetup
#        docker build -t seed-base-image-bind ./base_image && docker compose up -d
#    * BIND tools on the host: sudo apt install -y bind9utils dnsutils
#      (macOS: brew install bind)
#
#  Usage
#    bash seed-lab/setup_tasks_1_to_4.sh            # keys in ~/dnssec_keys
#    KEYDIR=/path/to/keys bash seed-lab/setup_tasks_1_to_4.sh
#
#  On success the script prints the root KSK file - pass it to the validator
#  as --trust-anchor-file so it can validate the lab's private root.
# =============================================================================

set -euo pipefail

KEYDIR="${KEYDIR:-$HOME/dnssec_keys}"
SIG_END="${SIG_END:-20501231000000}"       # signature expiration for dnssec-signzone -e
C_EXAMPLE="example-edu-10.9.0.65"
C_EDU="edu-10.9.0.60"
C_ROOT="root-10.9.0.30"
C_LOCAL="local-dns-10.9.0.53"

SEP="============================================================"
ok()   { echo "  OK   $1"; }
info() { echo "  ->   $1"; }
fail() { echo "  FAIL $1" >&2; exit 1; }

# Restart BIND inside a container with a fresh zone definition.
load_zone() {  # container zone file
    docker exec "$1" bash -c "
cat > /etc/bind/named.conf.seedlabs <<EOF
zone \"$2\" {
    type master;
    file \"/etc/bind/$3\";
};
EOF
named-checkconf /etc/bind/named.conf
pkill named 2>/dev/null; sleep 1; named -u bind; sleep 2
echo BIND_OK" | grep -q BIND_OK
}

echo; echo "$SEP"; echo "  SEED DNSSEC Lab - Tasks 1 to 4"; echo "$SEP"

echo; echo "  Checking prerequisites..."
for c in "$C_EXAMPLE" "$C_EDU" "$C_ROOT" "$C_LOCAL"; do
    docker ps --format '{{.Names}}' | grep -qx "$c" && ok "container $c running" || fail "container $c not running"
done
for tool in dnssec-keygen dnssec-signzone dig; do
    command -v "$tool" >/dev/null || fail "$tool not found (install bind9utils / dnsutils)"
done
ok "BIND tools available"

# ---------------------------------------------------------------- Task 1
echo; echo "$SEP"; echo "  TASK 1 - example.edu (10.9.0.65)"; echo "$SEP"
mkdir -p "$KEYDIR/example.edu"; cd "$KEYDIR/example.edu"
info "generating ZSK (RSASHA256/1024) and KSK (RSASHA256/2048) for example.edu"
dnssec-keygen -a RSASHA256 -b 1024 example.edu >/dev/null
dnssec-keygen -a RSASHA256 -b 2048 -f KSK example.edu >/dev/null
docker cp "$C_EXAMPLE":/etc/bind/example.edu.db . && ok "zone file copied from container"
dnssec-signzone -e "$SIG_END" -S -o example.edu example.edu.db >/dev/null && ok "zone signed -> example.edu.db.signed"
echo "  DS record for example.edu:"; sed 's/^/     /' dsset-example.edu.
docker cp example.edu.db.signed "$C_EXAMPLE":/etc/bind/
load_zone "$C_EXAMPLE" example.edu example.edu.db.signed && ok "BIND reloaded with signed zone"
sleep 1
dig @10.9.0.65 www.example.edu A +dnssec +short | grep -q '1\.2\.3\.5' && ok "www.example.edu -> 1.2.3.5 (+RRSIG) served" \
    || info "server answered, but check: dig @10.9.0.65 www.example.edu A +dnssec"

# ---------------------------------------------------------------- Task 2
echo; echo "$SEP"; echo "  TASK 2 - edu (10.9.0.60)"; echo "$SEP"
mkdir -p "$KEYDIR/edu"; cd "$KEYDIR/edu"
cp "$KEYDIR/example.edu/dsset-example.edu." .
docker cp "$C_EDU":/etc/bind/edu.db . && ok "zone file copied"
cat dsset-example.edu. >> edu.db && ok "DS(example.edu) appended to edu zone"
dnssec-keygen -a RSASHA256 -b 1024 edu >/dev/null
dnssec-keygen -a RSASHA256 -b 2048 -f KSK edu >/dev/null && ok "edu keys generated"
dnssec-signzone -e "$SIG_END" -S -o edu edu.db >/dev/null && ok "zone signed -> edu.db.signed"
echo "  DS record for edu:"; sed 's/^/     /' dsset-edu.
docker cp edu.db.signed "$C_EDU":/etc/bind/
load_zone "$C_EDU" edu edu.db.signed && ok "BIND reloaded with signed zone"

# ---------------------------------------------------------------- Task 3
echo; echo "$SEP"; echo "  TASK 3 - root (10.9.0.30)"; echo "$SEP"
mkdir -p "$KEYDIR/root"; cd "$KEYDIR/root"
cp "$KEYDIR/edu/dsset-edu." .
docker cp "$C_ROOT":/etc/bind/root.db . && ok "zone file copied"
cat dsset-edu. >> root.db && ok "DS(edu) appended to root zone"
dnssec-keygen -a RSASHA256 -b 1024 . >/dev/null
dnssec-keygen -a RSASHA256 -b 2048 -f KSK . >/dev/null && ok "root keys generated"
dnssec-signzone -e "$SIG_END" -S -o . root.db >/dev/null && ok "zone signed -> root.db.signed"
ROOT_KSK_FILE="$(grep -l ' 257 ' K.+*.key | head -1)"
ROOT_KSK_FILE="$KEYDIR/root/$ROOT_KSK_FILE"
echo "  Root KSK (trust anchor):"; sed 's/^/     /' "$ROOT_KSK_FILE"
docker cp root.db.signed "$C_ROOT":/etc/bind/
load_zone "$C_ROOT" . root.db.signed && ok "BIND reloaded with signed zone"

# ---------------------------------------------------------------- Task 4
echo; echo "$SEP"; echo "  TASK 4 - local DNS (10.9.0.53) trust anchor"; echo "$SEP"
ROOT_KSK="$(grep ' 257 ' "$ROOT_KSK_FILE" | sed 's/.*DNSKEY 257 3 8 //')"
docker exec "$C_LOCAL" bash -c "
sed -i 's/dnssec-validation.*/dnssec-validation auto;/' /etc/bind/named.conf.options
sed -i '/dnssec-enable/d' /etc/bind/named.conf.options
printf 'trust-anchors {\n    . initial-key 257 3 8 \"%s\";\n};\n' '$ROOT_KSK' > /etc/bind/bind.keys
named-checkconf /etc/bind/named.conf && named-checkconf /etc/bind/bind.keys
kill -HUP \$(pgrep named) 2>/dev/null; sleep 3
echo LOCAL_OK" | grep -q LOCAL_OK && ok "trust anchor installed, dnssec-validation auto"

# ---------------------------------------------------------------- Verify
echo; echo "$SEP"; echo "  VERIFICATION"; echo "$SEP"
sleep 2
dig @10.9.0.53 www.example.edu A +dnssec
if dig @10.9.0.53 www.example.edu A +dnssec | grep -E '^;; flags:' | grep -q ' ad'; then
    echo "$SEP"
    ok "AD flag SET - full chain Root -> edu -> example.edu validated by 10.9.0.53"
    ok "Root trust anchor file: $ROOT_KSK_FILE"
    echo
    echo "  Next:"
    echo "    export SEED_ROOT_KSK=\"$ROOT_KSK_FILE\""
    echo "    bash seed-lab/tamper_demo.sh            # Q5 tampering demonstration"
    echo "$SEP"
else
    echo "$SEP"
    echo "  WARNING: AD flag not set. Debug with:"
    echo "    dig @10.9.0.65 www.example.edu A +dnssec     # must show RRSIG"
    echo "    dig @10.9.0.60 example.edu DS +dnssec        # must show DS"
    echo "    dig @10.9.0.30 edu DS +dnssec                # must show DS"
    echo "    docker exec $C_LOCAL cat /etc/bind/bind.keys"
    echo "$SEP"
    exit 1
fi
