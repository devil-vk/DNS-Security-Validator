#!/usr/bin/env bash
# =============================================================================
#  SEED DNSSEC Lab - tampering demonstration (Q5)
#
#  Part A  baseline: dig + dnssec-validator against the intact lab zone
#  Part B  tamper the example.edu zone WITHOUT re-signing
#            TAMPER=ip     change the A record 1.2.3.5 -> 9.9.9.9 (default)
#            TAMPER=rrsig  corrupt one byte of the RRSIG over the A record
#  Part C  query the tampered data with dig and with dnssec-validator
#  Part D  analysis, then the original zone is restored
#
#  Network   10.9.0.53 local validating resolver   10.9.0.30 root
#            10.9.0.60 edu                         10.9.0.65 example.edu
#
#  Usage
#    export SEED_ROOT_KSK=~/dnssec_keys/root/K.+008+NNNNN.key   # printed by setup script
#    bash seed-lab/tamper_demo.sh
#    TAMPER=rrsig bash seed-lab/tamper_demo.sh
#
#  Requires: setup_tasks_1_to_4.sh completed (AD flag set), dig on the host,
#            dnssec-validator installed (pip install -e .) or python3 -m dnssec_validator
# =============================================================================

set -uo pipefail

TAMPER="${TAMPER:-ip}"
FAKE_IP="${FAKE_IP:-9.9.9.9}"
REAL_IP="1.2.3.5"
LOCAL=10.9.0.53; ROOT=10.9.0.30; EDU=10.9.0.60; AUTH=10.9.0.65
C_EXAMPLE="example-edu-10.9.0.65"
C_LOCAL="local-dns-10.9.0.53"
ZONEFILE=/etc/bind/example.edu.db.signed

if command -v dnssec-validator >/dev/null; then DV="dnssec-validator"; else DV="python3 -m dnssec_validator"; fi
TA_OPT=()
if [ -n "${SEED_ROOT_KSK:-}" ] && [ -f "$SEED_ROOT_KSK" ]; then
    TA_OPT=(--trust-anchor-file "$SEED_ROOT_KSK")
else
    echo "NOTE: SEED_ROOT_KSK not set - 'resolve' will use IANA anchors and report the lab root as FAILED."
fi

SEP="============================================================"
SEP2="------------------------------------------------------------"
banner() { echo; echo "$SEP"; echo "  $1"; echo "$SEP"; }
step()   { echo; echo "$SEP2"; echo "  $1"; echo "$SEP2"; echo "  \$ $2"; echo; }
flush()  { docker exec "$C_LOCAL" rndc flush >/dev/null 2>&1 || true; }

restore() {
    echo; echo "  Restoring original zone..."
    docker exec "$C_EXAMPLE" bash -c "
        [ -f $ZONEFILE.bak ] && cp $ZONEFILE.bak $ZONEFILE && rm -f $ZONEFILE.bak
        pkill named; sleep 1; named -u bind; sleep 2" >/dev/null 2>&1
    flush; sleep 1
    dig @$LOCAL www.example.edu A +dnssec | grep -E 'status:|flags:|IN\s+A\s' | sed 's/^/  /'
    echo "  Zone restored."
}
trap restore EXIT

banner "Q5 - DNSSEC tampering detection (SEED lab)   mode: $TAMPER"

# ============================================================ PART A
banner "PART A - Baseline (chain of trust intact)"
flush
step "A1. dig via validating resolver - expect NOERROR and the AD flag" \
     "dig @$LOCAL www.example.edu A +dnssec"
dig @$LOCAL www.example.edu A +dnssec | grep -E 'status:|flags:|IN\s+(A|RRSIG)\s'

step "A2. Q1 validator against the authoritative server (DS from the edu server)" \
     "$DV validate www.example.edu A --nameserver $AUTH --ds-nameserver $EDU"
$DV validate www.example.edu A --nameserver $AUTH --ds-nameserver $EDU --no-color

step "A3. Q2 resolver - iterative from the lab root with the lab trust anchor" \
     "$DV resolve www.example.edu A --root-server $ROOT --nameserver $LOCAL ${TA_OPT[*]:-}"
$DV resolve www.example.edu A --root-server $ROOT --nameserver $LOCAL "${TA_OPT[@]}" --no-color

step "A4. Q3 authenticated denial of existence" \
     "$DV denial nonexistent.example.edu A --nameserver $AUTH --ds-nameserver $EDU"
$DV denial nonexistent.example.edu A --nameserver $AUTH --ds-nameserver $EDU --no-color

step "A5. Q4 key lifecycle of example.edu" \
     "$DV lifecycle example.edu --nameserver $AUTH --ds-nameserver $EDU"
$DV lifecycle example.edu --nameserver $AUTH --ds-nameserver $EDU --no-color

# ============================================================ PART B
banner "PART B - Tampering with the zone (no re-signing, attacker has no private ZSK)"
flush
docker exec "$C_EXAMPLE" cp $ZONEFILE $ZONEFILE.bak
if [ "$TAMPER" = "rrsig" ]; then
    echo "  Corrupting the RRSIG over www.example.edu A (first base64 character flipped)"
    docker exec "$C_EXAMPLE" bash -c "awk '
        /^www\\.example\\.edu\\./ { inwww=1 }
        /^[^ \\t]/ && !/^www\\.example\\.edu\\./ { inwww=0 }
        inwww && /RRSIG[ \\t]+A[ \\t]/ { want=1 }
        want && /^[ \\t]+[A-Za-z0-9+\\/=]+[ \\t]*\\)?[ \\t]*\$/ {
            p = match(\$0, /[A-Za-z0-9+\\/]/); c = substr(\$0, p, 1); r = (c == \"A\") ? \"B\" : \"A\"
            \$0 = substr(\$0, 1, p - 1) r substr(\$0, p + 1); want = 0 }
        { print }' $ZONEFILE.bak > $ZONEFILE"
    docker exec "$C_EXAMPLE" bash -c "diff $ZONEFILE.bak $ZONEFILE | sed 's/^/  /'" || true
else
    echo "  Changing www.example.edu A  $REAL_IP -> $FAKE_IP in the signed zone file"
    docker exec "$C_EXAMPLE" sed -i "s/$(echo $REAL_IP | sed 's/\./\\./g')/$FAKE_IP/g" $ZONEFILE
    docker exec "$C_EXAMPLE" bash -c "grep -A1 '^www' $ZONEFILE | sed 's/^/  /'"
fi
docker exec "$C_EXAMPLE" bash -c "pkill named; sleep 1; named -u bind; sleep 2"
echo "  BIND restarted - the tampered zone is now being served (RRSIG NOT regenerated)."

# ============================================================ PART C
banner "PART C - Query and verification after tampering"
step "C1. dig directly at the authoritative server (no validation) - fake data is served" \
     "dig @$AUTH www.example.edu A +dnssec"
dig @$AUTH www.example.edu A +dnssec | grep -E 'status:|flags:|IN\s+(A|RRSIG)\s'

step "C2. dig via the validating resolver - expect SERVFAIL, no AD flag" \
     "dig @$LOCAL www.example.edu A +dnssec"
dig @$LOCAL www.example.edu A +dnssec | grep -E 'status:|flags:|IN\s+(A|RRSIG)\s'

step "C3. dig with CD (checking disabled) - resolver hands back the bogus data, AD absent" \
     "dig @$LOCAL www.example.edu A +dnssec +cd"
dig @$LOCAL www.example.edu A +dnssec +cd | grep -E 'status:|flags:|IN\s+(A|RRSIG)\s'

step "C4. custom validator against the tampered authoritative server - expect INVALID" \
     "$DV validate www.example.edu A --nameserver $AUTH --ds-nameserver $EDU"
$DV validate www.example.edu A --nameserver $AUTH --ds-nameserver $EDU --no-color

step "C5. custom resolver from the lab root - expect FAILED at the answer RRset" \
     "$DV resolve www.example.edu A --root-server $ROOT --nameserver $LOCAL ${TA_OPT[*]:-} --brief"
$DV resolve www.example.edu A --root-server $ROOT --nameserver $LOCAL "${TA_OPT[@]}" --no-color --brief

# ============================================================ PART D
banner "PART D - Analysis"
cat <<EOF
  Domain: www.example.edu   Record: A   Tampering: $TAMPER

  1. Response returned by the resolver
     @$AUTH (authoritative, no validation) : NOERROR with the tampered data
     @$LOCAL (validating resolver)         : SERVFAIL - answer withheld
  2. Accepted or rejected?
     Non-validating path accepts; the validating resolver REJECTS (SERVFAIL).
  3. AD flag
     Before tampering: AD set (data authenticated end-to-end from the root trust anchor).
     After tampering : AD never set - with +cd the bogus data is returned but unauthenticated.
  4. Custom validator verdict
     INVALID - failure point RRSIG_VERIFICATION (step 'RRSIG verified using ZSK').
     DNSKEY retrieval, the DNSKEY self-signature and the DS <-> KSK match all still succeed,
     which isolates the failure to the signature over the modified A RRset.
  5. Why validation fails
     The RRSIG is an RSA-SHA256 signature over the canonical wire form of the A RRset.
     $( [ "$TAMPER" = "rrsig" ] && echo "Flipping a signature byte changes the value that must decrypt to the RRset hash," || echo "Changing the address changes the hashed message, so the stored signature no longer matches," )
     and without the private ZSK the attacker cannot produce a replacement signature.
     Every DNSSEC-aware consumer therefore detects the modification and discards the data.
EOF
