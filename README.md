# DNS Security Validator

[![CI](https://github.com/devil-vk/DNS-Security-Validator/actions/workflows/ci.yml/badge.svg)](https://github.com/devil-vk/DNS-Security-Validator/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A DNSSEC security auditor, written from the RFCs up in Python, that **validates the DNS chain
of trust the way a real validating resolver does** - and then shows what happens when an
attacker tampers with the data. Enter a domain, get one scored report.

```
$ dnssec-validator audit example.com
========================================================================
DNSSEC SECURITY AUDIT  example.com  (A)
========================================================================
Score:   97/100  grade A
Verdict: Strong DNSSEC deployment - the chain of trust, denial proofs and key management all check out.

Sections:
  Chain of trust         [####################] 40/40  VALID
  Resolution path        [####################] 20/20  VERIFIED
  Denial of existence    [####################] 15/15  VALID
  Key lifecycle          [####################] 15/15  VALID
  Tamper detection       [####################] 10/10  DETECTED
```

It ships as a local **web dashboard** (`python app.py`), a CLI (`dnssec-validator`) with
per-analysis commands and JSON/HTML output, a clean Python API, an offline unit-test suite built
on synthetic signed zones, and automation for the [SEED DNSSEC lab](https://github.com/seed-labs/seed-labs)
that reproduces a full "tamper the zone, watch validation fail" experiment.

---

## Run it

```bash
git clone https://github.com/devil-vk/DNS-Security-Validator.git
cd DNS-Security-Validator
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
python app.py                      # opens http://127.0.0.1:8053
```

Type a domain (try `example.com`, then `iith.ac.in` for an unsigned zone and
`www.dnssec-failed.org` for a deliberately broken one). The dashboard runs the whole pipeline
server-side and shows the score ring, findings, and every validation step per section; the
**Download HTML report** button saves a self-contained report.

The same audit from the terminal:

```bash
dnssec-validator audit example.com                       # scored summary
dnssec-validator audit example.com --verbose             # + every step of every section
dnssec-validator audit example.com --html report.html    # + standalone HTML report
dnssec-validator audit example.com --json                # machine-readable
```

### How the score is built

| Section              | Points | What earns them                                                            |
|----------------------|-------:|----------------------------------------------------------------------------|
| Chain of trust       |     40 | the record's RRSIG verifies, the DNSKEY set is KSK-signed, the parent DS matches |
| Resolution path      |     20 | every zone from the root down is SECURE (no insecure delegation, no bogus hop) |
| Denial of existence  |     15 | a random non-existent name gets a signed NSEC/NSEC3 proof that covers it   |
| Key lifecycle        |     15 | stable keys and DS (rollover in progress = 12, DS mismatch/expired = 0)    |
| Tamper detection     |     10 | all five tampering scenarios fail at exactly the predicted step             |

Grades: A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 30, else F. An unsigned zone scores 0; a bogus chain is
capped at 25 (validating resolvers SERVFAIL the whole zone, nothing else can compensate).

---

## What it does

| Command     | Capability                                                                                                   | Standards                 |
|-------------|--------------------------------------------------------------------------------------------------------------|---------------------------|
| `audit`     | **Everything below in one run**, scored and graded, with findings; text / JSON / HTML                        | -                         |
| `web`       | Local **dashboard** for `audit` (`python app.py`), stdlib HTTP server, no framework                          | -                         |
| `validate`  | Chain-of-trust validation of one RRset: `RRSIG -> DNSKEY (ZSK) -> KSK self-signature -> DS in parent`. Pinpoints the exact failing step. | RFC 4033-4035, 8624       |
| `resolve`   | Root-anchored **iterative resolver** (`Root -> TLD -> authoritative`) validating DS/DNSKEY at every zone cut; distinguishes SECURE / INSECURE / BOGUS like RFC 4035 §4.3 | RFC 4035, 5011 anchors    |
| `denial`    | **Authenticated denial of existence**: NSEC and NSEC3 (closest-encloser, next-closer, wildcard, opt-out) with signature verification | RFC 4035 §5.4, RFC 5155   |
| `lifecycle` | **Key lifecycle audit**: key inventory, KSK/ZSK/algorithm rollover detection, DS consistency, CDS/CDNSKEY, signature expiry | RFC 6781, 7344, 8078      |
| `tamper`    | **Tampering lab**: six attack scenarios run through the validator, plus a local nameserver that serves spoofed data with the original signature for `dig` experiments | -                         |

Everything is driven by one reusable validation module, so the resolver, the denial prover, the
lifecycle analyzer and the tampering lab all share the same cryptographic core.

---

## Requirements

Python 3.9+ on Linux, macOS or Windows; runtime dependencies are `dnspython >= 2.6` and
`cryptography >= 41` (`pip install -e ".[dev]"` adds pytest and ruff). No root privileges: the
tool only sends DNS queries (UDP/TCP 53) and binds high ports on localhost for the dashboard
and the tampering server.

---

## Individual analyses

### 1. Validate a record through the chain of trust

```bash
dnssec-validator validate example.com A
```
```
Domain: example.com
Record: A
Zone:   example.com
Answer: 104.20.23.154, 172.66.147.243
DNSSEC Validation: VALID

Steps:
  [ OK ] Answer records retrieved
         104.20.23.154, 172.66.147.243
  [ OK ] RRSIG present
         signed by zone example.com, key tag(s) 34505
  [ OK ] DNSKEY retrieved
         3 ZSK, 1 KSK (KSK tags: 2371)
  [ OK ] RRSIG verified using ZSK
         verified with key tag(s) 34505 (ZSK)
  [ OK ] DNSKEY RRset signed by KSK
         verified with key tag(s) 2371 (KSK)
  [ OK ] DS matched parent
         DS key tag 2371 (digest type 2) matches KSK 2371
```

An unsigned zone is reported as `UNSIGNED` with the failure point `MISSING_RRSIG`; a broken
signature as `INVALID` at `RRSIG_VERIFICATION`; a key that is not in the DNSKEY set as
`DNSKEY_MISMATCH`; a DS that matches no KSK as `CHAIN_OF_TRUST`. CNAME chains are followed and
every hop validated. Subdomains are validated against the *signing zone* found from the RRSIG
signer, not the query name.

### 2. Resolve from the root, validating every hop

```bash
dnssec-validator resolve www.cloudflare.com AAAA
dnssec-validator resolve www.iith.ac.in A --brief        # unsigned zone -> INSECURE (proven by NSEC3)
dnssec-validator resolve example.com A --mode recursive   # walk zone cuts through 8.8.8.8
```

The iterative mode talks to the root servers and follows referrals exactly like BIND or Unbound
would; the referral's `DS + RRSIG(DS)` is verified with the parent's ZSK, the child's `DNSKEY`
RRset with its KSK, and the KSK's digest against that DS. The root is anchored to the IANA
KSK-2017/KSK-2024 trust anchors (`--trust-anchor` / `--trust-anchor-file` override them, e.g. for a
private lab root). A subtlety the tool handles correctly: servers that host both a parent and a
child zone (`.cz` and `nic.cz`, `cloudflare.com` and `www.cloudflare.com`) answer from the deeper
zone, so the resolver detects the responding zone from the RRSIG signer and bridges every
intermediate zone cut - the printed path shows the *real* cuts (`Root -> .in -> ac.in -> iith.ac.in`).

If direct queries to authoritative servers are firewalled, the resolver falls back to
`--mode recursive` automatically.

### 3. Prove that something does not exist

```bash
dnssec-validator denial mail.example.com TXT          # NODATA proven by NSEC
dnssec-validator denial doesnotexist.nic.cz A         # NXDOMAIN proven by NSEC3 closest encloser
```
```
Query: mail.example.com TXT
Result: DOES NOT EXIST (NODATA)
Proof: VALID (NSEC)
Zone:  example.com

Checks:
  [ OK ] Negative response detected
  [ OK ] NSEC retrieved
  [ OK ] RRSIG verified for NSEC mail.example.com.
  [ OK ] DNSKEY RRset signed by KSK
  [ OK ] KSK matched parent DS
  [ OK ] Coverage of query name
         NSEC owner mail.example.com. matches query name and its type bitmap ['RRSIG', 'NSEC', 'TYPE128'] lacks TXT
```

Both the signatures over the NSEC/NSEC3 records **and** their coverage of the query name are
checked: canonical-order interval matching (with wrap-around) for NSEC; the RFC 5155 closest
encloser / next closer / wildcard proof, base32hex hashing and opt-out handling for NSEC3.
Cloudflare-style "black lies" NODATA answers are handled.

### 4. Audit a zone's key lifecycle

```bash
dnssec-validator lifecycle .            # the root: KSK-2017 -> KSK-2024 rollover is visible
dnssec-validator lifecycle example.com
```
```
Domain: .
Status: KSK Rollover in Progress
Observations:
  - Old + new KSK present (2 KSKs: 38696, 20326)
  - DS published for every KSK - double-DS phase, old KSK can be retired
  - Multiple ZSKs present (2: 57780, 8763)
  - Only ZSK 57780 currently signs zone data - pre-publish rollover ...

DNSKEY records:
  Role     Tag  Algorithm           Bits  Signs              DS
  KSK    20326  RSASHA256           2048  DNSKEY             yes
  KSK    38696  RSASHA256           2048  -                  yes
  ZSK     8763  RSASHA256           2048  -                  -
  ZSK    57780  RSASHA256           2048  zone-data          -
```

Statuses: `STABLE`, `KSK Rollover in Progress`, `ZSK Rollover in Progress`, `Algorithm Rollover in
Progress`, `DS MISMATCH`, `DS NOT PUBLISHED`, `SIGNATURES EXPIRED`, `UNSIGNED`.

### 5. Tamper with DNS data and watch validation fail

```bash
dnssec-validator tamper demo example.com
```

Fetches the genuine records once and runs six scenarios through the validator:

| Scenario           | Attacker action                                       | Where validation fails |
|--------------------|-------------------------------------------------------|------------------------|
| `baseline`         | nothing                                               | - (VALID)              |
| `tamper-ip`        | changes the A record, keeps the RRSIG                 | `RRSIG_VERIFICATION`   |
| `corrupt-rrsig`    | flips a byte of the signature                         | `RRSIG_VERIFICATION`   |
| `strip-rrsig`      | removes the RRSIG (downgrade attempt)                 | `MISSING_RRSIG`        |
| `forged-signature` | re-signs the fake record with their own key           | `DNSKEY_MISMATCH`      |
| `forged-chain`     | substitutes their own KSK+ZSK and re-signs everything | `CHAIN_OF_TRUST`       |

Each scenario prints the full step trace and whether the failure landed at the predicted
stage, followed by an analysis of the resolver's behaviour (SERVFAIL, the AD flag, why the
signature cannot be forged).

To repeat the experiment with real tools, start the local tampered nameserver:

```bash
dnssec-validator tamper serve example.com --fake-ip 6.6.6.6            # terminal 1
dig @127.0.0.1 -p 5335 example.com A +dnssec                             # terminal 2: spoofed IP + original RRSIG
dnssec-validator validate example.com A --nameserver 127.0.0.1 --port 5335   # -> INVALID at RRSIG_VERIFICATION
```

### Common options

```
-n, --nameserver IP      resolver or authoritative server to query (default 8.8.8.8)
-p, --port N             its port
--ds-nameserver IP       separate server for DS lookups (the parent's server in a lab)
--trust-anchor TEXT      root DS or DNSKEY rdata (repeatable)
--trust-anchor-file F    BIND K.+008+NNNNN.key / dsset- file with the root key
--json                   machine-readable output
--no-color               plain text
```

Exit codes: `0` secure/valid, `1` bogus/invalid, `2` insecure/unsigned/no proof, `3` error -
suitable for monitoring scripts.

---

## SEED lab: end-to-end tampering demonstration

`seed-lab/` automates the SEED DNSSEC lab so the whole experiment - build a private root,
sign `edu` and `example.edu`, configure a validating resolver, tamper with the zone, observe
`SERVFAIL` and the missing `ad` flag, confirm with this validator - runs from two scripts:

```bash
bash seed-lab/setup_tasks_1_to_4.sh        # keys, signing, DS chain, trust anchor -> "AD flag SET"
export SEED_ROOT_KSK=~/dnssec_keys/root/K.+008+NNNNN.key
bash seed-lab/tamper_demo.sh               # Parts A-D; TAMPER=rrsig for the signature-corruption variant
```

See [seed-lab/README.md](seed-lab/README.md) for the walkthrough and expected output.

---

## How the chain of trust is checked

```
                     IANA root trust anchor (DS 20326 / 38696)
                                   │ digest must match
   .        DNSKEY(KSK) ──signs──▶ DNSKEY RRset ──ZSK signs──▶ DS(com) + RRSIG
                                                                   │ digest must match
   com      DNSKEY(KSK) ──signs──▶ DNSKEY RRset ──ZSK signs──▶ DS(example.com) + RRSIG
                                                                   │ digest must match
   example  DNSKEY(KSK) ──signs──▶ DNSKEY RRset ──ZSK signs──▶ example.com A + RRSIG  ✔
```

For each RRset the validator (1) finds an RRSIG whose key tag/algorithm exists in the zone's
DNSKEY set and whose validity window contains *now*, (2) verifies the signature over the
canonical wire form, (3) verifies the DNSKEY RRset is signed by a key that (4) matches the DS
published by the parent. The failure is attributed to the first step that breaks, which is what
makes the tampering scenarios so instructive.

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/DNSSEC_PRIMER.md](docs/DNSSEC_PRIMER.md).

---

## Python API

```python
from dnssec_validator import SecurityAuditor, DNSSECValidator, ValidatingResolver, DenialProver, LifecycleAnalyzer, TamperLab

report = SecurityAuditor().audit("example.com")           # everything, scored
print(report.score, report.grade, [f.title for f in report.findings])

result = DNSSECValidator().validate("example.com", "A")
print(result.status, result.failure_stage, [s.name for s in result.steps])

path = ValidatingResolver().resolve("www.cloudflare.com", "AAAA")
print(path.status, " -> ".join(path.path_labels))

print(DenialProver().prove("nothere.example.com", "A").proof_status)
print(LifecycleAnalyzer().analyze(".").status)
for scenario in TamperLab().run("example.com"):
    print(scenario.name, scenario.result.status, scenario.result.failure_stage)
```

All results are dataclasses with `.to_dict()` for JSON. See [examples/library_usage.py](examples/library_usage.py).

---

## Project layout

```
app.py              python app.py -> web dashboard
dnssec_validator/
├── audit.py        SecurityAuditor: runs everything, scores it, one AuditReport
├── webui.py        dashboard (stdlib http.server) + standalone HTML report renderer
├── transport.py    DNSSEC-aware DNS client (DO bit, EDNS, UDP -> TCP fallback)
├── validator.py    core chain-of-trust validation, trust anchors            (Q1)
├── resolver.py     root-anchored iterative / recursive validating resolver (Q2)
├── denial.py       NSEC / NSEC3 authenticated denial of existence          (Q3)
├── lifecycle.py    key inventory and rollover / DS-consistency analysis    (Q4)
├── tamper.py       tampering scenarios + local tampered nameserver         (Q5)
├── models.py       result dataclasses (JSON-serialisable)
├── output.py       terminal rendering
└── cli.py          `dnssec-validator` command line
tests/              63 offline tests (synthetic signed zone, scoring, dashboard API) + opt-in live tests
seed-lab/           SEED DNSSEC lab automation (setup + tampering demo)
docs/               architecture notes, DNSSEC primer, sample outputs, original report
examples/           library usage
```

## Testing

```bash
pytest                                   # offline: synthetic ECDSA-signed zone, no network
DNSSEC_NETWORK_TESTS=1 pytest            # + live checks against example.com, nic.cz, ...
ruff check dnssec_validator tests
```

The offline suite generates a KSK/ZSK pair, signs a zone with dnspython, and asserts on every
failure stage (tampered data, corrupted/expired/forged signatures, wrong DS, broken KSK
self-signature, NSEC/NSEC3 coverage, rollover classification, the tampered server).

## Background

This project grew out of the *DNS and DNSSEC* programming assignment of CS6903 Network Security
at IIT Hyderabad (validation module, validating resolver, authenticated denial, key lifecycle
analysis and a SEED-lab tampering experiment). The original report with the lab observations is
in [docs/assignment_report.pdf](docs/assignment_report.pdf). The code here is a full rewrite into
a tested, packaged tool.

## References

* RFC 4033 / 4034 / 4035 - DNS Security Introduction, Resource Records, Protocol Modifications
* RFC 5155 - NSEC3 hashed authenticated denial of existence
* RFC 6781 - DNSSEC operational practices (key rollovers)
* RFC 7344 / 8078 - CDS / CDNSKEY automated delegation maintenance
* RFC 8624 - algorithm implementation requirements
* IANA root trust anchors - https://data.iana.org/root-anchors/
* SEED Labs DNSSEC lab - https://github.com/seed-labs/seed-labs

## License

MIT - see [LICENSE](LICENSE).
