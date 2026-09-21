# Architecture

```
      app.py ──▶ webui.py (dashboard, /api/audit, HTML report) ──┐
                                                                  ▼
            ┌──────────────────────────── cli.py ───────────────────────────────────────┐
            │  audit   web   validate   resolve   denial   lifecycle   tamper {demo,serve}│
            └────┬──────────────┬─────────┬─────────┬──────────┬────────────┬────────────┘
                 ▼              │         │         │          │            │
             audit.py ──────────┼─────────┼─────────┼──────────┼────────────┤  SecurityAuditor runs all five
                                ▼         ▼         ▼          ▼            ▼  and scores them
              validator  resolver   denial    lifecycle      tamper
              (Q1 core)  (Q2)       (Q3)      (Q4)           (Q5)
                    ▲         │         │          │            │
                    └─────────┴─────────┴──────────┴────────────┘
                              every component reuses DNSSECValidator
                                            │
                                            ▼
                                       transport.py
                              DNSClient: DO bit, EDNS 4096, UDP→TCP
                                            │
                                            ▼
                     8.8.8.8 · root servers · authoritative · SEED lab · 127.0.0.1:5335
```

Results are plain dataclasses (`models.py`) rendered by `output.py` (text) or serialised with
`.to_dict()` (JSON). Every analysis is split into a **fetch** part and a **pure** part so the
logic can be unit-tested on synthetic data:

| Component            | Fetches                                      | Pure logic                              |
|----------------------|----------------------------------------------|-----------------------------------------|
| `DNSSECValidator`    | `validate()`                                 | `validate_records()`, `verify_rrsig()`, `match_ds()`, `validate_zone_keys()` |
| `DenialProver`       | `prove()`                                    | `prove_from_response()`, `_check_nsec()`, `_check_nsec3()` |
| `LifecycleAnalyzer`  | `analyze()`                                  | `analyze_records()`                     |
| `TamperLab`          | `snapshot()`                                 | every scenario method                   |
| `ValidatingResolver` | `resolve()`                                  | `_final_status()`, path bookkeeping     |

## Validation pipeline (`validator.py`)

`validate_records(name, rtype, rrset, rrsig, dnskey, dnskey_rrsig, ds)` runs these steps and
stops at the first failure, recording a `FailureStage`:

| # | Step                          | Failure stage                                   |
|---|-------------------------------|-------------------------------------------------|
| 1 | Answer records retrieved      | `NO_ANSWER`                                     |
| 2 | RRSIG present                 | `MISSING_RRSIG` (status `UNSIGNED`)             |
| 3 | DNSKEY retrieved              | `MISSING_DNSKEY`                                |
| 4 | RRSIG verified using ZSK      | `DNSKEY_MISMATCH` / `SIGNATURE_EXPIRED` / `RRSIG_VERIFICATION` |
| 5 | DNSKEY RRset signed by KSK    | `DNSKEY_SELF_SIGNATURE`                         |
| 6 | DS matched parent             | `MISSING_DS` (status `UNSIGNED`) / `CHAIN_OF_TRUST` |

`verify_rrsig()` classifies precisely: before calling the cryptographic check it verifies that a
DNSKEY with the RRSIG's key tag *and* algorithm exists (otherwise `DNSKEY_MISMATCH`) and that
`inception <= now <= expiration` (otherwise `SIGNATURE_EXPIRED`); only then can a failure be
attributed to the signature not matching the data. `match_ds()` compares the DS digest against
`dns.dnssec.make_ds()` of each candidate key, restricted to keys that actually signed the DNSKEY
RRset (RFC 4035 §5.2 - the secure entry point must vouch for the key set).

The zone that signs an answer is taken from the RRSIG **signer** field, so `www.example.com`
is validated with `example.com`'s keys, and each CNAME hop is validated in its own zone.

## Iterative resolver (`resolver.py`)

```
zone = root; servers = root hints; validate root DNSKEY against trust anchors
loop:
    response = query(qname, rtype) @ servers                   (RD=0)
    responding = zone of the RRSIG signer / SOA in the response
    if responding is deeper than zone:  bridge each intermediate zone cut
        (query DS at the current servers; NSEC/NSEC3 bitmap with NS => cut)
    if answer / CNAME:  validate with the responding zone's keys; done (CNAME → restart from root)
    if referral (NS for child in authority):
        DS + RRSIG(DS) present  → verify RRSIG with parent ZSK, fetch child DNSKEY, verify KSK, match DS  → SECURE
        no DS, signed NSEC/NSEC3 proves it → INSECURE (children inherit)
        no DS and no proof                 → BOGUS
        servers = glue A records (or resolve NS names via fallback resolver)
    if NXDOMAIN / NODATA:  hand the response to DenialProver
```

Recursive mode instead walks the zone cuts of the query name through a recursive resolver
(SOA probing for each ancestor), applying the same per-zone validation with DS records fetched
from the resolver.

## Denial of existence (`denial.py`)

* **NSEC NODATA** - an NSEC whose owner equals the query name and whose type bitmap lacks the
  type (and CNAME). Wildcard NODATA (`*.ce` NSEC + covering NSEC) is also accepted.
* **NSEC NXDOMAIN** - an NSEC interval `(owner, next)` covering the query name in canonical
  order (wrap-around at the apex), plus proof that `*.<closest encloser>` is absent.
* **NSEC3** - names are hashed with the record's salt/iterations
  (`dns.dnssec.nsec3_hash`), owners compared as base32hex strings. NXDOMAIN uses the RFC 5155 §8.4
  closest-encloser proof (match CE, cover next closer, cover wildcard; opt-out flag on the
  covering record yields an insecure but acceptable denial). NODATA matches `H(qname)` and checks
  the bitmap.
* Every NSEC/NSEC3 RRset used is signature-verified with the zone's DNSKEY and the zone's keys
  are chained to the parent DS before the proof is called `VALID`.

## Lifecycle (`lifecycle.py`)

Builds a `KeyInfo` per DNSKEY (role from the SEP bit, algorithm, bit length parsed from the RSA
exponent-length prefix or fixed for ECDSA/EdDSA, key tag, whether it signs the DNSKEY RRset,
whether it signs zone data, whether the parent DS matches it) and derives observations:

* `> 1` algorithm → *Algorithm Rollover in Progress*
* `> 1` KSK → *KSK Rollover in Progress*; DS matching one key vs. all (double-DS) is reported
* `> 1` ZSK → *ZSK Rollover in Progress*; pre-publish vs. double-signature is detected from which
  ZSKs actually sign data
* DS matching no key → *DS MISMATCH*; no DS at all → *DS NOT PUBLISHED* (island of security)
* expired / not-yet-valid signatures → *SIGNATURES EXPIRED*; short-lived signatures are flagged
* CDS / CDNSKEY presence, single Combined Signing Key

## Tampering lab (`tamper.py`)

`GenuineRecords` captures the answer, its RRSIG, the zone's DNSKEY RRset with its RRSIG and the
parent DS. Scenarios replace one of those pieces and call `validate_records()`; the attacker's
keys are real ECDSA P-256 pairs generated with `cryptography`, and their signatures are produced
with `dns.dnssec.sign()` - the forged data is cryptographically self-consistent, which is exactly
why the failures land at `DNSKEY_MISMATCH` and `CHAIN_OF_TRUST` rather than at the signature.

`TamperedServer` is a `socketserver.ThreadingUDPServer` that answers the tampered name with the
fake address and the original RRSIG (when the client set DO) and forwards everything else to the
upstream resolver unchanged, so `dnssec-validator validate --nameserver 127.0.0.1 --port 5335`
can fetch the genuine DNSKEY/DS through it and reject the answer - the same workflow as the
SEED-lab experiment without Docker.

## Trust anchors

`ROOT_TRUST_ANCHORS` holds the IANA KSK-2017 (20326) and KSK-2024 (38696) DS records.
`--trust-anchor` / `--trust-anchor-file` accept DS rdata, DNSKEY rdata or BIND `K.+008+NNNNN.key`
files (DNSKEYs are converted to SHA-256 DS), so a private lab root can be validated.

## Audit and dashboard (`audit.py`, `webui.py`)

`SecurityAuditor.audit(domain)` runs, in order: `validate`, `resolve`, `denial` (for a random
`<hex>-does-not-exist.<domain>` label so caches cannot help), `lifecycle` (on the signing zone
found by validation) and, when the baseline is VALID, the tampering scenarios. `score_report()`
is pure: it turns the five results into `SectionScore`s (40/20/15/15/10 points), a list of
`Finding`s with severities, a 0-100 score, a grade and a verdict; a bogus chain caps the score
at 25.

`webui.py` serves a single-page dashboard from `http.server.ThreadingHTTPServer` - no web
framework. `GET /api/audit?domain=&type=&tamper=` runs the auditor and returns the report JSON;
the page renders it client-side. `POST /api/render` (and `dnssec-validator audit --html`)
embeds the JSON into the same page as `window.__REPORT__`, producing a standalone HTML report
that shares the renderer with the live dashboard.
