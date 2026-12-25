# DNS Security Validator — Interview Cheat-Sheet

> A complete, from-scratch study guide for the project in this repo. Read it top to bottom
> once, then use the **Rapid-fire Q&A** and **30-second pitch** sections right before an interview.

---

## 0. THE SINGLE MOST IMPORTANT THING: there is NO Machine Learning in this project

You wrote: *"I'm weak in ML and I used LLM to do it, so explain the ML concepts used."*

There is a mix-up here, and getting it straight will save you in an interview:

- **"I used an LLM to build it"** = you used a coding assistant (Claude/ChatGPT) to *write the code*.
  That is a *development tool*, like using an IDE or Stack Overflow. It is **not** a component of the project.
- **"ML concepts used in the project"** = there are **none**. This project contains **zero** machine
  learning. No training, no datasets, no models, no `scikit-learn`, `tensorflow`, `torch`, `numpy`,
  `pandas`. The only two dependencies are `dnspython` (DNS protocol library) and `cryptography`
  (crypto primitives). I verified this by grepping the whole codebase.

**What this project is actually about:** *applied cryptography* and *network security protocols*
(DNS + DNSSEC). The "math/algorithm" heart is **public-key cryptography, digital signatures, and
hash functions** — NOT statistics or ML.

### If an interviewer asks "what ML did you use here?"
Correct, confident answer:
> "This project doesn't use machine learning — it's a cryptographic protocol validator. DNSSEC
> security comes from digital signatures and a chain of trust, not from any learned model. If it
> *were* reframed as ML, the natural angle would be anomaly detection on DNS traffic, but that's a
> different project. What I built verifies cryptographic signatures deterministically."

### If an interviewer asks "did you use AI/an LLM to write it?"
Honest, strong answer (never lie — they can tell, and they'll ask follow-ups you must be able to answer):
> "I used an LLM as a pair-programmer to accelerate boilerplate and the first draft, then I rewrote,
> tested and hardened it — there are 63 offline tests, and I understand every validation step and
> why each failure lands where it does."
> Then **prove it** by explaining the chain of trust (Section 4) fluently. That's what this
> cheat-sheet makes sure you can do.

So from here on, **"the concepts you need to master" = DNS + DNSSEC + the cryptography behind digital
signatures.** That is what the rest of this document teaches in depth.

---

## 1. The 30-second pitch (memorize this)

> "DNS Security Validator is a DNSSEC auditor I wrote in Python from the RFCs up. Given a domain, it
> validates the DNS chain of trust exactly the way a real validating resolver like BIND or Unbound
> does — it checks that each record's signature verifies, that the signing keys are vouched for by
> the parent zone, all the way up to the IANA root trust anchor. It also resolves names iteratively
> from the root servers validating every hop, proves non-existence of names using NSEC/NSEC3,
> audits a zone's key-rollover lifecycle, and has a tampering lab that modifies signed records six
> different ways to show exactly where and why validation fails. It ships as a CLI, a Python library,
> and a local web dashboard that produces a scored A–F security report."

**One-liner:** *"It's a DNSSEC chain-of-trust validator plus an attack lab that demonstrates why the
signatures can't be forged."*

---

## 2. DNS fundamentals (the foundation — know this cold)

**DNS** = Domain Name System: the distributed database that maps names (`example.com`) to records
(IP addresses, mail servers, etc.). It's a hierarchical, delegated namespace.

### Hierarchy & delegation
```
         . (root)
         |
        com  (TLD — top-level domain)
         |
     example.com   (second-level — the "zone" owner)
         |
     www.example.com
```
- A **zone** is a contiguous portion of the namespace under one administrative control
  (e.g. `example.com` and all names in it that aren't delegated away).
- A **zone cut / delegation** is the boundary where a parent hands control of a child to another
  set of nameservers. The parent stores **NS records** (which servers are authoritative for the
  child) and, with DNSSEC, a **DS record** (a fingerprint of the child's key).
- **Glue records** = A/AAAA records for a child's nameservers, included by the parent so you can
  actually reach them (avoids a chicken-and-egg lookup). The resolver reads glue from the
  *additional* section. → in code: `_glue_addresses()` in `resolver.py`.

### Record types you must name
| Type | Meaning |
|------|---------|
| `A` / `AAAA` | IPv4 / IPv6 address |
| `NS` | nameservers authoritative for a zone |
| `SOA` | Start of Authority — zone's "apex" metadata record; marks a zone's top |
| `CNAME` | alias: "this name is really that name" |
| `TXT`, `MX` | text records / mail exchangers |
| `DNSKEY` | a zone's **public** signing key(s) |
| `RRSIG` | a **signature** over an RRset |
| `DS` | **Delegation Signer** — hash of a child's key, stored in the *parent* |
| `NSEC` / `NSEC3` | authenticated proof that a name/type does **not** exist |
| `CDS` / `CDNSKEY` | child's *request* to the parent to update the DS automatically |

- **RRset** = Resource Record set = all records with the same (name, type, class). DNSSEC always
  signs a *whole RRset*, never individual records. This matters: the signature covers the set.

### Recursive vs iterative resolution (classic interview question)
- **Iterative:** the resolver does the walking itself. Ask a root server → it refers you to the
  `.com` servers → ask them → referral to `example.com` servers → ask them → final answer. Each
  server answers only for what it knows and *refers* you downward. This is what a real recursive
  resolver (8.8.8.8) does internally, and what your `resolver.py` **iterative mode** reimplements.
- **Recursive:** you ask one resolver (8.8.8.8) "just get me the answer" (RD=1, Recursion Desired),
  and it does all the iterative work for you and returns the final answer.
- Your tool's **recursive mode** uses 8.8.8.8 for transport but still walks and validates each zone
  cut itself (via SOA probing) — useful when direct queries to authoritative servers are firewalled.

### Why DNS needs security — the threat (know the story)
Classic DNS is **unauthenticated UDP**. Anyone who can answer faster than the real server, or who is
on-path, can inject a forged reply (**DNS cache poisoning / spoofing**). The famous **Kaminsky
attack (2008)** made this practical. Consequence: you type `yourbank.com` and get sent to an
attacker's IP. **DNSSEC** fixes this by *cryptographically signing* DNS data so forgeries are
detectable. DNSSEC provides **origin authentication + integrity** — it does **NOT** provide
**confidentiality/encryption** (that's DoH/DoT). Memorize that distinction; it's a favorite question.

---

## 3. The cryptography behind DNSSEC (this is your "ML replacement" — master it)

Everything in DNSSEC rests on three cryptographic primitives. If you understand these, you
understand the project.

### 3.1 Asymmetric (public-key) cryptography
- A **key pair**: a **private key** (kept secret by the zone operator) and a **public key**
  (published to the world in a `DNSKEY` record).
- What's computationally hard: deriving the private key from the public key. Security rests on
  problems like integer factorization (RSA) or the elliptic-curve discrete-log problem (ECDSA/EdDSA).

### 3.2 Digital signatures (the core idea — explain this clearly)
A digital signature proves *"this exact data was authorized by the holder of the private key, and
hasn't been altered."*

- **Signing (zone operator, offline, with private key):**
  1. Take the RRset and serialize it into **canonical wire form** (a deterministic byte layout:
     owner name lowercased, type, class, TTL, RDATA, records sorted). Determinism matters — both
     sides must hash the *exact same bytes*.
  2. Hash those bytes (e.g. SHA-256).
  3. Encrypt/transform the hash with the **private key** → that's the **RRSIG**.
- **Verifying (your validator / any resolver, with the public key):**
  1. Rebuild the same canonical wire form of the received RRset.
  2. Hash it the same way.
  3. Use the **public key (DNSKEY)** to check the RRSIG against that hash.
  4. Match → data is authentic and unmodified. Mismatch → tampered or wrong key.

**Why an attacker can't forge:** they can change the data, but to produce a matching RRSIG they'd
need the **private key**, which they don't have. If they change one bit of the IP, the hash changes,
and the old signature no longer verifies. **This is the single most important sentence in the whole
project** — it's literally point 5 of your tamper lab's `analysis_text()`.

In code: `dns.dnssec.validate_rrsig(rrset, sig, keys)` does the actual math; your `verify_rrsig()` in
`validator.py` wraps it and *classifies why it failed*.

### 3.3 Cryptographic hash functions
- A one-way function: easy to compute `H(data)`, infeasible to reverse or to find two inputs with
  the same hash (**collision resistance**).
- DNSSEC uses **SHA-256** (sometimes SHA-384) for:
  - the digest inside a signature,
  - the **DS record** (`DS = hash(child's KSK)` — a short fingerprint of the key),
  - **NSEC3** owner names (hashing the domain names so you can't enumerate the zone).

### 3.4 The specific algorithms (be able to name them)
| Algorithm number | Name | Family | Notes |
|---|---|---|---|
| 8 | RSASHA256 | RSA + SHA-256 | most common; keys ~2048-bit. Root uses this. |
| 13 | ECDSAP256SHA256 | Elliptic Curve (P-256) | smaller keys/signatures, modern default |
| 14 | ECDSAP384SHA384 | Elliptic Curve (P-384) | stronger |
| 15 | ED25519 | Edwards-curve (EdDSA) | newest, fast, compact |
| 5 / 7 | RSASHA1 variants | **deprecated** (RFC 8624) | your audit flags these as weak |

- **RSA vs ECDSA:** ECDSA gives equivalent security with *far smaller* keys and signatures (a P-256
  key ≈ RSA-3072 in strength but a fraction of the size) → smaller DNS packets. That's why your
  tamper lab's *attacker* uses ECDSA P-256 (`ec.generate_private_key(ec.SECP256R1())`).
- In `lifecycle.py`, `key_bits()` computes RSA modulus length from the RFC 3110 exponent-length
  prefix, and returns fixed sizes for EC/EdDSA (256/384/456).

### 3.5 Key tag
- A **key tag** is a 16-bit checksum of a DNSKEY — a short *non-unique* identifier (like a fingerprint
  short-hash) used to quickly say "the RRSIG was made by *this* key" without carrying the whole key.
  `dns.dnssec.key_id(dnskey)` computes it → your `key_tag()` helper. Collisions are possible, which
  is why your `verify_rrsig` matches on **(key_tag AND algorithm)**, not key_tag alone.

---

## 4. DNSSEC chain of trust (THE centerpiece — you MUST be fluent here)

### 4.1 The two key types (KSK vs ZSK) — classic question
A zone has (usually) two kinds of keys. **Why two?** Operational flexibility.
- **ZSK (Zone Signing Key):** signs the actual zone data (A, MX, etc.). Used constantly, so it's
  smaller and rolled (replaced) frequently. Flag bits = 256.
- **KSK (Key Signing Key):** signs *only the DNSKEY RRset* (i.e. it vouches for the ZSKs). It's the
  key whose hash the parent publishes as the DS. Bigger, rolled rarely. Flag bit = 257 (the **SEP**
  — Secure Entry Point — bit is set). → in code: `KSK_FLAG = 0x0001`, `is_ksk()`.
- **CSK (Combined Signing Key):** a single key doing both jobs. Your lifecycle analyzer detects this.

**The split means:** you can roll the busy ZSK freely *without ever touching the parent*, because the
parent only points at the KSK. Only a KSK roll requires coordinating a DS update with the parent.

### 4.2 The chain, link by link (draw this on a whiteboard)
```
          IANA ROOT TRUST ANCHOR  (hard-coded DS: key tags 20326 / 38696)
                     │  the root KSK's hash must equal this anchor
   root zone:   KSK ─┤signs▶ DNSKEY RRset ─ZSK signs▶ (DS for .com) + RRSIG
                     │  parent's DS digest must equal child KSK's hash
   com zone:    KSK ─┤signs▶ DNSKEY RRset ─ZSK signs▶ (DS for example.com) + RRSIG
                     │
   example.com: KSK ─┤signs▶ DNSKEY RRset ─ZSK signs▶ (A record) + RRSIG  ✔ VALID
```
The three cryptographic checks per zone (from `validator.py` docstring):
1. **RRSIG → DNSKEY:** the answer's signature verifies under a published ZSK.
2. **DNSKEY → KSK:** the DNSKEY RRset itself is signed by the KSK (so the ZSK is vouched for).
3. **KSK → DS:** the parent's DS digest matches the KSK (the link upward).

Repeat up the tree until you reach the **root**, whose KSK you trust because its hash is
pre-configured as the **trust anchor** (you *start* trusting it out-of-band, not via DNS). This is a
**PKI-like trust model**, but hierarchical and tied to the DNS delegation structure.

### 4.3 Your validation pipeline — the 6 steps and exact failure stages
This is the most code-specific thing you'll be asked. `validate_records()` runs these in order and
**stops at the first failure**, recording a precise `FailureStage` (`models.py`):

| # | Step | Failure stage if it breaks | What it means |
|---|------|----------------------------|---------------|
| 1 | Answer records retrieved | `NO_ANSWER` | no records for the query |
| 2 | RRSIG present | `MISSING_RRSIG` → status **UNSIGNED** | answer has no signature |
| 3 | DNSKEY retrieved | `MISSING_DNSKEY` | zone published no public key |
| 4 | RRSIG verified using ZSK | `DNSKEY_MISMATCH` / `SIGNATURE_EXPIRED` / `RRSIG_VERIFICATION` | signature check |
| 5 | DNSKEY RRset signed by KSK | `DNSKEY_SELF_SIGNATURE` | KSK doesn't vouch for the keys |
| 6 | DS matched parent | `MISSING_DS` → **UNSIGNED** / `CHAIN_OF_TRUST` | parent link broken |

**The clever bit (talk about this):** `verify_rrsig()` classifies the failure *precisely* before
doing the crypto check. It first checks (a) does a DNSKEY with the RRSIG's key tag **and** algorithm
exist? If not → `DNSKEY_MISMATCH`. (b) Is `inception ≤ now ≤ expiration`? If not → `SIGNATURE_EXPIRED`.
Only if both pass can a failure be blamed on the actual signature math → `RRSIG_VERIFICATION`. This
precise attribution is *why the tamper lab is instructive* — each attack lands at a different stage.

### 4.4 The three security states (RFC 4035 §4.3) — know these three words
- **SECURE:** chain validated — data is authentic. (resolver sets the **AD** = Authenticated Data flag)
- **INSECURE:** the zone legitimately isn't signed, and the parent *proved* there's no DS (with a
  signed NSEC/NSEC3). You can't authenticate the data, but that's expected and allowed — e.g.
  `iith.ac.in` is unsigned. Not an error.
- **BOGUS:** signing was expected but validation *failed* (bad signature, broken chain). A validating
  resolver returns **SERVFAIL** and withholds the data entirely. This is the security win.

The difference between INSECURE and BOGUS is subtle and a great thing to mention: *"an unsigned zone
isn't a failure; a broken signature is."* → `_final_status()` in `resolver.py`.

### 4.5 Trust anchors
- `ROOT_TRUST_ANCHORS` in `validator.py` hard-codes the IANA root DS records: **KSK-2017 (tag 20326)**
  and **KSK-2024 (tag 38696)**. These are the "I trust this because I was told to out-of-band" roots.
- `--trust-anchor` / `--trust-anchor-file` let you override them (DS rdata, DNSKEY rdata, or BIND
  `K.+008+NNNNN.key` files) so you can validate a **private lab root** (the SEED lab). DNSKEYs are
  converted to SHA-256 DS via `dns.dnssec.make_ds()`.

---

## 5. The five analysis modules (the "Q1–Q5" from the original assignment)

Everything reuses the one `DNSSECValidator` core. Architecture principle: **every component is split
into a `fetch` part (network) and a pure part (logic)** so the logic is unit-testable on synthetic
data with no network. Memorize this split — it's your best "good software engineering" talking point.

### Q1 — `validator.py` : Chain-of-trust validation
- Entry: `validate(name, type)` fetches, `validate_records(...)` is the pure 6-step checker above.
- Subtleties you implemented (= impressive talking points):
  - **Signer-based zone detection:** the zone that signs an answer is read from the RRSIG's `signer`
    field, so `www.example.com` is validated with `example.com`'s keys (not guessed from the name).
  - **CNAME chains:** followed hop by hop, each hop validated in its own zone (`_validate_cname_chain`).
  - **`match_ds` with `signer_tags`:** the DS must point at the key that *actually signed the DNSKEY
    RRset* (the Secure Entry Point), RFC 4035 §5.2 — not just any published key.

### Q2 — `resolver.py` : Root-anchored validating iterative resolver
- Starts at the **13 root servers** (hard-coded hints), validates the root DNSKEY against the trust
  anchor, then follows referrals `Root → TLD → authoritative`, validating DS+DNSKEY at **every zone
  cut**.
- Per referral: DS present → verify `RRSIG(DS)` with parent ZSK, fetch child DNSKEY, verify its KSK
  self-signature, match KSK against DS → **SECURE**. No DS but signed NSEC/NSEC3 proof → **INSECURE**
  (children inherit). No DS, no proof → **BOGUS**.
- **Zone-bridging subtlety (your best resolver talking point):** one server often hosts both a
  parent and a child zone (the `.cz` servers also serve `nic.cz`; Cloudflare serves both
  `cloudflare.com` and `www.cloudflare.com`). So a server may answer from a zone *deeper* than the
  one you were referred to. `_responding_zone()` detects the real responding zone from the RRSIG
  signer, and `_bridge()` validates every intermediate zone cut you skipped. The printed path shows
  the *real* cuts: `Root → .in → ac.in → iith.ac.in`.
- **Graceful fallback:** if root servers are unreachable (firewalled), it auto-degrades to recursive
  mode through 8.8.8.8.

### Q3 — `denial.py` : Authenticated denial of existence (NSEC / NSEC3)
- **The problem:** how do you *sign* "this name doesn't exist"? You can't sign on-demand (the private
  key is offline, and signing per-query invites attacks). **Solution:** pre-sign statements about the
  *gaps* between names that *do* exist.
- **NSEC:** each existing name gets an NSEC record pointing to the *next* existing name in canonical
  order, plus a **type bitmap** of which types it has. To prove `mail.example.com` doesn't exist, show
  a signed NSEC whose interval `(owner, next)` brackets it. To prove a *type* doesn't exist (NODATA),
  show the NSEC whose owner == the name but whose bitmap lacks the type. The chain wraps around at the
  zone apex. → `nsec_covers()` (canonical-order interval test with wrap-around), `bitmap_has_type()`.
  - **Weakness of NSEC:** it lets anyone *walk the whole zone* (enumerate every name) by following the
    "next" pointers. → that's why NSEC3 exists.
- **NSEC3:** same idea but over **hashes** of names (SHA-1 with a salt and iteration count), so you
  can't trivially enumerate the zone. Uses **base32hex** encoding for the hashed owner names
  (`b32hex()`, `nsec3_hash_name()`).
  - **NXDOMAIN proof (RFC 5155 §8.3, the hard part):** the *closest-encloser proof* —
    (1) find the deepest ancestor that exists (**closest encloser**), (2) prove the **next closer**
    name (one label down) is covered by an NSEC3 gap, (3) prove the **wildcard** `*.<closest encloser>`
    is also absent (otherwise it could have synthesized an answer). → `_closest_encloser()`, `_check_nsec3()`.
  - **Opt-out:** an NSEC3 flag letting unsigned delegations be skipped (common in big TLDs like `.com`);
    an opt-out-covered denial is *insecure but acceptable*. → `rd.flags & 0x01`.
- **"Black lies" (Cloudflare):** instead of real NSEC gaps, Cloudflare signs a minimal NSEC on the fly
  claiming the name exists but with an almost-empty type bitmap — a compact NODATA-style answer. Your
  code handles this.
- **Crucial:** both the **signature** over the NSEC/NSEC3 *and* its **coverage** of the query name
  must check out before the proof is `VALID` (`proof_status` property in `models.py`).

### Q4 — `lifecycle.py` : Key lifecycle / rollover audit
- Builds a `KeyInfo` per DNSKEY: role (KSK/ZSK/CSK), algorithm, bit-length, key tag, whether it signs
  the DNSKEY set, whether it signs zone data, whether a parent DS matches it.
- **Key rollover (why it matters):** you must periodically replace keys without breaking validation
  for resolvers that have old data cached. Two standard methods (RFC 6781):
  - **ZSK — pre-publish:** publish the new ZSK *before* using it, wait for caches, then switch signing
    to it, then remove the old one. Detected by "only one ZSK actually signs data" while multiple exist.
  - **KSK — double-DS (double-signature):** publish the new KSK and get its DS into the parent
    alongside the old one, wait, then retire the old. Detected by "DS published for every KSK."
- Statuses it classifies: `STABLE`, `KSK/ZSK/Algorithm Rollover in Progress`, `DS MISMATCH`,
  `DS NOT PUBLISHED` (island of security), `SIGNATURES EXPIRED`, `UNSIGNED`.
- **CDS/CDNSKEY (RFC 7344/8078):** the child's way to *tell the parent* "please update my DS to this"
  automatically, instead of a manual out-of-band process.
- Great demo: `lifecycle .` on the root shows the real **KSK-2017 → KSK-2024 rollover** in progress.

### Q5 — `tamper.py` : The tampering lab (your "demonstration of why it works")
- `snapshot()` fetches the genuine records **once**; every scenario mutates a copy and runs it through
  the *same* `validate_records()`. Six scenarios, each failing at a **predicted** stage:

| Scenario | Attacker action | Fails at | Why |
|---|---|---|---|
| `baseline` | nothing | — (VALID) | control |
| `tamper-ip` | change A record, keep RRSIG | `RRSIG_VERIFICATION` | hash of data changed, old sig won't verify |
| `corrupt-rrsig` | flip a signature byte | `RRSIG_VERIFICATION` | signature no longer matches |
| `strip-rrsig` | remove the RRSIG (downgrade) | `MISSING_RRSIG` | DS proves zone *is* signed → unsigned answer rejected |
| `forged-signature` | re-sign fake IP with attacker's **own** key | `DNSKEY_MISMATCH` | attacker's key tag isn't in the zone's DNSKEY set |
| `forged-chain` | swap in attacker's **own KSK+ZSK** and re-sign everything | `CHAIN_OF_TRUST` | attacker's KSK verifies its own sigs, but its hash ≠ the parent's DS |
- **The punchline (the whole project in one idea):** the attacker's forged data is *cryptographically
  self-consistent* (they used real ECDSA keys from the `cryptography` library and `dns.dnssec.sign()`).
  It fails anyway — not at the signature, but at **the chain**: they can't get the parent to publish a
  DS for their key without controlling the parent zone. **Every escape route is closed by the chain
  of trust ending at the root anchor.** The last three scenarios failing at *progressively higher*
  stages is the elegant part.
- `TamperedServer`: a tiny `socketserver.ThreadingUDPServer` that serves the fake IP with the
  *original* RRSIG when the client sets the DO bit, and forwards DNSKEY/DS queries upstream unchanged
  — so you can reproduce the attack with real `dig` + your CLI pointed at `127.0.0.1:5335`, the same
  as the SEED lab but without Docker.

---

## 6. The audit & scoring layer (`audit.py`, `webui.py`)

- `SecurityAuditor.audit(domain)` runs all five analyses and `score_report()` folds them into a 0–100
  score, an A–F grade, section scores, and a list of `Finding`s with severities (pass/info/warn/fail).
- **Weights:** Chain of trust **40**, Resolution path **20**, Denial **15**, Lifecycle **15**, Tamper **10**.
- **Grades:** A ≥ 90, B ≥ 75, C ≥ 55, D ≥ 30, else F.
- **Key design decision:** a **bogus** chain caps the score at **25** no matter what else passes,
  because a validating resolver SERVFAILs the whole zone — nothing compensates for being unreachable.
- Denial is tested against a *random* `<hex>-does-not-exist.<domain>` name so caches can't help.
- `webui.py` serves a single-page dashboard from the **standard library** `http.server` — **no web
  framework** (no Flask/Django). `GET /api/audit` runs the auditor and returns JSON; the page renders
  client-side. `--html` embeds the JSON as `window.__REPORT__` into the same page → a self-contained
  report that shares the renderer with the live dashboard.

---

## 7. Architecture & design decisions (your software-engineering story)

| Decision | Why (say this) |
|---|---|
| **fetch / pure split** in every module | pure logic is unit-testable offline on synthetic signed zones — no flaky network tests |
| **plain dataclasses** (`models.py`) with `.to_dict()` | one result object renders as text, JSON, or feeds the web UI; easy to assert on in tests |
| **one shared `DNSSECValidator` core** | resolver, denial, lifecycle, tamper all reuse the same crypto checks → consistency, less duplication |
| **thin `DNSClient` transport** | target server/port/DNSSEC flags configured in one place; point it at 8.8.8.8, a root server, the SEED lab, or the local tampered server without touching logic |
| **DO bit + EDNS 4096 + UDP→TCP fallback** | DNSSEC records are large; must request them (DO bit) and handle truncation (TC flag → retry over TCP) |
| **stdlib-only web server** | zero framework dependencies; easy to run and audit |
| **63 offline tests** | generates a real KSK/ZSK pair, signs a synthetic zone, and asserts on *every* failure stage |

- **`DNSClient.query()`** sets `want_dnssec=True` (the **DO bit**, "DNSSEC OK") so RRSIG/NSEC/DS come
  back; `payload=4096` is **EDNS0** advertising a bigger UDP buffer; on a truncated (**TC**) response it
  retries over **TCP**. Be ready to explain all three acronyms: DO, EDNS, TC.

---

## 8. Rapid-fire interview Q&A (drill these)

**Q: What problem does DNSSEC solve?**
A: DNS replies are unauthenticated, so they can be spoofed/cache-poisoned (Kaminsky). DNSSEC adds
digital signatures so a resolver can detect forged or modified records. It gives authentication and
integrity, **not** encryption.

**Q: Does DNSSEC encrypt DNS?**
A: No. It signs, it doesn't encrypt. Confidentiality is DoH/DoT's job.

**Q: Walk me through validating `www.example.com`.**
A: Fetch the A record + its RRSIG. The RRSIG's signer says the zone is `example.com`. Fetch that
zone's DNSKEY set. (1) Verify the A-record RRSIG with a ZSK from that set. (2) Verify the DNSKEY RRset
is signed by the KSK. (3) Fetch the DS for `example.com` from `.com` and confirm it's the hash of that
KSK. Then repeat upward: `.com`'s keys validated by root's DS, root's KSK matched against the
hard-coded IANA trust anchor. All pass → SECURE.

**Q: KSK vs ZSK and why have both?**
A: ZSK signs zone data (small, rolled often); KSK signs only the DNSKEY set and is what the parent's
DS points to (big, rolled rarely). Splitting them lets you roll the busy ZSK freely without ever
coordinating with the parent.

**Q: What's a DS record?**
A: Delegation Signer — a hash of the child's KSK, stored in the **parent** zone and signed by the
parent. It's the cryptographic link across a zone boundary.

**Q: SECURE vs INSECURE vs BOGUS?**
A: SECURE = validated. INSECURE = legitimately unsigned, and the parent proved "no DS" with a signed
NSEC/NSEC3 (allowed). BOGUS = signing expected but validation failed → resolver returns SERVFAIL.

**Q: How do you prove a name does NOT exist?**
A: You can't sign "nothing" on demand, so the zone pre-signs NSEC/NSEC3 records describing the gaps
between names that do exist. NSEC points to the next name in order; NSEC3 does it over salted hashes
so the zone can't be enumerated. For NXDOMAIN you prove the name falls in a gap plus the relevant
wildcard is absent (closest-encloser proof).

**Q: NSEC vs NSEC3?**
A: NSEC is simpler but allows zone walking (enumeration). NSEC3 hashes the names (SHA-1 + salt +
iterations) to prevent that, and supports opt-out for unsigned delegations.

**Q: Why can't an attacker just forge a signature?**
A: Signing needs the zone's **private** key, which they don't have. If they change the data, the hash
changes and the old signature fails. If they use their own key, its tag isn't in the zone's DNSKEY
set (`DNSKEY_MISMATCH`). If they publish their own DNSKEY set too, its KSK hash doesn't match the DS
the parent published (`CHAIN_OF_TRUST`) — and they can't change the parent's DS. The root anchor is
configured out-of-band, so there's no way in.

**Q: What's the trust anchor and why is it special?**
A: The root zone's KSK hash, configured out-of-band (hard-coded / shipped with the OS), not learned
via DNS. It's the one key you trust axiomatically; everything else chains up to it.

**Q: What are RRSIG validity windows?**
A: Each RRSIG has an inception and expiration time. Signatures are short-lived (days) and must be
re-signed before they expire; a resolver rejects one outside `inception ≤ now ≤ expiration`
(`SIGNATURE_EXPIRED`). Your lifecycle audit flags soon-to-expire signatures.

**Q: What's a key rollover and how is it done safely?**
A: Periodically replacing a key. ZSK uses pre-publish (publish new, wait for caches, switch, retire
old). KSK uses double-DS (get the new KSK's DS into the parent alongside the old, wait, retire old).
The overlap is why you see two keys during a rollover — which my lifecycle analyzer detects.

**Q: Iterative vs recursive resolution?**
A: Iterative = you walk root→TLD→authoritative following referrals yourself. Recursive = you ask one
resolver to do it all and return the answer. My tool's iterative mode talks to the root servers
directly; recursive mode uses 8.8.8.8 for transport but still validates each zone cut.

**Q: How did you test it without hitting the network?**
A: The pure logic is separated from fetching, so tests generate a real KSK/ZSK pair with the
`cryptography` lib, sign a synthetic zone with dnspython, and assert on every failure stage —
tampered data, corrupted/expired/forged signatures, wrong DS, NSEC/NSEC3 coverage, rollover
classification. 63 offline tests; live tests are opt-in behind an env var.

**Q: Biggest challenge / most interesting bug?** (have a real one ready)
A: The zone-bridging case — a single server answering from a zone deeper than the one I was referred
to (e.g. Cloudflare serving both `cloudflare.com` and `www.cloudflare.com`). Naively I trusted the
referral zone, but I had to detect the *real* responding zone from the RRSIG signer and validate the
skipped intermediate cuts, or the path and the validation keys would be wrong.

---

## 9. Likely "about your code" questions

- **"Why dnspython and the `cryptography` lib — did you implement crypto yourself?"**
  No — rolling your own crypto is a security anti-pattern. I use `dns.dnssec.validate_rrsig()` and
  `dns.dnssec.sign()` for the primitives; my contribution is the *protocol logic*: the chain-of-trust
  orchestration, precise failure attribution, the iterative resolver with zone bridging, the NSEC3
  closest-encloser proofs, lifecycle classification, and the scoring.
- **"Where does the real signature math happen?"** `verify_rrsig()` → `dns.dnssec.validate_rrsig()`.
  My wrapper adds the key-tag/algorithm existence check and the validity-window check so failures are
  classified, not just "failed."
- **"What's canonical form and why does it matter?"** A deterministic byte serialization of the RRset
  (lowercased owner, sorted RDATA, etc.) so signer and verifier hash identical bytes — otherwise valid
  signatures would spuriously fail.
- **"How is the web report self-contained?"** The audit JSON is embedded as `window.__REPORT__` in the
  same HTML page that the live dashboard uses, so one renderer serves both.

---

## 10. Vocabulary quick-reference (don't blank on these)

| Term | One-line meaning |
|---|---|
| RRset | all records sharing (name, type, class); the unit DNSSEC signs |
| RRSIG | the digital signature over an RRset |
| DNSKEY | a zone's public key |
| KSK / ZSK | Key-Signing Key (signs DNSKEYs, matched by DS) / Zone-Signing Key (signs data) |
| DS | Delegation Signer — hash of child KSK, held & signed by the parent |
| SEP | Secure Entry Point — the flag bit marking a KSK |
| key tag | 16-bit checksum identifying a DNSKEY |
| trust anchor | the root key hash trusted out-of-band; top of the chain |
| NSEC / NSEC3 | authenticated proof of non-existence (plain / hashed) |
| opt-out | NSEC3 flag allowing unsigned delegations to be skipped |
| CDS / CDNSKEY | child's automated request to update its DS at the parent |
| AD flag | Authenticated Data — resolver sets it when the chain validated |
| CD flag | Checking Disabled — client asks resolver to skip validation |
| DO bit | DNSSEC OK — client asks for DNSSEC records (via EDNS0) |
| SERVFAIL | what a validating resolver returns for BOGUS data |
| EDNS0 | extension allowing bigger UDP payloads & flags like DO |
| TC flag | Truncated — response too big for UDP → retry over TCP |
| canonical form | deterministic byte layout of an RRset used for signing |
| SECURE/INSECURE/BOGUS | validated / legitimately unsigned / validation failed |

---

## 11. If they push on ML (fallback plan)

If the role genuinely wants ML and your resume implies this project had it, pivot honestly:
> "This specific project is cryptographic, not ML. Where ML *does* fit DNS security is **anomaly
> detection** — classifying malicious domains (DGA detection, fast-flux, tunneling) from traffic
> features. The natural extension would be a model over query features (entropy of the domain
> string, query rate, record-type distribution, TTL patterns). I'd frame it as supervised
> classification on labeled malicious/benign domains — but that's complementary to, not part of,
> what this validator does, which is deterministic signature verification."

Minimum ML literacy to carry that off (one line each):
- **Supervised learning:** learn a mapping from labeled examples (features → label).
- **Classification vs regression:** predict a category vs a number.
- **Train/validation/test split, overfitting:** don't evaluate on data you trained on; a model that
  memorizes training data generalizes poorly.
- **Precision/recall:** for security, recall (catching attacks) often matters more than raw accuracy
  because classes are imbalanced.
- **Features:** the numeric inputs; for DNS, things like domain-name character entropy, length, query
  frequency, NXDOMAIN rate.

But lead with the truth: **this project is applied cryptography.** Own that — it's a *stronger* story
for a security role than a shaky ML claim.
