# DNSSEC in one page

Plain DNS answers carry no proof of origin: anyone who can inject a packet - a rogue Wi-Fi
gateway, a cache-poisoning attacker, a compromised nameserver - can hand a client the wrong
address. DNSSEC (RFC 4033-4035) adds **digital signatures** to DNS data so a resolver can
check that a record is exactly what the zone operator published.

## The records

| Record    | Lives in            | Purpose                                                                 |
|-----------|---------------------|-------------------------------------------------------------------------|
| `DNSKEY`  | the zone            | public keys. Flags `257` = KSK (Key Signing Key, has the SEP bit), `256` = ZSK (Zone Signing Key) |
| `RRSIG`   | the zone            | signature over one RRset: type covered, algorithm, labels, TTL, validity window, key tag, signer, signature |
| `DS`      | the **parent** zone | digest (SHA-256 ...) of the child's KSK - the link between zones         |
| `NSEC`    | the zone            | "the next name after X is Y, and X has these types" - proves gaps        |
| `NSEC3`   | the zone            | the same, over hashed names, to prevent zone enumeration                 |
| `CDS` / `CDNSKEY` | the zone    | what the child wants its parent's DS to become (automated rollovers)     |

## The chain of trust

```
trust anchor (root KSK digest, shipped with every validator)
   └─ root DNSKEY RRset  (signed by root KSK)         ── root ZSK signs ──▶ DS for "com"
        └─ com DNSKEY RRset (KSK matches that DS)    ── com ZSK signs  ──▶ DS for "example.com"
             └─ example.com DNSKEY RRset             ── ZSK signs      ──▶ example.com A + RRSIG
```

A validator accepts `example.com A` only if every link holds:

1. the `RRSIG` over the A RRset verifies with an `example.com` DNSKEY (normally the ZSK);
2. the `example.com DNSKEY` RRset verifies with its KSK (the key set is self-signed);
3. that KSK's digest equals a `DS` record served by `com`;
4. the `DS` RRset is itself signed by `com`'s ZSK ... and so on up to the root, whose KSK is
   known out-of-band (the *trust anchor*).

The split between KSK and ZSK exists so that the frequently rotated ZSK never needs a change at
the parent; only a KSK rollover requires publishing a new DS.

## Validation states (RFC 4035 §4.3)

* **Secure** - every link verified; the resolver sets the **AD** (Authenticated Data) flag.
* **Insecure** - a parent proved with NSEC/NSEC3 that the child has *no* DS. The child is
  simply unsigned; the answer is returned without AD. (`iith.ac.in` today.)
* **Bogus** - validation was possible and failed: broken signature, expired signature, DS that
  matches no key. The resolver returns **SERVFAIL** and withholds the data (unless the client
  sets CD, *checking disabled*).
* **Indeterminate** - no trust anchor covers the name.

## Proving non-existence

Signing "nothing" is impossible, so zones sign statements about gaps. For a query `nope.example.com A`:

* **NSEC**: an `NSEC` record `mail.example.com. -> www.example.com.` (canonical order) covers
  `nope`; a second one must also cover `*.example.com` so a wildcard could not have answered.
* **NSEC3**: names are hashed (`SHA-1(salt + name)` iterated). The zone proves the *closest
  encloser* (`example.com`) exists, that the *next closer* name (`nope.example.com`) hashes into a
  gap, and that `*.example.com` hashes into a gap. With the *opt-out* flag, unsigned delegations
  may be skipped from the chain, giving a weaker (insecure) denial.
* **NODATA** (name exists, type doesn't): the NSEC/NSEC3 record *matching* the name has a type
  bitmap without the requested type.

## Key lifecycle

Keys are rolled periodically (RFC 6781):

* **ZSK pre-publish**: publish the new ZSK, wait for caches to learn it, switch signing, retire the
  old key - multiple ZSKs coexist, only one signs data.
* **KSK double-signature / double-DS**: publish the new KSK, sign the DNSKEY RRset with both, ask
  the parent for a new DS (via CDS/CDNSKEY or the registrar), wait, remove the old key.
* **Algorithm rollover**: both algorithms must be fully deployed before the old one is dropped.

The root's own rollover from KSK-2017 (tag 20326) to KSK-2024 (tag 38696) is visible with
`dnssec-validator lifecycle .`.

## Why tampering is detected

An RRSIG is a signature over the canonical wire form of the whole RRset. Changing one bit of an
address changes the message; the stored signature no longer verifies. Forging a new signature
needs the private ZSK. Substituting one's own DNSKEY needs the private KSK to sign the key set,
*and* a matching DS at the parent - which needs the parent's private ZSK - and so on up to a
trust anchor nobody can change. Stripping the signatures does not help either: the parent's DS
proves the zone is signed, so an unsigned answer is a downgrade and is rejected.
