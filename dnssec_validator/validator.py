"""Core DNSSEC validation module (Q1).

This is the reusable building block used by the resolver, the denial-of-
existence prover, the key-lifecycle analyzer and the tampering lab.  It
implements the three cryptographic checks that make up the DNSSEC chain of
trust for one RRset:

1. ``RRSIG -> DNSKEY``  the answer's signature verifies under a published
   zone key (normally the ZSK).
2. ``DNSKEY -> KSK``    the DNSKEY RRset itself is signed by the key-signing
   key, so the ZSK is vouched for by the KSK.
3. ``KSK -> DS``        the parent zone's DS digest matches the KSK, which is
   the link to the parent (and ultimately to the root trust anchor).

The pure logic lives in :meth:`DNSSECValidator.validate_records` so it can be
exercised on synthetic or deliberately tampered data without any network
access; :meth:`DNSSECValidator.validate` fetches live data and delegates to it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

import dns.dnssec
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .models import FailureStage, Status, ValidationResult
from .transport import DNSClient, QueryError, get_rrset, get_rrsig, rrset_to_text, to_name, to_rdtype

# IANA root zone trust anchors (https://data.iana.org/root-anchors/root-anchors.xml)
# KSK-2017 (key tag 20326) and KSK-2024 (key tag 38696).
ROOT_TRUST_ANCHORS = [
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
]

KSK_FLAG = 0x0001   # Secure Entry Point bit -> key is a KSK
ZONE_FLAG = 0x0100  # Zone key bit, set on every DNSKEY used for signing


def root_trust_anchor_rrset() -> dns.rrset.RRset:
    """The root DS records used as the ultimate trust anchor."""
    return trust_anchor_rrset(ROOT_TRUST_ANCHORS)


def parse_trust_anchor(text: str, zone: dns.name.Name = dns.name.root):
    """Turn one trust-anchor line into a DS rdata.

    Accepts a DS rdata (``20326 8 2 E06D...``), a DNSKEY rdata (``257 3 8 AwEAA...``),
    or a full BIND ``K.+008+NNNNN.key`` line (``. IN DNSKEY 257 3 8 AwEAA...``).
    A DNSKEY is converted to its SHA-256 DS.
    """
    tokens = text.split(";")[0].split()
    if not tokens:
        raise ValueError("empty trust anchor")
    for rtype in ("DNSKEY", "DS"):
        if rtype in tokens:
            zone = to_name(tokens[0]) if tokens.index(rtype) >= 1 and tokens[0] not in ("IN",) else zone
            tokens = tokens[tokens.index(rtype) + 1:]
            break
    rdata_text = " ".join(tokens)
    if tokens[0] in ("256", "257") and len(tokens) >= 4:
        dnskey = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DNSKEY, rdata_text)
        return dns.dnssec.make_ds(zone, dnskey, "SHA256")
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, rdata_text)


def trust_anchor_rrset(anchors: Iterable[str], zone: dns.name.Name = dns.name.root) -> dns.rrset.RRset:
    """Build a DS RRset from trust-anchor lines (see :func:`parse_trust_anchor`)."""
    rrset = dns.rrset.RRset(zone, dns.rdataclass.IN, dns.rdatatype.DS)
    for text in anchors:
        rrset.add(parse_trust_anchor(text, zone), ttl=0)
    return rrset


def load_trust_anchor_file(path: str, zone: dns.name.Name = dns.name.root) -> dns.rrset.RRset:
    """Read trust anchors from a file: BIND ``.key`` files, ``dsset-`` files or plain DS/DNSKEY lines."""
    lines = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.split(";")[0].strip()
            if line and ("DNSKEY" in line or "DS" in line or line.split()[0] in ("256", "257") or line[0].isdigit()):
                lines.append(line)
    if not lines:
        raise ValueError(f"no DS or DNSKEY records found in {path}")
    return trust_anchor_rrset(lines, zone)


# ---------------------------------------------------------------------- #
# Small helpers around DNSKEY / RRSIG rdata
# ---------------------------------------------------------------------- #

def key_tag(dnskey) -> int:
    return dns.dnssec.key_id(dnskey)


def is_ksk(dnskey) -> bool:
    return bool(dnskey.flags & KSK_FLAG)


def key_role(dnskey) -> str:
    return "KSK" if is_ksk(dnskey) else "ZSK"


def ksks(dnskey_rrset: Optional[dns.rrset.RRset]) -> List:
    return [k for k in (dnskey_rrset or []) if is_ksk(k)]


def zsks(dnskey_rrset: Optional[dns.rrset.RRset]) -> List:
    return [k for k in (dnskey_rrset or []) if not is_ksk(k)]


def signature_window(rrsig, now: Optional[float] = None) -> Tuple[bool, str]:
    """Check the RRSIG inception/expiration against ``now`` (RFC 4035 §5.3.1)."""
    now = now if now is not None else time.time()
    if now < rrsig.inception:
        return False, f"signature not yet valid (inception {rrsig.inception})"
    if now > rrsig.expiration:
        return False, f"signature expired (expiration {rrsig.expiration})"
    return True, "signature within validity window"


@dataclass
class VerifyOutcome:
    ok: bool
    stage: Optional[FailureStage]
    detail: str
    key_tags: List[int]
    roles: List[str]


def verify_rrsig(
    rrset: dns.rrset.RRset,
    rrsig_rrset: Optional[dns.rrset.RRset],
    dnskey_rrset: Optional[dns.rrset.RRset],
    now: Optional[float] = None,
) -> VerifyOutcome:
    """Verify ``rrset`` against ``rrsig_rrset`` using keys from ``dnskey_rrset``.

    The failure *stage* is classified precisely so callers can report whether
    the problem was a missing signature, a key that is not in the DNSKEY set,
    an expired signature or a genuine cryptographic mismatch (tampered data).
    """
    if rrset is None or len(rrset) == 0:
        return VerifyOutcome(False, FailureStage.NO_ANSWER, "no records to verify", [], [])
    if rrsig_rrset is None or len(rrsig_rrset) == 0:
        return VerifyOutcome(False, FailureStage.MISSING_RRSIG, "no RRSIG covers this RRset", [], [])
    if dnskey_rrset is None or len(dnskey_rrset) == 0:
        return VerifyOutcome(False, FailureStage.MISSING_DNSKEY, "no DNSKEY available for the zone", [], [])

    keys_by_tag: Dict[Tuple[int, int], list] = {}
    for key in dnskey_rrset:
        keys_by_tag.setdefault((key_tag(key), key.algorithm), []).append(key)

    # Pre-checks so that the failure is attributed to the right step.
    candidate_sigs = []
    time_errors = []
    for sig in rrsig_rrset:
        if (sig.key_tag, sig.algorithm) not in keys_by_tag:
            continue
        ok, why = signature_window(sig, now)
        if not ok:
            time_errors.append(f"key tag {sig.key_tag}: {why}")
            continue
        candidate_sigs.append(sig)

    if not candidate_sigs:
        if time_errors:
            return VerifyOutcome(False, FailureStage.SIGNATURE_EXPIRED, "; ".join(time_errors), [], [])
        wanted = ", ".join(f"{s.key_tag}/alg{s.algorithm}" for s in rrsig_rrset)
        have = ", ".join(f"{t}/alg{a}" for (t, a) in keys_by_tag)
        return VerifyOutcome(
            False,
            FailureStage.DNSKEY_MISMATCH,
            f"RRSIG references key tag(s) {wanted} but DNSKEY set only has {have}",
            [], [],
        )

    keys = {dnskey_rrset.name: dnskey_rrset}
    verified_tags: List[int] = []
    roles: List[str] = []
    last_error = ""
    for sig in candidate_sigs:
        try:
            dns.dnssec.validate_rrsig(rrset, sig, keys, now=now)
        except dns.dnssec.ValidationFailure as exc:
            last_error = str(exc) or "signature does not match RRset"
            continue
        verified_tags.append(sig.key_tag)
        for key in keys_by_tag[(sig.key_tag, sig.algorithm)]:
            roles.append(key_role(key))

    if not verified_tags:
        return VerifyOutcome(
            False,
            FailureStage.RRSIG_VERIFICATION,
            f"signature does not match RRset data ({last_error})",
            [], [],
        )
    detail = "verified with key tag(s) " + ", ".join(
        f"{tag} ({role})" for tag, role in zip(verified_tags, roles)
    )
    return VerifyOutcome(True, None, detail, verified_tags, roles)


def match_ds(
    zone: dns.name.Name,
    dnskey_rrset: Optional[dns.rrset.RRset],
    ds_rrset: Optional[dns.rrset.RRset],
    signer_tags: Optional[Iterable[int]] = None,
) -> Tuple[Optional[int], str]:
    """Return the key tag of the first DNSKEY whose digest matches a parent DS.

    When ``signer_tags`` is given only keys that actually signed the DNSKEY
    RRset are eligible - RFC 4035 §5.2 requires the DS to point at the secure
    entry point that vouches for the key set, not merely at any published key.
    """
    if not ds_rrset or len(ds_rrset) == 0:
        return None, "no DS records"
    if not dnskey_rrset:
        return None, "no DNSKEY records"
    signer_tags = set(signer_tags) if signer_tags is not None else None
    unsigned_match = None
    for ds in ds_rrset:
        for key in dnskey_rrset:
            if key_tag(key) != ds.key_tag or key.algorithm != ds.algorithm:
                continue
            if signer_tags is not None and key_tag(key) not in signer_tags:
                unsigned_match = key_tag(key)
                continue
            try:
                computed = dns.dnssec.make_ds(zone, key, ds.digest_type)
            except Exception:
                continue
            if computed.digest == ds.digest:
                return ds.key_tag, (
                    f"DS key tag {ds.key_tag} (digest type {ds.digest_type}) "
                    f"matches {key_role(key)} {key_tag(key)}"
                )
    if unsigned_match is not None:
        return None, (f"DS matches key tag {unsigned_match} but that key did not sign the DNSKEY RRset "
                      f"(signed by {', '.join(map(str, sorted(signer_tags)))})")
    ds_tags = ", ".join(str(ds.key_tag) for ds in ds_rrset)
    key_tags = ", ".join(f"{key_tag(k)} ({key_role(k)})" for k in dnskey_rrset)
    return None, f"no DNSKEY matches DS (DS tags: {ds_tags}; DNSKEY tags: {key_tags})"


# ---------------------------------------------------------------------- #
# The validator
# ---------------------------------------------------------------------- #

class DNSSECValidator:
    """Fetch and validate the DNSSEC chain of trust for a name/type.

    ``client`` is used for all queries; ``ds_client`` (optional) is used only
    for DS lookups.  In the SEED lab the DS record for ``example.edu`` lives on
    the ``edu`` server, not on the ``example.edu`` server, so the two can
    differ.  With a public recursive resolver they are the same.
    """

    def __init__(self, client: Optional[DNSClient] = None, ds_client: Optional[DNSClient] = None,
                 trust_anchors: Optional[dns.rrset.RRset] = None) -> None:
        self.client = client or DNSClient()
        self.ds_client = ds_client or self.client
        self.trust_anchors = trust_anchors or root_trust_anchor_rrset()
        self._dnskey_cache: Dict[dns.name.Name, Tuple[Optional[dns.rrset.RRset], Optional[dns.rrset.RRset]]] = {}

    # -------------------------------------------------------------- #
    # Retrieval
    # -------------------------------------------------------------- #
    def fetch_answer(self, name, rtype):
        """Return ``(message, rrset, rrsig)`` for the queried name/type."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        message = self.client.query(qname, rdtype)
        rrset = get_rrset(message, qname, rdtype, sections=("answer",))
        rrsig = get_rrsig(message, qname, rdtype, sections=("answer",))
        return message, rrset, rrsig

    def fetch_dnskey(self, zone, nameserver: Optional[str] = None):
        """Return ``(dnskey_rrset, rrsig_over_dnskey)`` for ``zone``."""
        zone = to_name(zone)
        cache_key = (zone, nameserver)
        if cache_key in self._dnskey_cache:
            return self._dnskey_cache[cache_key]
        message = self.client.query(zone, dns.rdatatype.DNSKEY, nameserver=nameserver,
                                    recursion_desired=nameserver is None)
        dnskey = get_rrset(message, zone, dns.rdatatype.DNSKEY, sections=("answer",))
        rrsig = get_rrsig(message, zone, dns.rdatatype.DNSKEY, sections=("answer",))
        self._dnskey_cache[cache_key] = (dnskey, rrsig)
        return dnskey, rrsig

    def fetch_ds(self, zone, nameserver: Optional[str] = None):
        """Return ``(ds_rrset, rrsig_over_ds)`` published by the parent of ``zone``."""
        zone = to_name(zone)
        if zone == dns.name.root:
            return self.trust_anchors, None
        message = self.ds_client.query(zone, dns.rdatatype.DS, nameserver=nameserver,
                                       recursion_desired=nameserver is None)
        ds = get_rrset(message, zone, dns.rdatatype.DS)
        rrsig = get_rrsig(message, zone, dns.rdatatype.DS)
        return ds, rrsig

    # -------------------------------------------------------------- #
    # Pure validation (no network) - used by tests and the tamper lab
    # -------------------------------------------------------------- #
    def validate_records(
        self,
        name,
        rtype,
        rrset: Optional[dns.rrset.RRset],
        rrsig: Optional[dns.rrset.RRset],
        dnskey_rrset: Optional[dns.rrset.RRset],
        dnskey_rrsig: Optional[dns.rrset.RRset],
        ds_rrset: Optional[dns.rrset.RRset],
        zone=None,
        now: Optional[float] = None,
    ) -> ValidationResult:
        """Run the full chain-of-trust check over already-retrieved records."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        result = ValidationResult(domain=qname.to_text(omit_final_dot=True) or ".",
                                  rtype=dns.rdatatype.to_text(rdtype))
        result.answers = rrset_to_text(rrset)

        if rrset is None or len(rrset) == 0:
            result.add_step("Answer records retrieved", False, "no records in answer")
            return result.fail(FailureStage.NO_ANSWER, f"no {result.rtype} records for {result.domain}")
        result.add_step("Answer records retrieved", True, ", ".join(result.answers))

        if rrsig is None or len(rrsig) == 0:
            result.add_step("RRSIG present", False, "answer is unsigned")
            return result.fail(FailureStage.MISSING_RRSIG, "no RRSIG returned for the answer", Status.UNSIGNED)

        signer = zone if zone is not None else next(iter(rrsig)).signer
        signer = to_name(signer)
        result.zone = signer.to_text(omit_final_dot=True) or "."
        result.add_step("RRSIG present", True, f"signed by zone {result.zone}, key tag(s) "
                        + ", ".join(str(s.key_tag) for s in rrsig))

        # Step 1: DNSKEY retrieved
        if dnskey_rrset is None or len(dnskey_rrset) == 0:
            result.add_step("DNSKEY retrieved", False, f"zone {result.zone} returned no DNSKEY")
            return result.fail(FailureStage.MISSING_DNSKEY, f"no DNSKEY for zone {result.zone}")
        result.ksk_key_tags = [key_tag(k) for k in ksks(dnskey_rrset)]
        result.add_step(
            "DNSKEY retrieved", True,
            f"{len(zsks(dnskey_rrset))} ZSK, {len(ksks(dnskey_rrset))} KSK "
            f"(KSK tags: {', '.join(map(str, result.ksk_key_tags)) or 'none'})",
        )

        # Step 2: RRSIG over the answer verified using the zone key
        outcome = verify_rrsig(rrset, rrsig, dnskey_rrset, now=now)
        label = "RRSIG verified using " + ("/".join(sorted(set(outcome.roles))) if outcome.ok else "DNSKEY")
        result.add_step(label, outcome.ok, outcome.detail)
        if not outcome.ok:
            return result.fail(outcome.stage, f"RRSIG verification failed for {result.rtype} record: {outcome.detail}")
        result.signing_key_tags = outcome.key_tags

        # Step 3: DNSKEY RRset is self-signed by the KSK
        self_sig = verify_rrsig(dnskey_rrset, dnskey_rrsig, dnskey_rrset, now=now)
        result.add_step("DNSKEY RRset signed by KSK", self_sig.ok, self_sig.detail)
        if not self_sig.ok:
            return result.fail(
                FailureStage.DNSKEY_SELF_SIGNATURE,
                f"DNSKEY RRset of {result.zone} is not validly signed: {self_sig.detail}",
            )

        # Step 4: DS from the parent matches a KSK
        if ds_rrset is None or len(ds_rrset) == 0:
            result.add_step("DS matched parent", False, "parent publishes no DS record")
            return result.fail(FailureStage.MISSING_DS, f"no DS record for {result.zone} in parent zone",
                               Status.UNSIGNED)
        matched, detail = match_ds(signer, dnskey_rrset, ds_rrset, signer_tags=self_sig.key_tags)
        result.add_step("DS matched parent", matched is not None, detail)
        if matched is None:
            return result.fail(FailureStage.CHAIN_OF_TRUST, f"chain of trust broken: {detail}")
        result.matched_ds_key_tag = matched
        result.status = Status.VALID
        return result

    # -------------------------------------------------------------- #
    # Live validation
    # -------------------------------------------------------------- #
    def validate(self, name, rtype="A") -> ValidationResult:
        """Retrieve everything for ``name``/``rtype`` and validate it."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        result = ValidationResult(domain=qname.to_text(omit_final_dot=True), rtype=dns.rdatatype.to_text(rdtype))
        try:
            message, rrset, rrsig = self.fetch_answer(qname, rdtype)
        except QueryError as exc:
            result.add_step("Answer records retrieved", False, str(exc))
            return result.fail(FailureStage.NETWORK, str(exc), Status.ERROR)

        if rrset is None:
            # Follow a CNAME chain: the final target's RRset is what we validate,
            # but every CNAME on the way must be authentic as well.
            cname = get_rrset(message, qname, dns.rdatatype.CNAME, sections=("answer",))
            if cname is not None:
                return self._validate_cname_chain(message, qname, rdtype)
            rcode = dns.rcode.to_text(message.rcode())
            result.add_step("Answer records retrieved", False, f"rcode={rcode}, no {result.rtype} answer")
            if message.rcode() == dns.rcode.SERVFAIL:
                return result.fail(FailureStage.NO_ANSWER,
                                   f"resolver {self.client.nameserver} returned SERVFAIL for {result.domain} - "
                                   "a validating resolver does this when the zone's DNSSEC data is bogus")
            return result.fail(FailureStage.NO_ANSWER, f"no {result.rtype} records for {result.domain} (rcode {rcode})")

        zone = next(iter(rrsig)).signer if rrsig else None
        return self._validate_with_zone(qname, rdtype, rrset, rrsig, zone)

    def _validate_with_zone(self, qname, rdtype, rrset, rrsig, zone) -> ValidationResult:
        dnskey = dnskey_sig = ds = None
        try:
            if zone is not None:
                dnskey, dnskey_sig = self.fetch_dnskey(zone)
                ds, _ = self.fetch_ds(zone)
        except QueryError as exc:
            result = ValidationResult(domain=qname.to_text(omit_final_dot=True), rtype=dns.rdatatype.to_text(rdtype))
            result.add_step("DNSKEY/DS retrieved", False, str(exc))
            return result.fail(FailureStage.NETWORK, str(exc), Status.ERROR)
        return self.validate_records(qname, rdtype, rrset, rrsig, dnskey, dnskey_sig, ds, zone=zone)

    def _validate_cname_chain(self, message, qname, rdtype) -> ValidationResult:
        """Validate every CNAME hop, then the terminal RRset."""
        chain_result = ValidationResult(domain=qname.to_text(omit_final_dot=True), rtype=dns.rdatatype.to_text(rdtype))
        current = qname
        for _ in range(8):
            cname = get_rrset(message, current, dns.rdatatype.CNAME, sections=("answer",))
            if cname is None:
                break
            cname_sig = get_rrsig(message, current, dns.rdatatype.CNAME, sections=("answer",))
            hop = self._validate_with_zone(current, dns.rdatatype.CNAME, cname, cname_sig,
                                           next(iter(cname_sig)).signer if cname_sig else None)
            chain_result.steps.extend(hop.steps)
            if not hop.valid:
                chain_result.answers = hop.answers
                return chain_result.fail(hop.failure_stage, f"CNAME {current} -> {hop.failure_reason}", hop.status)
            current = next(iter(cname)).target
        target_rrset = get_rrset(message, current, rdtype, sections=("answer",))
        target_sig = get_rrsig(message, current, rdtype, sections=("answer",))
        if target_rrset is None:
            # Target is in another zone and the resolver did not chase it; query it directly.
            return self.validate(current, rdtype)
        final = self._validate_with_zone(current, rdtype, target_rrset, target_sig,
                                         next(iter(target_sig)).signer if target_sig else None)
        final.steps = chain_result.steps + final.steps
        final.domain = qname.to_text(omit_final_dot=True)
        return final

    # -------------------------------------------------------------- #
    # Convenience used by the resolver / lifecycle analyzer
    # -------------------------------------------------------------- #
    def validate_zone_keys(self, zone, dnskey_rrset, dnskey_rrsig, ds_rrset, now=None):
        """Validate a zone's DNSKEY RRset against the parent's DS (a single chain step).

        Returns ``(ok, stage, steps)`` where ``steps`` is a list of
        :class:`~dnssec_validator.models.Step`.
        """
        from .models import Step

        zone = to_name(zone)
        steps: List[Step] = []
        if not dnskey_rrset:
            steps.append(Step("DNSKEY retrieved", False, "no DNSKEY published"))
            return False, FailureStage.MISSING_DNSKEY, steps
        steps.append(Step("DNSKEY retrieved", True,
                          f"{len(zsks(dnskey_rrset))} ZSK, {len(ksks(dnskey_rrset))} KSK"))
        self_sig = verify_rrsig(dnskey_rrset, dnskey_rrsig, dnskey_rrset, now=now)
        steps.append(Step("DNSKEY RRset signed by KSK", self_sig.ok, self_sig.detail))
        if not self_sig.ok:
            return False, FailureStage.DNSKEY_SELF_SIGNATURE, steps
        matched, detail = match_ds(zone, dnskey_rrset, ds_rrset, signer_tags=self_sig.key_tags)
        anchor = "trust anchor" if zone == dns.name.root else "parent DS"
        steps.append(Step(f"KSK matched {anchor}", matched is not None, detail))
        if matched is None:
            return False, FailureStage.CHAIN_OF_TRUST, steps
        return True, None, steps
