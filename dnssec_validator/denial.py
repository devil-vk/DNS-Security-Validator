"""Authenticated denial of existence (Q3).

A signed zone cannot sign "nothing", so DNSSEC proves that a name or type
does not exist with *NSEC* (RFC 4034/4035) or *NSEC3* (RFC 5155) records
that describe the gaps between existing names.  This module:

1. detects a negative answer (NXDOMAIN, or NODATA - the name exists but not
   the requested type),
2. pulls the NSEC/NSEC3 records and their RRSIGs from the authority section,
3. verifies those signatures with the Q1 validator and chains the zone's keys
   to the parent DS, and
4. checks that the records actually *cover* the query name (and the wildcard
   that could otherwise have synthesised an answer).

Only when both the signatures and the coverage check succeed is the denial
reported as ``Proof: VALID``.
"""

from __future__ import annotations

import base64
from typing import Iterable, List, Optional, Tuple

import dns.dnssec
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from .models import DenialResult
from .transport import QueryError, get_rrset, get_rrsig, rrsets_of_type, to_name, to_rdtype
from .validator import DNSSECValidator, verify_rrsig

# ---------------------------------------------------------------------- #
# Type bitmap / ordering helpers
# ---------------------------------------------------------------------- #

def bitmap_has_type(rdata, rdtype) -> bool:
    """True if ``rdtype`` is set in an NSEC/NSEC3 type bitmap (RFC 4034 §4.1.2)."""
    rdtype = int(rdtype)
    for window, bitmap in rdata.windows:
        if window != rdtype >> 8:
            continue
        low = rdtype & 0xFF
        byte_index, bit = low >> 3, low & 7
        if byte_index < len(bitmap) and bitmap[byte_index] & (0x80 >> bit):
            return True
    return False


def bitmap_types(rdata) -> List[str]:
    """Human readable list of types present in a bitmap."""
    types = []
    for window, bitmap in rdata.windows:
        for i, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    types.append(dns.rdatatype.to_text((window << 8) | (i * 8 + bit)))
    return types


def nsec_covers(owner: dns.name.Name, next_name: dns.name.Name, name: dns.name.Name) -> bool:
    """Is ``name`` strictly inside the (owner, next) interval in canonical order?

    The last NSEC in a zone points back to the apex, so the interval wraps.
    """
    if owner < next_name:
        return owner < name < next_name
    return name > owner or name < next_name  # wrap-around at end of zone


def b32hex(data: bytes) -> str:
    """Base32hex (RFC 4648 §7) as used for NSEC3 owner names, upper case."""
    std = base64.b32encode(data).decode().rstrip("=")
    return std.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV"))


def nsec3_owner_hash(rrset: dns.rrset.RRset) -> str:
    return rrset.name.labels[0].decode().upper()


def nsec3_hash_name(name: dns.name.Name, rdata) -> str:
    """Hash ``name`` with the parameters carried by an NSEC3 record."""
    return dns.dnssec.nsec3_hash(name, rdata.salt, rdata.iterations, rdata.algorithm).upper()


def nsec3_covers(owner_hash: str, next_hash: str, target_hash: str) -> bool:
    if owner_hash < next_hash:
        return owner_hash < target_hash < next_hash
    return target_hash > owner_hash or target_hash < next_hash


def ancestors(name: dns.name.Name, stop: dns.name.Name) -> Iterable[dns.name.Name]:
    """Yield ``name``, its parent, ... down to (and including) ``stop``."""
    current = name
    while True:
        yield current
        if current == stop or current == dns.name.root:
            return
        current = current.parent()


def closest_encloser_from_nsec(qname: dns.name.Name, owner: dns.name.Name, next_name: dns.name.Name) -> dns.name.Name:
    """Longest common ancestor of the query name with either NSEC endpoint."""
    best = dns.name.root
    for endpoint in (owner, next_name):
        common = dns.name.Name(qname.labels[len(qname.labels) - qname.fullcompare(endpoint)[2]:])
        if len(common.labels) > len(best.labels):
            best = common
    return best


# ---------------------------------------------------------------------- #
# Prover
# ---------------------------------------------------------------------- #

class DenialProver:
    """Validate NSEC / NSEC3 proofs of non-existence."""

    def __init__(self, validator: Optional[DNSSECValidator] = None) -> None:
        self.validator = validator or DNSSECValidator()

    # ----------------------------------------------------------------- #
    def prove(self, name, rtype="A") -> DenialResult:
        """Query ``name``/``rtype`` and validate the denial (if any)."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        result = DenialResult(query=qname.to_text(omit_final_dot=True), rtype=dns.rdatatype.to_text(rdtype))
        try:
            response = self.validator.client.query(qname, rdtype)
        except QueryError as exc:
            result.result, result.error = "ERROR", str(exc)
            return result
        return self.prove_from_response(qname, rdtype, response, result=result)

    def prove_from_response(self, name, rtype, response, zone_dnskey_hint=None,
                            result: Optional[DenialResult] = None) -> DenialResult:
        """Validate the denial contained in an already-received ``response``."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        result = result or DenialResult(query=qname.to_text(omit_final_dot=True), rtype=dns.rdatatype.to_text(rdtype))

        rcode = response.rcode()
        has_answer = get_rrset(response, qname, rdtype, sections=("answer",)) is not None \
            or get_rrset(response, qname, dns.rdatatype.CNAME, sections=("answer",)) is not None
        if rcode == dns.rcode.NXDOMAIN:
            result.result = "NXDOMAIN"
        elif rcode == dns.rcode.NOERROR and not has_answer:
            result.result = "NODATA"
        elif rcode == dns.rcode.NOERROR:
            result.result = "EXISTS"
            result.add_step("Record exists", True, "answer section contains the requested data; no denial to prove")
            return result
        else:
            result.result, result.error = "ERROR", f"unexpected rcode {dns.rcode.to_text(rcode)}"
            return result
        result.add_step("Negative response detected", True,
                        "NXDOMAIN - name does not exist" if result.result == "NXDOMAIN"
                        else "NODATA - name exists but has no such record type")

        nsec = rrsets_of_type(response, dns.rdatatype.NSEC, "authority")
        nsec3 = rrsets_of_type(response, dns.rdatatype.NSEC3, "authority")
        if not nsec and not nsec3:
            result.proof_type = "NONE"
            result.add_step("NSEC/NSEC3 retrieved", False,
                            "authority section carries no denial records (zone unsigned?)")
            return result
        result.proof_type = "NSEC" if nsec else "NSEC3"
        proof_rrsets = nsec or nsec3
        proof_rdtype = dns.rdatatype.NSEC if nsec else dns.rdatatype.NSEC3
        result.add_step(f"{result.proof_type} retrieved", True,
                        f"{len(proof_rrsets)} record(s): " + "; ".join(rr.name.to_text() for rr in proof_rrsets))

        # ---- zone and keys ----
        signer = None
        for rr in proof_rrsets:
            sig = get_rrsig(response, rr.name, proof_rdtype, sections=("authority",))
            if sig is not None:
                signer = next(iter(sig)).signer
                break
        if signer is None:
            soa = next((rr for rr in response.authority if rr.rdtype == dns.rdatatype.SOA), None)
            signer = soa.name if soa is not None else None
        if signer is None:
            result.signature_ok = False
            result.add_step("RRSIG over denial records", False, "no RRSIG present")
            return result
        result.zone = signer.to_text(omit_final_dot=True) or "."

        try:
            if zone_dnskey_hint and zone_dnskey_hint[0] == signer and zone_dnskey_hint[1] is not None:
                dnskey = zone_dnskey_hint[1]
                dnskey_sig = self.validator.fetch_dnskey(signer)[1]
            else:
                dnskey, dnskey_sig = self.validator.fetch_dnskey(signer)
            ds, _ = self.validator.fetch_ds(signer)
        except QueryError as exc:
            result.signature_ok = False
            result.add_step("Zone keys retrieved", False, str(exc))
            return result

        # ---- signatures (reuse Q1) ----
        all_ok = True
        for rr in proof_rrsets:
            sig = get_rrsig(response, rr.name, proof_rdtype, sections=("authority",))
            outcome = verify_rrsig(rr, sig, dnskey)
            result.add_step(f"RRSIG verified for {result.proof_type} {rr.name.to_text()}", outcome.ok, outcome.detail)
            all_ok = all_ok and outcome.ok
        chain_ok, _, chain_steps = self.validator.validate_zone_keys(signer, dnskey, dnskey_sig, ds)
        for step in chain_steps:
            result.add_step(step.name, step.ok, step.detail)
        result.signature_ok = all_ok and chain_ok

        # ---- coverage ----
        if nsec:
            ok, detail = self._check_nsec(qname, rdtype, nsec, result.result)
        else:
            ok, detail = self._check_nsec3(qname, rdtype, nsec3, result.result, signer)
        result.coverage_ok = ok
        result.add_step("Coverage of query name", ok, detail)
        return result

    # ----------------------------------------------------------------- #
    # NSEC
    # ----------------------------------------------------------------- #
    def _check_nsec(self, qname, rdtype, nsec_rrsets, kind: str) -> Tuple[bool, str]:
        records = [(rr.name, rd) for rr in nsec_rrsets for rd in rr]

        if kind == "NODATA":
            for owner, rd in records:
                if owner == qname:
                    if bitmap_has_type(rd, rdtype) or bitmap_has_type(rd, dns.rdatatype.CNAME):
                        return False, f"NSEC at {owner} lists {dns.rdatatype.to_text(rdtype)} - type exists!"
                    return True, (f"NSEC owner {owner} matches query name and its type bitmap "
                                  f"{bitmap_types(rd)} lacks {dns.rdatatype.to_text(rdtype)}")
            # Wildcard NODATA: an NSEC for *.<ce> plus one covering qname.
            for owner, rd in records:
                if owner.is_wild() and qname.is_subdomain(owner.parent()) and not bitmap_has_type(rd, rdtype):
                    if any(nsec_covers(o, r.next, qname) for o, r in records):
                        return True, (f"wildcard {owner} matched and lacks {dns.rdatatype.to_text(rdtype)}; "
                                      "query name covered")
            return False, "no NSEC record matches the query name"

        # NXDOMAIN: qname must be covered, and so must the wildcard at the closest encloser.
        covering = next(((o, r) for o, r in records if nsec_covers(o, r.next, qname)), None)
        if covering is None:
            return False, "no NSEC interval covers the query name"
        owner, rd = covering
        ce = closest_encloser_from_nsec(qname, owner, rd.next)
        wildcard = dns.name.Name((b"*",) + ce.labels)
        wild_ok = any(nsec_covers(o, r.next, wildcard) or o == wildcard for o, r in records)
        detail = f"NSEC {owner} -> {rd.next} covers {qname}; closest encloser {ce}"
        if not wild_ok:
            return False, detail + f"; wildcard {wildcard} NOT proven absent"
        return True, detail + f"; wildcard {wildcard} proven absent"

    # ----------------------------------------------------------------- #
    # NSEC3
    # ----------------------------------------------------------------- #
    def _check_nsec3(self, qname, rdtype, nsec3_rrsets, kind: str, zone) -> Tuple[bool, str]:
        records = [(nsec3_owner_hash(rr), b32hex(rd.next), rd) for rr in nsec3_rrsets for rd in rr]
        params = records[0][2]
        hash_of = lambda n: nsec3_hash_name(n, params)  # noqa: E731

        def matches(name):
            h = hash_of(name)
            return next((r for r in records if r[0] == h), None)

        def covers(name):
            h = hash_of(name)
            return next((r for r in records if nsec3_covers(r[0], r[1], h)), None)

        if kind == "NODATA":
            match = matches(qname)
            if match is not None:
                if bitmap_has_type(match[2], rdtype):
                    return False, f"NSEC3 matching H({qname}) lists {dns.rdatatype.to_text(rdtype)} - type exists!"
                return True, (f"NSEC3 {match[0][:12]}... matches H({qname}) and bitmap "
                              f"{bitmap_types(match[2])} lacks {dns.rdatatype.to_text(rdtype)}")
            # NODATA for a wildcard-synthesised name: closest encloser + wildcard match.
            ce, _ = self._closest_encloser(qname, zone, matches, covers)
            if ce is not None:
                wild = matches(dns.name.Name((b"*",) + ce.labels))
                if wild is not None and not bitmap_has_type(wild[2], rdtype):
                    return True, f"wildcard *.{ce} matched by NSEC3 and lacks {dns.rdatatype.to_text(rdtype)}"
            return False, "no NSEC3 record matches the hashed query name"

        ce, next_closer = self._closest_encloser(qname, zone, matches, covers)
        if ce is None:
            return False, "no closest encloser could be proven (NSEC3 chain incomplete)"
        wildcard = dns.name.Name((b"*",) + ce.labels)
        covering_nc = covers(next_closer)
        wild_cover = covers(wildcard)
        detail = (f"closest encloser {ce} matched; next closer {next_closer} covered "
                  f"(H={hash_of(next_closer)[:12]}...)")
        if covering_nc is not None and covering_nc[2].flags & 0x01:
            return True, detail + "; opt-out delegation - insecure denial"
        if wild_cover is None:
            return False, detail + f"; wildcard {wildcard} NOT proven absent"
        return True, detail + f"; wildcard {wildcard} proven absent"

    @staticmethod
    def _closest_encloser(qname, zone, matches, covers):
        """RFC 5155 §8.3: find the closest encloser and prove the next closer name is covered."""
        previous = None
        for candidate in ancestors(qname, zone if zone is not None else dns.name.root):
            if matches(candidate) is not None:
                if previous is None:
                    return None, None  # qname itself exists -> not NXDOMAIN
                if covers(previous) is not None:
                    return candidate, previous
                return None, None
            previous = candidate
        return None, None
