"""Q3 - NSEC / NSEC3 proof logic on synthetic records (no network)."""

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

from dnssec_validator.denial import (
    DenialProver,
    b32hex,
    bitmap_has_type,
    bitmap_types,
    closest_encloser_from_nsec,
    nsec3_covers,
    nsec_covers,
)
from tests.conftest import OfflineValidator, rrset_from_text

N = dns.name.from_text


# ---------------------------------------------------------------------- #
# helpers
# ---------------------------------------------------------------------- #

def test_bitmap_has_type():
    nsec = rrset_from_text("a.example.test.", "NSEC", "b.example.test. A AAAA RRSIG NSEC TYPE1234")
    rd = next(iter(nsec))
    assert bitmap_has_type(rd, dns.rdatatype.A)
    assert bitmap_has_type(rd, dns.rdatatype.AAAA)
    assert bitmap_has_type(rd, 1234)
    assert not bitmap_has_type(rd, dns.rdatatype.TXT)
    assert not bitmap_has_type(rd, dns.rdatatype.MX)
    assert set(bitmap_types(rd)) == {"A", "AAAA", "RRSIG", "NSEC", "TYPE1234"}


def test_nsec_covers_canonical_order_and_wraparound():
    assert nsec_covers(N("a.example."), N("c.example."), N("b.example."))
    assert not nsec_covers(N("a.example."), N("c.example."), N("d.example."))
    assert not nsec_covers(N("a.example."), N("c.example."), N("a.example."))  # owner itself is excluded
    # last NSEC wraps to the apex: everything after 'z' is covered
    assert nsec_covers(N("z.example."), N("example."), N("zz.example."))
    assert nsec_covers(N("z.example."), N("example."), N("\\200.z.example."))
    # canonical order is case-insensitive
    assert nsec_covers(N("A.example."), N("C.example."), N("b.EXAMPLE."))


def test_b32hex_matches_rfc4648_alphabet():
    # RFC 4648 §10 test vector for base32hex (padding stripped)
    assert b32hex(b"foobar") == "CPNMUOJ1E8"
    assert b32hex(b"") == ""


def test_nsec3_covers_wraparound():
    assert nsec3_covers("AAAA", "CCCC", "BBBB")
    assert not nsec3_covers("AAAA", "CCCC", "DDDD")
    assert nsec3_covers("ZZZZ", "AAAA", "ZZZZZ")  # wrap: target after last hash


def test_closest_encloser_from_nsec():
    ce = closest_encloser_from_nsec(N("x.y.example."), N("a.example."), N("z.example."))
    assert ce == N("example.")
    ce = closest_encloser_from_nsec(N("q.y.example."), N("y.example."), N("z.example."))
    assert ce == N("y.example.")


# ---------------------------------------------------------------------- #
# coverage checks
# ---------------------------------------------------------------------- #

@pytest.fixture
def prover(zone):
    return DenialProver(OfflineValidator(zone))


def test_nsec_nodata(prover):
    nsec = [rrset_from_text("mail.example.test.", "NSEC", "www.example.test. A RRSIG NSEC")]
    ok, detail = prover._check_nsec(N("mail.example.test."), dns.rdatatype.TXT, nsec, "NODATA")
    assert ok and "lacks TXT" in detail
    ok, detail = prover._check_nsec(N("mail.example.test."), dns.rdatatype.A, nsec, "NODATA")
    assert not ok and "type exists" in detail


def test_nsec_nxdomain_requires_wildcard_proof(prover):
    apex_nsec = rrset_from_text("example.test.", "NSEC", "mail.example.test. NS SOA RRSIG NSEC DNSKEY")
    gap = rrset_from_text("mail.example.test.", "NSEC", "www.example.test. A RRSIG NSEC")
    # 'nope' sorts between 'mail' and 'www'; '*' sorts before 'mail' so the apex NSEC proves it absent.
    ok, detail = prover._check_nsec(N("nope.example.test."), dns.rdatatype.A, [apex_nsec, gap], "NXDOMAIN")
    assert ok, detail
    assert "wildcard *.example.test. proven absent" in detail
    # Without the apex NSEC the wildcard cannot be excluded -> proof incomplete.
    ok, detail = prover._check_nsec(N("nope.example.test."), dns.rdatatype.A, [gap], "NXDOMAIN")
    assert not ok and "NOT proven absent" in detail
    # A name outside every interval is not covered at all.
    ok, detail = prover._check_nsec(N("mail.example.test."), dns.rdatatype.A, [gap], "NXDOMAIN")
    assert not ok


def _nsec3_chain(zone_name, names, salt="", iterations=0):
    """Build a closed NSEC3 chain (owner hashes sorted, next pointing onward) for ``names``."""
    hashes = sorted((dns.dnssec.nsec3_hash(n, salt, iterations, 1).upper(), n) for n in names)
    rrsets = []
    for i, (h, n) in enumerate(hashes):
        nxt = hashes[(i + 1) % len(hashes)][0]
        types = "NS SOA RRSIG DNSKEY NSEC3PARAM" if n == zone_name else "A RRSIG"
        text = f"1 0 {iterations} {salt or '-'} {nxt} {types}"
        rrsets.append(rrset_from_text(f"{h}.{zone_name.to_text()}", "NSEC3", text))
    return rrsets


def test_nsec3_nxdomain_closest_encloser_proof(prover):
    zone_name = N("example.test.")
    chain = _nsec3_chain(zone_name, [zone_name, N("www.example.test."), N("mail.example.test.")])
    ok, detail = prover._check_nsec3(N("nope.example.test."), dns.rdatatype.A, chain, "NXDOMAIN", zone_name)
    assert ok, detail
    assert "closest encloser example.test." in detail and "wildcard *.example.test. proven absent" in detail


def test_nsec3_nodata(prover):
    zone_name = N("example.test.")
    chain = _nsec3_chain(zone_name, [zone_name, N("www.example.test.")])
    ok, detail = prover._check_nsec3(N("www.example.test."), dns.rdatatype.TXT, chain, "NODATA", zone_name)
    assert ok and "lacks TXT" in detail
    ok, detail = prover._check_nsec3(N("www.example.test."), dns.rdatatype.A, chain, "NODATA", zone_name)
    assert not ok and "type exists" in detail


def test_nsec3_existing_name_is_not_nxdomain(prover):
    zone_name = N("example.test.")
    chain = _nsec3_chain(zone_name, [zone_name, N("www.example.test.")])
    ok, detail = prover._check_nsec3(N("www.example.test."), dns.rdatatype.A, chain, "NXDOMAIN", zone_name)
    assert not ok


# ---------------------------------------------------------------------- #
# full response validation with signatures
# ---------------------------------------------------------------------- #

def _negative_response(zone, qname, rtype, rcode, nsec_rrsets):
    query = dns.message.make_query(qname, rtype, want_dnssec=True)
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    response.flags |= dns.flags.AA
    for nsec in nsec_rrsets:
        response.authority.append(nsec)
        response.authority.append(zone.sign(nsec))
    return response


def test_prove_from_response_valid_nodata(zone, prover):
    nsec = rrset_from_text("www.example.test.", "NSEC", "example.test. A RRSIG NSEC")
    response = _negative_response(zone, "www.example.test.", "TXT", dns.rcode.NOERROR, [nsec])
    result = prover.prove_from_response("www.example.test.", "TXT", response)
    assert result.result == "NODATA"
    assert result.proof_type == "NSEC"
    assert result.signature_ok and result.coverage_ok
    assert result.proof_status == "VALID"
    assert result.zone == "example.test"


def test_prove_from_response_detects_forged_nsec(zone, prover):
    # Attacker claims 'www' has no A record - but the NSEC carries the genuine signature over other data.
    genuine = rrset_from_text("www.example.test.", "NSEC", "example.test. A RRSIG NSEC")
    forged = rrset_from_text("www.example.test.", "NSEC", "example.test. RRSIG NSEC")
    query = dns.message.make_query("www.example.test.", "A", want_dnssec=True)
    response = dns.message.make_response(query)
    response.authority.append(forged)
    response.authority.append(zone.sign(genuine))
    result = prover.prove_from_response("www.example.test.", "A", response)
    assert result.result == "NODATA"
    assert result.signature_ok is False
    assert result.proof_status == "INVALID"


def test_prove_from_response_unsigned_zone(zone, prover):
    query = dns.message.make_query("nope.example.test.", "A", want_dnssec=True)
    response = dns.message.make_response(query)
    response.set_rcode(dns.rcode.NXDOMAIN)
    result = prover.prove_from_response("nope.example.test.", "A", response)
    assert result.result == "NXDOMAIN" and result.proof_type == "NONE" and result.proof_status == "NONE"


def test_prove_from_response_exists(zone, prover):
    query = dns.message.make_query(zone.a_name, "A", want_dnssec=True)
    response = dns.message.make_response(query)
    response.answer.append(zone.a)
    result = prover.prove_from_response(zone.a_name, "A", response)
    assert result.result == "EXISTS" and result.proof_status == "NOT REQUIRED"
