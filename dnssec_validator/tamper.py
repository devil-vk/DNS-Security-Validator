"""Tampering laboratory (Q5).

Demonstrates *why* DNSSEC works by attacking it.  Genuine records for a
signed domain are fetched once, then modified in the ways an on-path attacker
or a compromised nameserver could modify them - without possessing the zone's
private keys - and each modified copy is pushed through the same Q1 validator:

======================  ==========================================  =======================
scenario                what the attacker changes                   where validation fails
======================  ==========================================  =======================
``baseline``            nothing                                     - (VALID)
``tamper-ip``           A record IP, RRSIG untouched                RRSIG verification
``corrupt-rrsig``       signature bytes flipped                     RRSIG verification
``strip-rrsig``         RRSIG removed (downgrade attempt)           missing RRSIG (UNSIGNED)
``forged-signature``    re-signs the fake IP with the attacker key  DNSKEY mismatch
``forged-chain``        replaces DNSKEY set + re-signs everything   DS -> DNSKEY chain of trust
======================  ==========================================  =======================

A tiny UDP nameserver (:class:`TamperedServer`) can also serve the tampered
answer so the experiment can be repeated with ``dig`` and with the CLI pointed
at ``127.0.0.1:5335`` - the same workflow as the SEED-lab exercise, without
Docker.
"""

from __future__ import annotations

import socketserver
import threading
from typing import List, Optional

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec

from .models import FailureStage, TamperScenario
from .transport import QueryError, to_name, to_rdtype
from .validator import DNSSECValidator

DEFAULT_FAKE_IP = "6.6.6.6"
ATTACKER_ALGORITHM = "ECDSAP256SHA256"
SIGNATURE_LIFETIME = 7 * 24 * 3600


class GenuineRecords:
    """Snapshot of everything needed to validate ``name``/``rtype``."""

    def __init__(self, name, rtype, rrset, rrsig, zone, dnskey, dnskey_rrsig, ds):
        self.name, self.rtype = to_name(name), to_rdtype(rtype)
        self.rrset, self.rrsig = rrset, rrsig
        self.zone = zone
        self.dnskey, self.dnskey_rrsig, self.ds = dnskey, dnskey_rrsig, ds

    @property
    def addresses(self) -> List[str]:
        return [rd.to_text() for rd in self.rrset]


class AttackerKeys:
    """Key pair an attacker could generate - but never get a DS for."""

    def __init__(self, zone: dns.name.Name) -> None:
        self.zone = zone
        self.ksk_private = ec.generate_private_key(ec.SECP256R1())
        self.zsk_private = ec.generate_private_key(ec.SECP256R1())
        self.ksk = dns.dnssec.make_dnskey(self.ksk_private.public_key(), ATTACKER_ALGORITHM, flags=257)
        self.zsk = dns.dnssec.make_dnskey(self.zsk_private.public_key(), ATTACKER_ALGORITHM, flags=256)

    def dnskey_rrset(self, ttl: int = 3600) -> dns.rrset.RRset:
        rrset = dns.rrset.RRset(self.zone, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
        rrset.add(self.ksk, ttl=ttl)
        rrset.add(self.zsk, ttl=ttl)
        return rrset

    def sign(self, rrset: dns.rrset.RRset, with_ksk: bool = False) -> dns.rrset.RRset:
        private = self.ksk_private if with_ksk else self.zsk_private
        dnskey = self.ksk if with_ksk else self.zsk
        sig = dns.dnssec.sign(rrset, private, self.zone, dnskey, lifetime=SIGNATURE_LIFETIME)
        sig_rrset = dns.rrset.RRset(rrset.name, rrset.rdclass, dns.rdatatype.RRSIG, covers=rrset.rdtype)
        sig_rrset.add(sig, ttl=rrset.ttl)
        return sig_rrset


# ---------------------------------------------------------------------- #
# Record manipulation primitives
# ---------------------------------------------------------------------- #

def replace_rdata(rrset: dns.rrset.RRset, new_text_values: List[str]) -> dns.rrset.RRset:
    """Copy of ``rrset`` whose rdata is replaced by ``new_text_values``."""
    tampered = dns.rrset.RRset(rrset.name, rrset.rdclass, rrset.rdtype)
    for text in new_text_values:
        tampered.add(dns.rdata.from_text(rrset.rdclass, rrset.rdtype, text), ttl=rrset.ttl)
    return tampered


def corrupt_signature(rrsig_rrset: dns.rrset.RRset, byte_index: int = -1) -> dns.rrset.RRset:
    """Copy of an RRSIG RRset with one byte of every signature flipped."""
    corrupted = dns.rrset.RRset(rrsig_rrset.name, rrsig_rrset.rdclass, rrsig_rrset.rdtype, covers=rrsig_rrset.covers)
    for sig in rrsig_rrset:
        raw = bytearray(sig.signature)
        raw[byte_index] ^= 0xFF
        corrupted.add(sig.replace(signature=bytes(raw)), ttl=rrsig_rrset.ttl)
    return corrupted


# ---------------------------------------------------------------------- #
# The lab
# ---------------------------------------------------------------------- #

class TamperLab:
    """Run before/after tampering experiments through the Q1 validator."""

    def __init__(self, validator: Optional[DNSSECValidator] = None, fake_ip: str = DEFAULT_FAKE_IP) -> None:
        self.validator = validator or DNSSECValidator()
        self.fake_ip = fake_ip

    def snapshot(self, name, rtype="A") -> GenuineRecords:
        """Fetch the authentic records once; every scenario derives from this copy."""
        qname, rdtype = to_name(name), to_rdtype(rtype)
        _, rrset, rrsig = self.validator.fetch_answer(qname, rdtype)
        if rrset is None:
            raise QueryError(f"{qname} has no {dns.rdatatype.to_text(rdtype)} record to tamper with")
        if rrsig is None:
            raise QueryError(f"{qname} is not DNSSEC-signed; choose a signed domain (e.g. example.com)")
        zone = next(iter(rrsig)).signer
        dnskey, dnskey_rrsig = self.validator.fetch_dnskey(zone)
        ds, _ = self.validator.fetch_ds(zone)
        return GenuineRecords(qname, rdtype, rrset, rrsig, zone, dnskey, dnskey_rrsig, ds)

    # ------------------------------------------------------------------ #
    def _run(self, genuine: GenuineRecords, name: str, description: str, expected: Optional[FailureStage],
             rrset=None, rrsig=None, dnskey=None, dnskey_rrsig=None, ds=None) -> TamperScenario:
        result = self.validator.validate_records(
            genuine.name, genuine.rtype,
            rrset if rrset is not None else genuine.rrset,
            rrsig if rrsig is not None else genuine.rrsig,
            dnskey if dnskey is not None else genuine.dnskey,
            dnskey_rrsig if dnskey_rrsig is not None else genuine.dnskey_rrsig,
            ds if ds is not None else genuine.ds,
            zone=genuine.zone,
        )
        return TamperScenario(name=name, description=description, expected_stage=expected, result=result)

    def baseline(self, g: GenuineRecords) -> TamperScenario:
        return self._run(g, "baseline", "Genuine records exactly as published by the zone", None)

    def tamper_ip(self, g: GenuineRecords) -> TamperScenario:
        fake = replace_rdata(g.rrset, [self.fake_ip])
        return self._run(g, "tamper-ip",
                         f"A record changed {', '.join(g.addresses)} -> {self.fake_ip}; original RRSIG left in place",
                         FailureStage.RRSIG_VERIFICATION, rrset=fake)

    def corrupt_rrsig(self, g: GenuineRecords) -> TamperScenario:
        return self._run(g, "corrupt-rrsig", "One byte of the RRSIG signature flipped; record data untouched",
                         FailureStage.RRSIG_VERIFICATION, rrsig=corrupt_signature(g.rrsig))

    def strip_rrsig(self, g: GenuineRecords) -> TamperScenario:
        empty = dns.rrset.RRset(g.rrsig.name, g.rrsig.rdclass, g.rrsig.rdtype, covers=g.rrsig.covers)
        fake = replace_rdata(g.rrset, [self.fake_ip])
        return self._run(g, "strip-rrsig",
                         f"A record changed to {self.fake_ip} and RRSIG removed (downgrade attempt)",
                         FailureStage.MISSING_RRSIG, rrset=fake, rrsig=empty)

    def forged_signature(self, g: GenuineRecords) -> TamperScenario:
        attacker = AttackerKeys(g.zone)
        fake = replace_rdata(g.rrset, [self.fake_ip])
        return self._run(g, "forged-signature",
                         f"A record changed to {self.fake_ip} and re-signed with an attacker-generated key; "
                         "zone's real DNSKEY set unchanged",
                         FailureStage.DNSKEY_MISMATCH, rrset=fake, rrsig=attacker.sign(fake))

    def forged_chain(self, g: GenuineRecords) -> TamperScenario:
        attacker = AttackerKeys(g.zone)
        fake = replace_rdata(g.rrset, [self.fake_ip])
        fake_keys = attacker.dnskey_rrset()
        return self._run(g, "forged-chain",
                         f"A record changed to {self.fake_ip}; attacker substitutes their own KSK+ZSK and re-signs "
                         "both the A record and the DNSKEY RRset",
                         FailureStage.CHAIN_OF_TRUST, rrset=fake, rrsig=attacker.sign(fake),
                         dnskey=fake_keys, dnskey_rrsig=attacker.sign(fake_keys, with_ksk=True))

    SCENARIOS = {
        "baseline": baseline,
        "tamper-ip": tamper_ip,
        "corrupt-rrsig": corrupt_rrsig,
        "strip-rrsig": strip_rrsig,
        "forged-signature": forged_signature,
        "forged-chain": forged_chain,
    }

    def run(self, name, rtype="A", scenarios: Optional[List[str]] = None) -> List[TamperScenario]:
        genuine = self.snapshot(name, rtype)
        wanted = scenarios or list(self.SCENARIOS)
        if "baseline" not in wanted:
            wanted = ["baseline"] + wanted
        return [self.SCENARIOS[s](self, genuine) for s in wanted]


# ---------------------------------------------------------------------- #
# Local tampered nameserver
# ---------------------------------------------------------------------- #

class TamperedServer:
    """UDP nameserver that serves a tampered answer for one name and forwards the rest.

    ``dig @127.0.0.1 -p 5335 <domain> A +dnssec`` shows the fake address with
    the *original* RRSIG attached, exactly like the modified SEED-lab zone;
    DNSKEY / DS queries are forwarded to the upstream resolver untouched so a
    validator pointed at this server can still fetch the genuine keys.
    """

    def __init__(self, genuine: GenuineRecords, fake_ip: str = DEFAULT_FAKE_IP, host: str = "127.0.0.1",
                 port: int = 5335, upstream: str = "8.8.8.8", timeout: float = 5.0) -> None:
        self.genuine = genuine
        self.fake_ip = fake_ip
        self.host, self.port = host, port
        self.upstream, self.timeout = upstream, timeout
        self.tampered_rrset = replace_rdata(genuine.rrset, [fake_ip])
        self._server: Optional[socketserver.ThreadingUDPServer] = None
        self._thread: Optional[threading.Thread] = None

    def build_response(self, request: dns.message.Message) -> dns.message.Message:
        question = request.question[0]
        if question.name == self.genuine.name and question.rdtype == self.genuine.rtype:
            response = dns.message.make_response(request)
            response.flags |= dns.flags.AA
            response.answer.append(self.tampered_rrset)
            if request.ednsflags & dns.flags.DO:
                response.answer.append(self.genuine.rrsig)
            return response
        forwarded = dns.query.udp(request, self.upstream, timeout=self.timeout)
        if forwarded.flags & dns.flags.TC:
            forwarded = dns.query.tcp(request, self.upstream, timeout=self.timeout)
        forwarded.id = request.id
        return forwarded

    def start(self) -> None:
        server_self = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                try:
                    request = dns.message.from_wire(data)
                    response = server_self.build_response(request)
                    sock.sendto(response.to_wire(max_size=4096), self.client_address)
                except Exception:
                    return

        socketserver.ThreadingUDPServer.allow_reuse_address = True
        self._server = socketserver.ThreadingUDPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> "TamperedServer":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()


def analysis_text(scenarios: List[TamperScenario], domain: str) -> List[str]:
    """Answers to the Part-D questions, derived from the scenario results."""
    lines = [
        "1. Response returned by the resolver",
        "   A non-validating server (or the tampered authoritative server itself) answers NOERROR",
        "   with the fake address - it has no way to tell the record was modified.",
        "   A validating resolver (BIND with dnssec-validation, Unbound, 8.8.8.8, 1.1.1.1) answers",
        "   SERVFAIL and withholds the data, because the signature check fails.",
        "",
        "2. The AD (Authenticated Data) flag",
        "   Before tampering the resolver sets AD=1 - the chain Root -> TLD -> zone verified.",
        "   After tampering AD is never set: the data is bogus, so the resolver returns SERVFAIL",
        "   (or, with the CD bit set by the client, the raw data with AD=0).",
        "",
        "3. Does the custom validator accept the response?",
    ]
    for s in scenarios:
        lines.append(f"   {s.name:<17} -> {s.result.status.value:<8}"
                     + (f" at {s.result.failure_stage.value}" if s.result.failure_stage else ""))
    lines += [
        "",
        "4. Exact step where validation fails",
        "   tamper-ip / corrupt-rrsig : RRSIG verification - the ECDSA/RSA signature no longer",
        "                               matches the canonical wire form of the RRset.",
        "   forged-signature          : DNSKEY mismatch - the RRSIG's key tag is not in the zone's",
        "                               DNSKEY RRset, so no key can even be tried.",
        "   forged-chain              : Chain of trust (DS -> DNSKEY) - the attacker's KSK verifies its",
        "                               own signatures, but its digest is not the DS the parent published.",
        "   strip-rrsig               : Missing RRSIG - the zone is known to be signed (DS exists), so an",
        "                               unsigned answer is a downgrade and is rejected.",
        "",
        "5. Why DNSSEC validation fails",
        f"   The RRSIG for {domain} is a digital signature computed by the zone operator over the",
        "   exact canonical wire format of the RRset (owner, type, class, TTL, sorted rdata).",
        "   Changing a single bit of the address changes the signed message, so verification with",
        "   the public DNSKEY fails.  The attacker cannot produce a new valid RRSIG without the",
        "   private ZSK, cannot inject their own DNSKEY without the private KSK, and cannot get a",
        "   DS for their KSK without control of the parent zone.  Every escape route is closed by",
        "   the chain of trust that ends at the root trust anchor.",
    ]
    return lines
