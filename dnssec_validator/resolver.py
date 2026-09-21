"""Validating iterative resolver (Q2).

Resolves a name the way a real recursive resolver does - starting at the root
servers and following referrals ``Root -> TLD -> authoritative`` - and at every
zone boundary uses the Q1 :class:`~dnssec_validator.validator.DNSSECValidator`
to verify:

* the ``DS`` RRset published by the parent (signed by the parent's ZSK),
* the child's ``DNSKEY`` RRset (self-signed by its KSK), and
* that the DS digest matches the child's KSK.

The root zone is anchored to the IANA root trust anchors.  A delegation whose
parent proves (with NSEC/NSEC3) that no DS exists is *insecure* rather than
*bogus*, mirroring RFC 4035 §4.3 - so unsigned zones such as ``iith.ac.in``
are reported as INSECURE while a broken signature is reported as FAILED.

Real-world subtlety handled here: one server frequently hosts several zones
(the ``.cz`` servers also serve ``nic.cz``; Cloudflare serves both
``cloudflare.com`` and ``www.cloudflare.com``).  The response may therefore
come from a zone *deeper* than the one we were referred to.  The resolver
identifies the responding zone from the RRSIG signer and validates every
intermediate zone cut before trusting the data.

Two modes are supported:

``iterative`` (default)
    Talks to authoritative servers directly.  Requires outbound UDP/TCP 53.
``recursive``
    Uses a recursive resolver (e.g. 8.8.8.8) for transport and walks the zone
    cuts of the query name, validating each zone's keys against its parent's
    DS.  Useful on networks that block direct authoritative queries.  The
    resolver falls back to this mode automatically when the root servers are
    unreachable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import dns.flags
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset

from .denial import DenialProver, bitmap_has_type
from .models import FailureStage, HopResult, HopStatus, ResolutionResult, Status
from .transport import DNSClient, QueryError, get_rrset, get_rrsig, rrsets_of_type, to_name, to_rdtype
from .validator import DNSSECValidator, verify_rrsig

# IANA root hints (a subset is plenty; the first reachable one is used).
ROOT_SERVERS = [
    "198.41.0.4",      # a.root-servers.net
    "199.9.14.201",    # b.root-servers.net
    "192.33.4.12",     # c.root-servers.net
    "199.7.91.13",     # d.root-servers.net
    "192.203.230.10",  # e.root-servers.net
    "192.5.5.241",     # f.root-servers.net
    "192.112.36.4",    # g.root-servers.net
    "198.97.190.53",   # h.root-servers.net
    "192.36.148.17",   # i.root-servers.net
    "192.58.128.30",   # j.root-servers.net
    "193.0.14.129",    # k.root-servers.net
    "199.7.83.42",     # l.root-servers.net
    "202.12.27.33",    # m.root-servers.net
]

MAX_HOPS = 20
MAX_CNAME = 8


def _zone_text(name: dns.name.Name) -> str:
    return name.to_text(omit_final_dot=True) or "."


@dataclass
class _Zone:
    """State of the zone the resolver is currently talking to."""

    name: dns.name.Name
    servers: List[str]
    status: HopStatus
    dnskey: Optional[dns.rrset.RRset] = None
    dnskey_rrsig: Optional[dns.rrset.RRset] = None
    ds: Optional[dns.rrset.RRset] = None   # DS that was validated for this zone


@dataclass
class _Context:
    result: ResolutionResult
    cname_depth: int = 0
    zones: Dict[dns.name.Name, _Zone] = field(default_factory=dict)


class ValidatingResolver:
    """Root-anchored iterative resolver with per-hop DNSSEC validation."""

    def __init__(
        self,
        validator: Optional[DNSSECValidator] = None,
        client: Optional[DNSClient] = None,
        mode: str = "iterative",
        fallback_resolver: str = "8.8.8.8",
        root_servers: Sequence[str] = ROOT_SERVERS,
    ) -> None:
        self.client = client or DNSClient(nameserver=fallback_resolver)
        self.validator = validator or DNSSECValidator(self.client)
        self.mode = mode
        self.fallback_resolver = fallback_resolver
        self.root_servers = list(root_servers)
        self.denial = DenialProver(self.validator)

    # ================================================================== #
    # Public entry point
    # ================================================================== #
    def resolve(self, name, rtype="A") -> ResolutionResult:
        qname, rdtype = to_name(name), to_rdtype(rtype)
        result = ResolutionResult(query=_zone_text(qname), rtype=dns.rdatatype.to_text(rdtype), mode=self.mode)
        ctx = _Context(result=result)
        try:
            if self.mode == "iterative":
                try:
                    self._resolve_iterative(qname, rdtype, ctx)
                except QueryError as exc:
                    if result.path:
                        raise
                    # Root servers unreachable (firewalled network) - degrade gracefully.
                    result.mode = "recursive"
                    result.error = f"iterative mode unavailable ({exc}); used recursive fallback"
                    self._resolve_recursive(qname, rdtype, ctx)
            else:
                self._resolve_recursive(qname, rdtype, ctx)
        except QueryError as exc:
            result.status = "ERROR"
            result.error = str(exc)
        return result

    # ================================================================== #
    # One chain step: validate a child zone against its parent's DS
    # ================================================================== #
    def _validate_zone(self, child: dns.name.Name, servers: List[str], ds_rrset, ds_rrsig,
                       parent: Optional[_Zone], direct: bool) -> Tuple[HopResult, _Zone]:
        hop = HopResult(zone=_zone_text(child), status=HopStatus.ERROR, servers=servers[:3])
        zone = _Zone(name=child, servers=servers, status=HopStatus.ERROR)

        if parent is not None and parent.status is HopStatus.INSECURE:
            zone.status = hop.status = HopStatus.INSECURE
            hop.add_step("Inherited insecure state", True, "parent zone is unsigned; no validation possible")
            self._load_keys(zone, direct)
            return hop, zone

        if child == dns.name.root:
            ds_rrset = self.validator.trust_anchors
            hop.add_step("Trust anchor loaded", True,
                         "root KSK DS: " + ", ".join(str(ds.key_tag) for ds in ds_rrset))
        elif ds_rrset is not None:
            outcome = verify_rrsig(ds_rrset, ds_rrsig, parent.dnskey if parent else None)
            hop.add_step("DS RRSIG verified with parent ZSK", outcome.ok, outcome.detail)
            if not outcome.ok:
                zone.status = hop.status = HopStatus.BOGUS
                hop.failure_stage = outcome.stage
                hop.failure_reason = f"DS record for {hop.zone} failed validation: {outcome.detail}"
                return hop, zone

        try:
            self._load_keys(zone, direct)
        except QueryError as exc:
            hop.add_step("DNSKEY retrieved", False, str(exc))
            hop.failure_stage = FailureStage.NETWORK
            hop.failure_reason = str(exc)
            return hop, zone

        ok, stage, steps = self.validator.validate_zone_keys(child, zone.dnskey, zone.dnskey_rrsig, ds_rrset)
        hop.steps.extend(steps)
        if ok:
            zone.status = hop.status = HopStatus.SECURE
            zone.ds = ds_rrset
        else:
            zone.status = hop.status = HopStatus.BOGUS
            hop.failure_stage = stage
            hop.failure_reason = steps[-1].detail if steps else "validation failed"
        return hop, zone

    def _load_keys(self, zone: _Zone, direct: bool) -> None:
        if not direct:
            zone.dnskey, zone.dnskey_rrsig = self.validator.fetch_dnskey(zone.name)
            return
        last_exc: Optional[QueryError] = None
        for server in zone.servers[:4]:
            try:
                zone.dnskey, zone.dnskey_rrsig = self.validator.fetch_dnskey(zone.name, nameserver=server)
            except QueryError as exc:
                last_exc = exc
                continue
            if zone.dnskey is not None:
                return
        if last_exc is not None and zone.dnskey is None:
            raise last_exc

    def _insecure_delegation(self, child: dns.name.Name, message, parent: _Zone) -> Tuple[bool, str]:
        """Check that the parent proved 'no DS' with a signed NSEC/NSEC3 record."""
        for rtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3):
            for rrset in rrsets_of_type(message, rtype, "authority"):
                rrsig = get_rrsig(message, rrset.name, rtype, sections=("authority",))
                outcome = verify_rrsig(rrset, rrsig, parent.dnskey)
                if outcome.ok:
                    return True, (f"{dns.rdatatype.to_text(rtype)} proves no DS for {_zone_text(child)} "
                                  f"({outcome.detail})")
                return False, f"{dns.rdatatype.to_text(rtype)} denial of DS failed: {outcome.detail}"
        return False, "no DS and no NSEC/NSEC3 proof of its absence"

    def _delegation_hop(self, child: dns.name.Name, servers: List[str], message, parent: _Zone,
                        direct: bool) -> Tuple[HopResult, _Zone]:
        """Validate a delegation described by ``message`` (a referral or a DS answer)."""
        ds_rrset = get_rrset(message, child, dns.rdatatype.DS)
        ds_rrsig = get_rrsig(message, child, dns.rdatatype.DS)
        if ds_rrset is None and parent.status is HopStatus.SECURE:
            proven, detail = self._insecure_delegation(child, message, parent)
            hop = HopResult(zone=_zone_text(child), status=HopStatus.INSECURE if proven else HopStatus.BOGUS,
                            servers=servers[:3])
            hop.add_step("Delegation has no DS", proven, detail)
            if not proven:
                hop.failure_stage = FailureStage.MISSING_DS
                hop.failure_reason = detail
            zone = _Zone(name=child, servers=servers, status=hop.status)
            if proven:
                try:
                    self._load_keys(zone, direct)
                except QueryError:
                    pass
            return hop, zone
        return self._validate_zone(child, servers, ds_rrset, ds_rrsig, parent, direct)

    # ================================================================== #
    # Iterative mode - real referral chasing from the root
    # ================================================================== #
    def _responding_zone(self, message, current: dns.name.Name) -> dns.name.Name:
        """Zone that produced ``message`` - the RRSIG signer, falling back to SOA owner."""
        best = current
        for section in (message.answer, message.authority):
            for rr in section:
                if rr.rdtype == dns.rdatatype.RRSIG:
                    for sig in rr:
                        if sig.signer.is_subdomain(current) and len(sig.signer.labels) > len(best.labels):
                            best = sig.signer
                elif rr.rdtype == dns.rdatatype.SOA and rr.name.is_subdomain(current) \
                        and len(rr.name.labels) > len(best.labels):
                    best = rr.name
        return best

    def _bridge(self, current: _Zone, target: dns.name.Name, ctx: _Context) -> Optional[_Zone]:
        """Validate every zone cut between ``current`` and ``target`` (same servers)."""
        zone = current
        labels = target.labels
        depth = len(current.name.labels)
        for i in range(len(labels) - depth - 1, -1, -1):
            candidate = dns.name.Name(labels[i:])
            try:
                message, _ = self.client.query_any(candidate, dns.rdatatype.DS, zone.servers[:4],
                                                   recursion_desired=False)
            except QueryError:
                return None
            ds = get_rrset(message, candidate, dns.rdatatype.DS, sections=("answer",))
            if ds is None:
                # NODATA: is it a zone cut at all?  Only if the NSEC/NSEC3 bitmap lists NS.
                is_cut = any(
                    bitmap_has_type(rd, dns.rdatatype.NS)
                    for rtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)
                    for rr in rrsets_of_type(message, rtype, "authority") for rd in rr
                )
                if not is_cut and candidate != target:
                    continue
            hop, zone = self._delegation_hop(candidate, zone.servers, message, zone, direct=True)
            ctx.result.path.append(hop)
            ctx.zones[candidate] = zone
            if zone.status is HopStatus.BOGUS:
                return None
        return zone

    def _resolve_iterative(self, qname: dns.name.Name, rdtype, ctx: _Context) -> None:
        result = ctx.result
        hop, zone = self._validate_zone(dns.name.root, list(self.root_servers), None, None, None, direct=True)
        result.path.append(hop)
        ctx.zones[dns.name.root] = zone
        if zone.status is HopStatus.BOGUS:
            result.status = "FAILED"
            return

        for _ in range(MAX_HOPS):
            response, server = self.client.query_any(qname, rdtype, zone.servers[:6], recursion_desired=False)

            # The server may have answered from a deeper zone than the one we were referred to.
            responding = self._responding_zone(response, zone.name)
            if responding != zone.name:
                bridged = self._bridge(zone, responding, ctx)
                if bridged is None:
                    result.status = "FAILED"
                    return
                zone = bridged

            # ---- final answer ----
            answer = get_rrset(response, qname, rdtype, sections=("answer",))
            cname = get_rrset(response, qname, dns.rdatatype.CNAME, sections=("answer",))
            if answer is not None or cname is not None:
                target = answer if answer is not None else cname
                target_type = rdtype if answer is not None else dns.rdatatype.CNAME
                rrsig = get_rrsig(response, qname, target_type, sections=("answer",))
                validation = self.validator.validate_records(
                    qname, target_type, target, rrsig, zone.dnskey, zone.dnskey_rrsig,
                    zone.ds if zone.name != dns.name.root else self.validator.trust_anchors, zone=zone.name,
                )
                result.answer_validation = validation
                if answer is not None:
                    result.answers = validation.answers
                    result.status = self._final_status(zone.status, validation)
                    return
                # CNAME - restart from the root for the target name (as real resolvers do).
                cname_target = next(iter(cname)).target
                result.cname_chain.append(_zone_text(cname_target))
                ctx.cname_depth += 1
                if ctx.cname_depth > MAX_CNAME:
                    result.status, result.error = "ERROR", "CNAME chain too long"
                    return
                if validation.status is not Status.VALID and zone.status is HopStatus.SECURE:
                    result.status = "FAILED"
                    return
                sub = ValidatingResolver(self.validator, self.client, "iterative",
                                         self.fallback_resolver, self.root_servers).resolve(cname_target, rdtype)
                result.answers = sub.answers
                if sub.path:
                    sub.path[0].cname_restart = True
                result.path.extend(sub.path)
                result.cname_chain.extend(sub.cname_chain)
                result.answer_validation = sub.answer_validation
                result.denial = sub.denial
                insecure_parent = zone.status is HopStatus.INSECURE and sub.status == "VERIFIED"
                result.status = "INSECURE" if insecure_parent else sub.status
                return

            # ---- referral ----
            ns_rrset = next((rr for rr in response.authority
                             if rr.rdtype == dns.rdatatype.NS and rr.name != zone.name
                             and rr.name.is_subdomain(zone.name)), None)
            if ns_rrset is not None and response.rcode() == dns.rcode.NOERROR:
                child = ns_rrset.name
                child_servers = self._glue_addresses(response, ns_rrset)
                hop, child_zone = self._delegation_hop(child, child_servers, response, zone, direct=True)
                result.path.append(hop)
                ctx.zones[child] = child_zone
                if child_zone.status is HopStatus.BOGUS:
                    result.status = "FAILED"
                    return
                zone = child_zone
                continue

            # ---- negative answer ----
            if response.rcode() in (dns.rcode.NXDOMAIN, dns.rcode.NOERROR):
                result.denial = self.denial.prove_from_response(
                    qname, rdtype, response, zone_dnskey_hint=(zone.name, zone.dnskey))
                result.status = "NXDOMAIN" if response.rcode() == dns.rcode.NXDOMAIN else "NODATA"
                if zone.status is HopStatus.INSECURE:
                    result.denial.add_step("Zone is insecure", True, "denial cannot be authenticated")
                return

            raise QueryError(f"unexpected response from {server}: rcode {dns.rcode.to_text(response.rcode())}")

        raise QueryError("too many referrals")

    def _glue_addresses(self, response, ns_rrset) -> List[str]:
        addresses: List[str] = []
        ns_names = [rd.target for rd in ns_rrset]
        for rr in response.additional:
            if rr.rdtype == dns.rdatatype.A and rr.name in ns_names:
                addresses.extend(rd.address for rd in rr)
        if not addresses:
            # Out-of-bailiwick nameservers: resolve their addresses via the recursive resolver.
            for ns_name in ns_names[:4]:
                try:
                    msg = self.client.query(ns_name, dns.rdatatype.A, nameserver=self.fallback_resolver)
                    a = get_rrset(msg, ns_name, dns.rdatatype.A, sections=("answer",))
                    if a is not None:
                        addresses.extend(rd.address for rd in a)
                except QueryError:
                    continue
        return addresses

    # ================================================================== #
    # Recursive mode - zone walk through a recursive resolver
    # ================================================================== #
    def _zone_cuts(self, qname: dns.name.Name) -> List[dns.name.Name]:
        """Every zone apex from the root down to ``qname``'s own zone."""
        cuts = [dns.name.root]
        labels = qname.labels[:-1]  # strip the root label
        for i in range(len(labels) - 1, -1, -1):
            candidate = dns.name.Name(labels[i:] + (b"",))
            msg = self.client.query(candidate, dns.rdatatype.SOA)
            if get_rrset(msg, candidate, dns.rdatatype.SOA, sections=("answer",)) is not None:
                cuts.append(candidate)
        return cuts

    def _resolve_recursive(self, qname: dns.name.Name, rdtype, ctx: _Context) -> None:
        result = ctx.result
        parent: Optional[_Zone] = None
        for cut in self._zone_cuts(qname):
            if cut == dns.name.root:
                hop, zone = self._validate_zone(cut, [self.client.nameserver], None, None, None, direct=False)
            else:
                message = self.validator.ds_client.query(cut, dns.rdatatype.DS)
                hop, zone = self._delegation_hop(cut, [self.client.nameserver], message, parent, direct=False)
            result.path.append(hop)
            ctx.zones[cut] = zone
            if zone.status is HopStatus.BOGUS:
                result.status = "FAILED"
                return
            parent = zone

        validation = self.validator.validate(qname, rdtype)
        result.answer_validation = validation
        result.answers = validation.answers
        if validation.failure_stage is FailureStage.NO_ANSWER:
            denial = self.denial.prove(qname, rdtype)
            result.denial = denial
            result.status = denial.result if denial.result in ("NXDOMAIN", "NODATA") else "ERROR"
            return
        result.status = self._final_status(parent.status if parent else HopStatus.SECURE, validation)

    # ================================================================== #
    @staticmethod
    def _final_status(zone_status: HopStatus, validation) -> str:
        if validation.status is Status.VALID and zone_status is HopStatus.SECURE:
            return "VERIFIED"
        if zone_status is HopStatus.INSECURE or validation.status is Status.UNSIGNED:
            return "INSECURE"
        if validation.status is Status.ERROR:
            return "ERROR"
        return "FAILED"
