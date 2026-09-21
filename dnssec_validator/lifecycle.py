"""DNSSEC key lifecycle analysis (Q4).

Zone operators periodically *roll* their keys.  During a rollover the old and
new keys coexist for a while, and the parent's DS record may lag behind.  This
module inspects a zone's ``DNSKEY``, ``RRSIG``, ``DS`` (and ``CDS``/``CDNSKEY``)
records and reports:

* the inventory of keys (role, algorithm, size, key tag, what each one signs),
* whether the parent DS matches every KSK, only the old one, or none,
* signature validity windows and how close they are to expiry, and
* an overall status such as ``STABLE``, ``KSK Rollover in Progress``,
  ``ZSK Rollover in Progress``, ``Algorithm Rollover in Progress`` or
  ``DS MISMATCH``.

Like the validator, the analysis is split into a fetching part and a pure
:meth:`LifecycleAnalyzer.analyze_records` so that it can be unit tested with
synthetic key sets.
"""

from __future__ import annotations

import datetime as _dt
import time
from typing import List, Optional, Set

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rrset

from .models import DSInfo, KeyInfo, LifecycleResult, SignatureInfo
from .transport import QueryError, get_rrset, get_rrsig, to_name
from .validator import DNSSECValidator, is_ksk, key_tag, match_ds

EXPIRY_WARNING_DAYS = 3.0


def algorithm_name(algorithm: int) -> str:
    try:
        return dns.dnssec.algorithm_to_text(algorithm)
    except Exception:  # pragma: no cover
        return f"ALG{algorithm}"


def key_bits(dnskey) -> Optional[int]:
    """Best-effort key size in bits for the common algorithms."""
    alg = int(dnskey.algorithm)
    key = dnskey.key
    if alg in (5, 7, 8, 10):  # RSA variants: RFC 3110 exponent-length prefix
        if not key:
            return None
        if key[0] == 0:
            exp_len = (key[1] << 8) | key[2]
            modulus = key[3 + exp_len:]
        else:
            exp_len = key[0]
            modulus = key[1 + exp_len:]
        return len(modulus) * 8
    return {13: 256, 14: 384, 15: 256, 16: 456}.get(alg)


def _fmt_time(ts: int) -> str:
    return _dt.datetime.fromtimestamp(ts, tz=_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


class LifecycleAnalyzer:
    """Audit the key material of a zone and classify its rollover state."""

    def __init__(self, validator: Optional[DNSSECValidator] = None) -> None:
        self.validator = validator or DNSSECValidator()

    # ----------------------------------------------------------------- #
    def analyze(self, domain, probe_type="A") -> LifecycleResult:
        """Fetch DNSKEY / RRSIG / DS / CDS / CDNSKEY for ``domain`` and analyze them."""
        zone = to_name(domain)
        result = LifecycleResult(domain=zone.to_text(omit_final_dot=True) or ".")
        try:
            dnskey, dnskey_rrsig = self.validator.fetch_dnskey(zone)
            ds, _ = self.validator.fetch_ds(zone)
            data_rrsigs = []
            for rtype in (probe_type, "SOA"):
                msg = self.validator.client.query(zone, rtype)
                sig = get_rrsig(msg, zone, rtype, sections=("answer",))
                if sig is not None:
                    data_rrsigs.append(sig)
            cds_msg = self.validator.client.query(zone, dns.rdatatype.CDS)
            cds = get_rrset(cds_msg, zone, dns.rdatatype.CDS, sections=("answer",))
            cdnskey_msg = self.validator.client.query(zone, dns.rdatatype.CDNSKEY)
            cdnskey = get_rrset(cdnskey_msg, zone, dns.rdatatype.CDNSKEY, sections=("answer",))
        except QueryError as exc:
            result.status, result.error = "ERROR", str(exc)
            return result
        return self.analyze_records(zone, dnskey, dnskey_rrsig, ds, data_rrsigs, cds, cdnskey, result=result)

    # ----------------------------------------------------------------- #
    def analyze_records(
        self,
        zone,
        dnskey_rrset: Optional[dns.rrset.RRset],
        dnskey_rrsig: Optional[dns.rrset.RRset],
        ds_rrset: Optional[dns.rrset.RRset],
        data_rrsigs: Optional[List[dns.rrset.RRset]] = None,
        cds_rrset: Optional[dns.rrset.RRset] = None,
        cdnskey_rrset: Optional[dns.rrset.RRset] = None,
        now: Optional[float] = None,
        result: Optional[LifecycleResult] = None,
    ) -> LifecycleResult:
        zone = to_name(zone)
        now = now if now is not None else time.time()
        result = result or LifecycleResult(domain=zone.to_text(omit_final_dot=True) or ".")
        data_rrsigs = data_rrsigs or []
        result.cds_present = bool(cds_rrset)
        result.cdnskey_present = bool(cdnskey_rrset)

        if not dnskey_rrset:
            result.status = "UNSIGNED"
            result.observations.append("No DNSKEY records published - zone is not DNSSEC signed")
            if ds_rrset:
                result.status = "DS MISMATCH"
                result.observations.append("Parent publishes DS records but the zone has no DNSKEY (broken chain)")
            return result

        # ---- key inventory -----------------------------------------
        signer_tags_dnskey: Set[int] = {s.key_tag for s in (dnskey_rrsig or [])}
        signer_tags_data: Set[int] = {s.key_tag for rrsig in data_rrsigs for s in rrsig}
        ds_matched_tags: Set[int] = set()
        if ds_rrset:
            for ds in ds_rrset:
                single = dns.rrset.RRset(zone, ds_rrset.rdclass, ds_rrset.rdtype)
                single.add(ds)
                tag, _ = match_ds(zone, dnskey_rrset, single)
                if tag is not None:
                    ds_matched_tags.add(tag)

        keys: List[KeyInfo] = []
        for key in dnskey_rrset:
            tag = key_tag(key)
            signs_dnskey = tag in signer_tags_dnskey
            signs_data = tag in signer_tags_data
            role = "KSK" if is_ksk(key) else "ZSK"
            if is_ksk(key) and signs_data and signs_dnskey and len(dnskey_rrset) == 1:
                role = "CSK"
            keys.append(KeyInfo(
                key_tag=tag, role=role, flags=key.flags, algorithm=int(key.algorithm),
                algorithm_name=algorithm_name(key.algorithm), bits=key_bits(key),
                signs_dnskey=signs_dnskey, signs_data=signs_data, ds_published=tag in ds_matched_tags,
            ))
        result.keys = sorted(keys, key=lambda k: (k.role != "KSK", k.key_tag))

        ksk_list = [k for k in keys if k.role in ("KSK", "CSK")]
        zsk_list = [k for k in keys if k.role == "ZSK"]

        # ---- DS records ---------------------------------------------
        for ds in (ds_rrset or []):
            result.ds_records.append(DSInfo(key_tag=ds.key_tag, algorithm=int(ds.algorithm),
                                            digest_type=int(ds.digest_type), matches_key=ds.key_tag in ds_matched_tags))

        # ---- signatures ---------------------------------------------
        for rrsig in [dnskey_rrsig] + data_rrsigs:
            for sig in (rrsig or []):
                remaining = (sig.expiration - now) / 86400.0
                result.signatures.append(SignatureInfo(
                    type_covered=dns.rdatatype.to_text(sig.type_covered), key_tag=sig.key_tag,
                    algorithm=int(sig.algorithm), inception=_fmt_time(sig.inception),
                    expiration=_fmt_time(sig.expiration), days_remaining=round(remaining, 2),
                    valid_now=sig.inception <= now <= sig.expiration,
                ))

        # ---- observations & status ----------------------------------
        obs = result.observations
        algorithms = {k.algorithm for k in keys}
        status = "STABLE"

        if len(algorithms) > 1:
            status = "Algorithm Rollover in Progress"
            obs.append("Keys with different algorithms coexist: " + ", ".join(sorted({k.algorithm_name for k in keys})))

        if len(ksk_list) > 1:
            if status == "STABLE":
                status = "KSK Rollover in Progress"
            obs.append(f"Old + new KSK present ({len(ksk_list)} KSKs: "
                       + ", ".join(str(k.key_tag) for k in ksk_list) + ")")
            published = [k for k in ksk_list if k.ds_published]
            if len(published) == 1 and len(ksk_list) > 1:
                obs.append(f"DS matches only KSK {published[0].key_tag} - parent DS not yet updated for the new key"
                           if published[0].signs_dnskey else
                           f"DS matches only KSK {published[0].key_tag} (old key retained until DS TTL expires)")
            elif len(published) == len(ksk_list):
                obs.append("DS published for every KSK - double-DS phase, old KSK can be retired")
            signing = [k for k in ksk_list if k.signs_dnskey]
            if len(signing) > 1:
                obs.append("DNSKEY RRset is double-signed by " + ", ".join(str(k.key_tag) for k in signing))
        elif len(ksk_list) == 1 and ksk_list[0].role == "CSK":
            obs.append(f"Single Combined Signing Key (CSK {ksk_list[0].key_tag}) signs both DNSKEY and zone data")

        if len(zsk_list) > 1:
            if status == "STABLE":
                status = "ZSK Rollover in Progress"
            active = [k for k in zsk_list if k.signs_data]
            obs.append(f"Multiple ZSKs present ({len(zsk_list)}: " + ", ".join(str(k.key_tag) for k in zsk_list) + ")")
            if len(active) == 1:
                obs.append(f"Only ZSK {active[0].key_tag} currently signs zone data - pre-publish rollover "
                           "(new key published ahead of use, or old key kept for cache expiry)")
            elif len(active) > 1:
                obs.append("Zone data is double-signed by ZSKs " + ", ".join(str(k.key_tag) for k in active))
            else:
                obs.append("None of the ZSKs sign the probed records (signed by the KSK/CSK instead)")

        if not ds_rrset:
            if zone == dns.name.root:
                obs.append("Root zone - trust is established by the configured trust anchor, not a DS record")
            else:
                status = "DS NOT PUBLISHED" if status == "STABLE" else status
                obs.append("Parent zone publishes no DS - island of security, resolvers treat the zone as insecure")
        elif not ds_matched_tags:
            status = "DS MISMATCH"
            obs.append("DS records in the parent match none of the published KSKs - chain of trust is broken")
        else:
            stale = [d for d in result.ds_records if not d.matches_key]
            if stale:
                obs.append("Stale DS in parent for key tag(s) " + ", ".join(str(d.key_tag) for d in stale)
                           + " (no matching DNSKEY - old key already removed)")
            if len(ksk_list) == 1 and not stale:
                obs.append(f"DS matches the active KSK {ksk_list[0].key_tag} - parent/child linkage consistent")

        if result.cds_present or result.cdnskey_present:
            obs.append("CDS/CDNSKEY published - zone requests automated DS update at the parent (RFC 7344/8078)")

        expiring = [s for s in result.signatures if 0 <= s.days_remaining < EXPIRY_WARNING_DAYS]
        expired = [s for s in result.signatures if not s.valid_now]
        if expired:
            status = "SIGNATURES EXPIRED"
            obs.append("Expired/not-yet-valid signatures over " + ", ".join(sorted({s.type_covered for s in expired})))
        elif expiring:
            obs.append("Short-lived signatures (< %d days left): " % EXPIRY_WARNING_DAYS
                       + ", ".join(f"{s.type_covered} ({s.days_remaining}d)" for s in expiring)
                       + " - typical of online signing; must be re-signed before expiry")

        if status == "STABLE" and len(obs) == 0:
            obs.append("Single KSK and single ZSK, DS consistent - normal steady-state operation")
        result.status = status
        return result
