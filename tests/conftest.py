"""Shared fixtures: a fully signed synthetic zone so tests never touch the network."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass

import dns.dnssec
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from dnssec_validator.validator import DNSSECValidator

ALG = "ECDSAP256SHA256"
LIFETIME = 30 * 24 * 3600


def rrset_from_text(name, rtype, *values, ttl=300, covers=None):
    rrset = dns.rrset.RRset(dns.name.from_text(name) if isinstance(name, str) else name,
                            dns.rdataclass.IN, dns.rdatatype.from_text(rtype) if isinstance(rtype, str) else rtype,
                            covers=covers or dns.rdatatype.NONE)
    for value in values:
        rrset.add(dns.rdata.from_text(dns.rdataclass.IN, rrset.rdtype, value), ttl=ttl)
    return rrset


@dataclass
class SignedZone:
    """A miniature DNSSEC-signed zone with a KSK, a ZSK and one A record."""

    origin: dns.name.Name
    ksk_private: object
    zsk_private: object
    ksk: object
    zsk: object
    dnskey: dns.rrset.RRset
    dnskey_rrsig: dns.rrset.RRset
    ds: dns.rrset.RRset
    a_name: dns.name.Name
    a: dns.rrset.RRset
    a_rrsig: dns.rrset.RRset

    def sign(self, rrset, with_ksk=False, inception=None, expiration=None, private=None, dnskey=None):
        private = private or (self.ksk_private if with_ksk else self.zsk_private)
        dnskey = dnskey or (self.ksk if with_ksk else self.zsk)
        kwargs = {"lifetime": LIFETIME} if inception is None else {"inception": inception, "expiration": expiration}
        sig = dns.dnssec.sign(rrset, private, self.origin, dnskey, **kwargs)
        out = dns.rrset.RRset(rrset.name, rrset.rdclass, dns.rdatatype.RRSIG, covers=rrset.rdtype)
        out.add(sig, ttl=rrset.ttl)
        return out


def make_zone(origin="example.test.", a_name="www.example.test.", address="192.0.2.10") -> SignedZone:
    origin = dns.name.from_text(origin)
    ksk_private = ec.generate_private_key(ec.SECP256R1())
    zsk_private = ec.generate_private_key(ec.SECP256R1())
    ksk = dns.dnssec.make_dnskey(ksk_private.public_key(), ALG, flags=257)
    zsk = dns.dnssec.make_dnskey(zsk_private.public_key(), ALG, flags=256)

    dnskey = dns.rrset.RRset(origin, dns.rdataclass.IN, dns.rdatatype.DNSKEY)
    dnskey.add(ksk, ttl=3600)
    dnskey.add(zsk, ttl=3600)

    ds = dns.rrset.RRset(origin, dns.rdataclass.IN, dns.rdatatype.DS)
    ds.add(dns.dnssec.make_ds(origin, ksk, "SHA256"), ttl=3600)

    zone = SignedZone(origin, ksk_private, zsk_private, ksk, zsk, dnskey, None, ds,
                      dns.name.from_text(a_name), rrset_from_text(a_name, "A", address), None)
    zone.dnskey_rrsig = zone.sign(dnskey, with_ksk=True)
    zone.a_rrsig = zone.sign(zone.a)
    return zone


class OfflineValidator(DNSSECValidator):
    """Validator whose fetches are served from an in-memory zone instead of the network."""

    def __init__(self, zone: SignedZone, ds=None):
        super().__init__()
        self.zone = zone
        self._ds = ds if ds is not None else zone.ds

    def fetch_dnskey(self, zone, nameserver=None):
        return self.zone.dnskey, self.zone.dnskey_rrsig

    def fetch_ds(self, zone, nameserver=None):
        return self._ds, None


@pytest.fixture
def zone() -> SignedZone:
    return make_zone()


@pytest.fixture
def validator(zone) -> DNSSECValidator:
    return OfflineValidator(zone)


@pytest.fixture
def now() -> float:
    return time.time()


def pytest_configure(config):
    config.addinivalue_line("markers", "network: needs Internet access (set DNSSEC_NETWORK_TESTS=1 to run)")


def pytest_collection_modifyitems(config, items):
    if os.environ.get("DNSSEC_NETWORK_TESTS"):
        return
    skip = pytest.mark.skip(reason="network tests disabled (set DNSSEC_NETWORK_TESTS=1)")
    for item in items:
        if "network" in item.keywords:
            item.add_marker(skip)
