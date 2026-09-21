"""Q4 - key lifecycle classification on synthetic key sets (no network)."""

import time

import dns.dnssec
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from dnssec_validator.lifecycle import LifecycleAnalyzer, key_bits
from dnssec_validator.validator import key_tag
from tests.conftest import ALG, OfflineValidator


def analyzer(zone):
    return LifecycleAnalyzer(OfflineValidator(zone))


def new_key(flags=257, alg=ALG):
    private = ec.generate_private_key(ec.SECP256R1())
    return private, dns.dnssec.make_dnskey(private.public_key(), alg, flags=flags)


def keyset(zone, *keys):
    rrset = dns.rrset.RRset(zone.origin, zone.dnskey.rdclass, dns.rdatatype.DNSKEY)
    for key in keys:
        rrset.add(key, ttl=3600)
    return rrset


def ds_for(zone, *keys):
    rrset = dns.rrset.RRset(zone.origin, zone.ds.rdclass, dns.rdatatype.DS)
    for key in keys:
        rrset.add(dns.dnssec.make_ds(zone.origin, key, "SHA256"), ttl=3600)
    return rrset


def test_stable_zone(zone):
    result = analyzer(zone).analyze_records(zone.origin, zone.dnskey, zone.dnskey_rrsig, zone.ds, [zone.a_rrsig])
    assert result.status == "STABLE"
    roles = {k.role: k for k in result.keys}
    assert roles["KSK"].signs_dnskey and not roles["KSK"].signs_data and roles["KSK"].ds_published
    assert roles["ZSK"].signs_data and not roles["ZSK"].signs_dnskey and not roles["ZSK"].ds_published
    assert result.ds_records[0].matches_key
    assert any("parent/child linkage consistent" in o for o in result.observations)
    assert all(s.valid_now for s in result.signatures)
    assert {s.type_covered for s in result.signatures} == {"DNSKEY", "A"}


def test_ksk_rollover_ds_matches_old_only(zone):
    _, new_ksk = new_key(257)
    keys = keyset(zone, zone.ksk, zone.zsk, new_ksk)
    result = analyzer(zone).analyze_records(zone.origin, keys, zone.sign(keys, with_ksk=True), zone.ds, [zone.a_rrsig])
    assert result.status == "KSK Rollover in Progress"
    assert any("Old + new KSK present" in o for o in result.observations)
    assert any(f"DS matches only KSK {key_tag(zone.ksk)}" in o for o in result.observations)


def test_ksk_rollover_double_ds(zone):
    _, new_ksk = new_key(257)
    keys = keyset(zone, zone.ksk, zone.zsk, new_ksk)
    result = analyzer(zone).analyze_records(zone.origin, keys, zone.sign(keys, with_ksk=True),
                                            ds_for(zone, zone.ksk, new_ksk), [zone.a_rrsig])
    assert result.status == "KSK Rollover in Progress"
    assert any("double-DS phase" in o for o in result.observations)


def test_zsk_prepublish_rollover(zone):
    _, new_zsk = new_key(256)
    keys = keyset(zone, zone.ksk, zone.zsk, new_zsk)
    result = analyzer(zone).analyze_records(zone.origin, keys, zone.sign(keys, with_ksk=True), zone.ds, [zone.a_rrsig])
    assert result.status == "ZSK Rollover in Progress"
    assert any("pre-publish" in o for o in result.observations)


def test_zsk_double_signature_rollover(zone):
    new_private, new_zsk = new_key(256)
    keys = keyset(zone, zone.ksk, zone.zsk, new_zsk)
    second_sig = zone.sign(zone.a, private=new_private, dnskey=new_zsk)
    result = analyzer(zone).analyze_records(zone.origin, keys, zone.sign(keys, with_ksk=True), zone.ds,
                                            [zone.a_rrsig, second_sig])
    assert result.status == "ZSK Rollover in Progress"
    assert any("double-signed" in o for o in result.observations)


def test_ds_mismatch(zone):
    _, stranger = new_key(257)
    result = analyzer(zone).analyze_records(zone.origin, zone.dnskey, zone.dnskey_rrsig, ds_for(zone, stranger),
                                            [zone.a_rrsig])
    assert result.status == "DS MISMATCH"
    assert not result.ds_records[0].matches_key


def test_ds_not_published(zone):
    result = analyzer(zone).analyze_records(zone.origin, zone.dnskey, zone.dnskey_rrsig, None, [zone.a_rrsig])
    assert result.status == "DS NOT PUBLISHED"


def test_unsigned_zone(zone):
    result = analyzer(zone).analyze_records(zone.origin, None, None, None)
    assert result.status == "UNSIGNED"
    result = analyzer(zone).analyze_records(zone.origin, None, None, zone.ds)
    assert result.status == "DS MISMATCH"


def test_algorithm_rollover(zone):
    rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_ksk = dns.dnssec.make_dnskey(rsa_private.public_key(), "RSASHA256", flags=257)
    keys = keyset(zone, zone.ksk, zone.zsk, rsa_ksk)
    result = analyzer(zone).analyze_records(zone.origin, keys, zone.sign(keys, with_ksk=True), zone.ds, [zone.a_rrsig])
    assert result.status == "Algorithm Rollover in Progress"
    assert key_bits(rsa_ksk) == 2048
    assert key_bits(zone.ksk) == 256


def test_expired_signatures(zone):
    past = int(time.time()) - 10 * 86400
    old_sig = zone.sign(zone.a, inception=past - 86400, expiration=past)
    result = analyzer(zone).analyze_records(zone.origin, zone.dnskey, zone.dnskey_rrsig, zone.ds, [old_sig])
    assert result.status == "SIGNATURES EXPIRED"
    assert any(not s.valid_now for s in result.signatures)


def test_combined_signing_key(zone):
    csk_private, csk = new_key(257)
    keys = keyset(zone, csk)
    dnskey_sig = zone.sign(keys, private=csk_private, dnskey=csk)
    a_sig = zone.sign(zone.a, private=csk_private, dnskey=csk)
    result = analyzer(zone).analyze_records(zone.origin, keys, dnskey_sig, ds_for(zone, csk), [a_sig])
    assert result.status == "STABLE"
    assert result.keys[0].role == "CSK"
    assert any("Combined Signing Key" in o for o in result.observations)


def test_to_dict(zone):
    import json
    result = analyzer(zone).analyze_records(zone.origin, zone.dnskey, zone.dnskey_rrsig, zone.ds, [zone.a_rrsig])
    payload = result.to_dict()
    json.dumps(payload)
    assert payload["status"] == "STABLE" and len(payload["keys"]) == 2
