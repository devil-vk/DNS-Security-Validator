"""Q1 - chain-of-trust validation on a synthetic signed zone (no network)."""

import time

import dns.dnssec
import dns.name
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from dnssec_validator.models import FailureStage, Status
from dnssec_validator.validator import (
    ROOT_TRUST_ANCHORS,
    key_tag,
    match_ds,
    root_trust_anchor_rrset,
    verify_rrsig,
)
from tests.conftest import ALG, make_zone, rrset_from_text


def run(validator, zone, **overrides):
    params = dict(rrset=zone.a, rrsig=zone.a_rrsig, dnskey_rrset=zone.dnskey,
                  dnskey_rrsig=zone.dnskey_rrsig, ds_rrset=zone.ds)
    params.update(overrides)
    return validator.validate_records(zone.a_name, "A", zone=zone.origin, **params)


def test_genuine_records_are_valid(validator, zone):
    result = run(validator, zone)
    assert result.status is Status.VALID
    assert result.valid
    assert result.failure_stage is None
    assert all(step.ok for step in result.steps)
    assert result.signing_key_tags == [key_tag(zone.zsk)]
    assert result.ksk_key_tags == [key_tag(zone.ksk)]
    assert result.matched_ds_key_tag == key_tag(zone.ksk)
    assert result.zone == "example.test"
    assert result.answers == ["192.0.2.10"]
    names = [s.name for s in result.steps]
    assert "DNSKEY retrieved" in names
    assert "RRSIG verified using ZSK" in names
    assert "DS matched parent" in names


def test_changed_address_fails_rrsig_verification(validator, zone):
    tampered = rrset_from_text(zone.a_name, "A", "6.6.6.6")
    result = run(validator, zone, rrset=tampered)
    assert result.status is Status.INVALID
    assert result.failure_stage is FailureStage.RRSIG_VERIFICATION
    assert "RRSIG verification failed for A record" in result.failure_reason
    # Everything up to the signature check succeeded; the failure is pinpointed.
    assert [s.ok for s in result.steps] == [True, True, True, False]


def test_corrupted_signature_fails_rrsig_verification(validator, zone):
    sig = next(iter(zone.a_rrsig))
    bad = bytearray(sig.signature)
    bad[0] ^= 0x01
    corrupted = dns.rrset.RRset(zone.a_name, zone.a_rrsig.rdclass, dns.rdatatype.RRSIG, covers=dns.rdatatype.A)
    corrupted.add(sig.replace(signature=bytes(bad)), ttl=300)
    result = run(validator, zone, rrsig=corrupted)
    assert result.failure_stage is FailureStage.RRSIG_VERIFICATION


def test_missing_rrsig_is_reported_as_unsigned(validator, zone):
    result = run(validator, zone, rrsig=None)
    assert result.status is Status.UNSIGNED
    assert result.failure_stage is FailureStage.MISSING_RRSIG


def test_missing_answer(validator, zone):
    result = run(validator, zone, rrset=None)
    assert result.status is Status.INVALID
    assert result.failure_stage is FailureStage.NO_ANSWER


def test_missing_dnskey(validator, zone):
    result = run(validator, zone, dnskey_rrset=None)
    assert result.failure_stage is FailureStage.MISSING_DNSKEY


def test_signature_by_unknown_key_is_dnskey_mismatch(validator, zone):
    attacker = ec.generate_private_key(ec.SECP256R1())
    attacker_key = dns.dnssec.make_dnskey(attacker.public_key(), ALG, flags=256)
    forged = zone.sign(rrset_from_text(zone.a_name, "A", "6.6.6.6"), private=attacker, dnskey=attacker_key)
    result = run(validator, zone, rrset=rrset_from_text(zone.a_name, "A", "6.6.6.6"), rrsig=forged)
    assert result.failure_stage is FailureStage.DNSKEY_MISMATCH
    assert str(key_tag(attacker_key)) in result.failure_reason


def test_forged_key_set_breaks_chain_of_trust(validator, zone):
    ksk_priv = ec.generate_private_key(ec.SECP256R1())
    zsk_priv = ec.generate_private_key(ec.SECP256R1())
    ksk = dns.dnssec.make_dnskey(ksk_priv.public_key(), ALG, flags=257)
    zsk = dns.dnssec.make_dnskey(zsk_priv.public_key(), ALG, flags=256)
    fake_keys = dns.rrset.RRset(zone.origin, zone.dnskey.rdclass, dns.rdatatype.DNSKEY)
    fake_keys.add(ksk, ttl=3600)
    fake_keys.add(zsk, ttl=3600)
    fake_a = rrset_from_text(zone.a_name, "A", "6.6.6.6")
    result = run(
        validator, zone, rrset=fake_a,
        rrsig=zone.sign(fake_a, private=zsk_priv, dnskey=zsk),
        dnskey_rrset=fake_keys, dnskey_rrsig=zone.sign(fake_keys, private=ksk_priv, dnskey=ksk),
    )
    # Signatures verify under the attacker's keys, but the parent DS does not vouch for them.
    assert result.steps[3].ok and result.steps[4].ok
    assert result.failure_stage is FailureStage.CHAIN_OF_TRUST
    assert result.status is Status.INVALID


def test_missing_ds_is_unsigned_delegation(validator, zone):
    result = run(validator, zone, ds_rrset=None)
    assert result.status is Status.UNSIGNED
    assert result.failure_stage is FailureStage.MISSING_DS


def test_wrong_ds_digest_breaks_chain(validator, zone):
    other = ec.generate_private_key(ec.SECP256R1())
    other_ksk = dns.dnssec.make_dnskey(other.public_key(), ALG, flags=257)
    wrong_ds = dns.rrset.RRset(zone.origin, zone.ds.rdclass, dns.rdatatype.DS)
    wrong_ds.add(dns.dnssec.make_ds(zone.origin, other_ksk, "SHA256"), ttl=3600)
    result = run(validator, zone, ds_rrset=wrong_ds)
    assert result.failure_stage is FailureStage.CHAIN_OF_TRUST


def test_broken_dnskey_self_signature(validator, zone):
    # Sign the DNSKEY RRset with the ZSK only: the KSK named by the DS must vouch for the key set.
    zsk_signed = zone.sign(zone.dnskey, with_ksk=True, private=zone.zsk_private, dnskey=zone.zsk)
    result = run(validator, zone, dnskey_rrsig=zsk_signed)
    # The signature itself verifies, but the DS points at the KSK, which did not sign the
    # key set - so the secure entry point is not vouching for it (RFC 4035 §5.2).
    assert result.steps[4].ok
    assert result.failure_stage is FailureStage.CHAIN_OF_TRUST
    assert "did not sign the DNSKEY RRset" in result.failure_reason
    # A DNSKEY RRset with a corrupted self-signature is rejected one step earlier.
    sig = next(iter(zone.dnskey_rrsig))
    bad = bytearray(sig.signature)
    bad[-1] ^= 0xFF
    broken = dns.rrset.RRset(zone.origin, zone.dnskey_rrsig.rdclass, dns.rdatatype.RRSIG, covers=dns.rdatatype.DNSKEY)
    broken.add(sig.replace(signature=bytes(bad)), ttl=3600)
    result = run(validator, zone, dnskey_rrsig=broken)
    assert result.failure_stage is FailureStage.DNSKEY_SELF_SIGNATURE


def test_expired_signature(validator, zone):
    past_start = int(time.time()) - 200 * 86400
    expired = zone.sign(zone.a, inception=past_start, expiration=past_start + 86400)
    result = run(validator, zone, rrsig=expired)
    assert result.failure_stage is FailureStage.SIGNATURE_EXPIRED

    # ...but valid when evaluated at the time it was signed (DNSKEY signed in the same window).
    old_dnskey_sig = zone.sign(zone.dnskey, with_ksk=True, inception=past_start, expiration=past_start + 86400)
    result = validator.validate_records(zone.a_name, "A", zone.a, expired, zone.dnskey, old_dnskey_sig, zone.ds,
                                        zone=zone.origin, now=past_start + 100)
    assert result.status is Status.VALID


def test_verify_rrsig_reports_roles(zone):
    outcome = verify_rrsig(zone.a, zone.a_rrsig, zone.dnskey)
    assert outcome.ok and outcome.roles == ["ZSK"]
    outcome = verify_rrsig(zone.dnskey, zone.dnskey_rrsig, zone.dnskey)
    assert outcome.ok and outcome.roles == ["KSK"]


def test_match_ds_supports_sha256_and_sha384(zone):
    # SHA-1 DS digests are refused by dnspython's RFC 8624 policy, so only modern digests are exercised.
    for digest in ("SHA256", "SHA384"):
        ds = dns.rrset.RRset(zone.origin, zone.ds.rdclass, dns.rdatatype.DS)
        ds.add(dns.dnssec.make_ds(zone.origin, zone.ksk, digest), ttl=0)
        tag, detail = match_ds(zone.origin, zone.dnskey, ds)
        assert tag == key_tag(zone.ksk), detail


def test_root_trust_anchors_are_well_formed():
    rrset = root_trust_anchor_rrset()
    assert rrset.name == dns.name.root
    assert {ds.key_tag for ds in rrset} == {20326, 38696}
    assert all(ds.algorithm == 8 and ds.digest_type == 2 for ds in rrset)
    assert len(ROOT_TRUST_ANCHORS) == 2


def test_to_dict_is_json_friendly(validator, zone):
    import json
    payload = run(validator, zone).to_dict()
    json.dumps(payload)
    assert payload["status"] == "VALID"
    assert payload["steps"][-1]["name"] == "DS matched parent"


def test_trust_anchor_parsing(tmp_path):
    from dnssec_validator.validator import load_trust_anchor_file, parse_trust_anchor, trust_anchor_rrset

    ds = parse_trust_anchor("20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D")
    assert ds.key_tag == 20326 and ds.digest_type == 2
    # A DNSKEY (BIND .key line) is converted to its SHA-256 DS.
    zone = make_zone()
    line = ". IN DNSKEY " + zone.ksk.to_text()
    converted = parse_trust_anchor(line)
    assert converted.key_tag == key_tag(zone.ksk)
    assert converted.digest == dns.dnssec.make_ds(dns.name.root, zone.ksk, "SHA256").digest
    keyfile = tmp_path / "K.+013+00000.key"
    keyfile.write_text("; comment line\n" + line + "\n")
    rrset = load_trust_anchor_file(str(keyfile))
    assert rrset.name == dns.name.root and len(rrset) == 1
    assert len(trust_anchor_rrset(ROOT_TRUST_ANCHORS)) == 2
    empty = tmp_path / "empty.key"
    empty.write_text("; nothing here\n")
    with pytest.raises(ValueError):
        load_trust_anchor_file(str(empty))
