"""Q5 - tampering scenarios and the local tampered nameserver (no Internet needed)."""

import socket

import dns.flags
import dns.message
import dns.query
import dns.rdatatype
import pytest

from dnssec_validator.models import FailureStage, Status
from dnssec_validator.tamper import (
    AttackerKeys,
    GenuineRecords,
    TamperedServer,
    TamperLab,
    analysis_text,
    corrupt_signature,
    replace_rdata,
)
from tests.conftest import OfflineValidator


@pytest.fixture
def genuine(zone):
    return GenuineRecords(zone.a_name, "A", zone.a, zone.a_rrsig, zone.origin, zone.dnskey, zone.dnskey_rrsig, zone.ds)


@pytest.fixture
def lab(zone, genuine, monkeypatch):
    lab = TamperLab(OfflineValidator(zone), fake_ip="6.6.6.6")
    monkeypatch.setattr(lab, "snapshot", lambda name, rtype="A": genuine)
    return lab


def test_every_scenario_fails_at_the_predicted_stage(lab, zone):
    scenarios = lab.run(zone.a_name, "A")
    assert [s.name for s in scenarios] == list(TamperLab.SCENARIOS)
    for scenario in scenarios:
        assert scenario.result.failure_stage == scenario.expected_stage, scenario.name
    by_name = {s.name: s.result for s in scenarios}
    assert by_name["baseline"].status is Status.VALID
    assert by_name["tamper-ip"].answers == ["6.6.6.6"]
    assert by_name["tamper-ip"].failure_stage is FailureStage.RRSIG_VERIFICATION
    assert by_name["corrupt-rrsig"].failure_stage is FailureStage.RRSIG_VERIFICATION
    assert by_name["strip-rrsig"].status is Status.UNSIGNED
    assert by_name["forged-signature"].failure_stage is FailureStage.DNSKEY_MISMATCH
    assert by_name["forged-chain"].failure_stage is FailureStage.CHAIN_OF_TRUST


def test_scenario_subset_always_includes_baseline(lab, zone):
    scenarios = lab.run(zone.a_name, "A", ["forged-chain"])
    assert [s.name for s in scenarios] == ["baseline", "forged-chain"]


def test_replace_rdata_and_corrupt_signature(zone):
    fake = replace_rdata(zone.a, ["6.6.6.6"])
    assert [rd.to_text() for rd in fake] == ["6.6.6.6"] and fake.ttl == zone.a.ttl
    corrupted = corrupt_signature(zone.a_rrsig)
    original = next(iter(zone.a_rrsig)).signature
    assert next(iter(corrupted)).signature != original
    assert len(next(iter(corrupted)).signature) == len(original)


def test_attacker_keys_sign_but_are_not_in_ds(zone):
    attacker = AttackerKeys(zone.origin)
    keys = attacker.dnskey_rrset()
    assert {k.flags for k in keys} == {256, 257}
    sig = attacker.sign(keys, with_ksk=True)
    assert next(iter(sig)).signer == zone.origin
    from dnssec_validator.validator import match_ds
    assert match_ds(zone.origin, keys, zone.ds)[0] is None


def test_analysis_text_mentions_every_scenario(lab, zone):
    scenarios = lab.run(zone.a_name, "A")
    text = "\n".join(analysis_text(scenarios, "www.example.test"))
    for name in TamperLab.SCENARIOS:
        assert name in text
    assert "SERVFAIL" in text and "AD" in text


def _free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_tampered_server_serves_fake_ip_with_original_rrsig(zone, genuine):
    port = _free_udp_port()
    with TamperedServer(genuine, fake_ip="6.6.6.6", port=port):
        query = dns.message.make_query(zone.a_name, "A", want_dnssec=True)
        response = dns.query.udp(query, "127.0.0.1", port=port, timeout=3)
    assert response.flags & dns.flags.AA
    assert not response.flags & dns.flags.AD
    answers = {rr.rdtype: rr for rr in response.answer}
    assert [rd.to_text() for rd in answers[dns.rdatatype.A]] == ["6.6.6.6"]
    assert next(iter(answers[dns.rdatatype.RRSIG])).signature == next(iter(zone.a_rrsig)).signature

    # A validator that trusts the zone's real keys rejects what the server served.
    validator = OfflineValidator(zone)
    result = validator.validate_records(zone.a_name, "A", answers[dns.rdatatype.A], answers[dns.rdatatype.RRSIG],
                                        zone.dnskey, zone.dnskey_rrsig, zone.ds, zone=zone.origin)
    assert result.status is Status.INVALID and result.failure_stage is FailureStage.RRSIG_VERIFICATION


def test_tampered_server_omits_rrsig_without_do_bit(zone, genuine):
    port = _free_udp_port()
    with TamperedServer(genuine, port=port):
        query = dns.message.make_query(zone.a_name, "A", want_dnssec=False)
        response = dns.query.udp(query, "127.0.0.1", port=port, timeout=3)
    assert {rr.rdtype for rr in response.answer} == {dns.rdatatype.A}
