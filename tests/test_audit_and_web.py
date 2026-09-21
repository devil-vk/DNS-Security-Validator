"""Audit scoring (pure) and the web dashboard / HTML report."""

import json
import urllib.request

import pytest

from dnssec_validator.audit import AuditReport, SecurityAuditor, grade_for, score_report
from dnssec_validator.models import (
    DenialResult,
    FailureStage,
    HopResult,
    HopStatus,
    LifecycleResult,
    ResolutionResult,
    Status,
    TamperScenario,
    ValidationResult,
)
from dnssec_validator.webui import DashboardServer, index_html, render_html


def _valid(domain="example.test"):
    v = ValidationResult(domain, "A", status=Status.VALID, zone=domain, signing_key_tags=[1], matched_ds_key_tag=2)
    r = ResolutionResult(domain, "A", answers=["192.0.2.1"], status="VERIFIED",
                         path=[HopResult(".", HopStatus.SECURE), HopResult("test", HopStatus.SECURE),
                               HopResult(domain, HopStatus.SECURE)])
    d = DenialResult(f"x.{domain}", "A", result="NXDOMAIN", proof_type="NSEC", signature_ok=True, coverage_ok=True)
    lc = LifecycleResult(domain, status="STABLE", observations=["fine"])
    return AuditReport(domain=domain, rtype="A", validation=v, resolution=r, denial=d, lifecycle=lc)


def _scenario(name, stage):
    status = Status.INVALID if stage else Status.VALID
    result = ValidationResult("example.test", "A", status=status, failure_stage=stage)
    return TamperScenario(name=name, description="", expected_stage=stage, result=result)


def test_perfect_report_scores_100():
    report = _valid()
    report.tamper = [_scenario("baseline", None), _scenario("tamper-ip", FailureStage.RRSIG_VERIFICATION)]
    report = score_report(report)
    assert report.score == 100 and report.grade == "A"
    assert {s.name: s.status for s in report.sections} == {
        "validation": "VALID", "resolution": "VERIFIED", "denial": "VALID", "lifecycle": "STABLE", "tamper": "DETECTED"}
    assert all(f.severity in ("pass", "info") for f in report.findings)
    assert "Strong DNSSEC" in report.verdict


def test_unsigned_zone_scores_zero():
    report = _valid()
    report.validation.status = Status.UNSIGNED
    report.resolution.status = "INSECURE"
    report.denial.proof_type, report.denial.signature_ok = "NONE", None
    report.lifecycle.status = "UNSIGNED"
    report = score_report(report)
    assert report.score == 0 and report.grade == "F"
    assert "not deployed" in report.verdict
    assert any("not DNSSEC-signed" in f.title for f in report.findings)
    assert next(s for s in report.sections if s.name == "tamper").status == "SKIPPED"


def test_broken_chain_is_flagged():
    report = _valid()
    report.validation.status = Status.INVALID
    report.validation.failure_stage = FailureStage.CHAIN_OF_TRUST
    report.validation.failure_reason = "DS mismatch"
    report.resolution.status = "FAILED"
    report.resolution.path[-1].status = HopStatus.BOGUS
    report.resolution.path[-1].failure_reason = "no DNSKEY matches DS"
    report = score_report(report)
    assert report.grade == "F" and report.score <= 25 and "BROKEN" in report.verdict
    assert any("Chain of trust broken at zone example.test" in f.title for f in report.findings)


def test_rollover_and_unexpected_tamper_are_partial():
    report = _valid()
    report.lifecycle.status = "KSK Rollover in Progress"
    report.tamper = [_scenario("baseline", None), _scenario("tamper-ip", FailureStage.RRSIG_VERIFICATION)]
    report.tamper[1].result.failure_stage = FailureStage.CHAIN_OF_TRUST  # not what was predicted
    report = score_report(report)
    assert report.score == 40 + 20 + 15 + 12 + 0
    assert next(s for s in report.sections if s.name == "tamper").status == "UNEXPECTED"


def test_grade_boundaries():
    assert [grade_for(x) for x in (100, 90, 89, 75, 74, 55, 54, 30, 29, 0)] == list("AABBCCDDFF")


def test_report_to_dict_roundtrip_and_html():
    report = score_report(_valid())
    payload = report.to_dict()
    json.dumps(payload)
    html = render_html(report)
    assert "window.__REPORT__=" in html and payload["domain"] in html
    assert "</script>" not in json.dumps(payload).replace("</", "<\\/")
    assert "DNS Security Validator" in index_html()


def test_dashboard_server_serves_api(monkeypatch):
    class StubAuditor:
        def audit(self, domain, rtype="A"):
            report = score_report(_valid(domain))
            report.rtype = rtype
            return report

    server = DashboardServer("127.0.0.1", 0, auditor_factory=lambda params: StubAuditor())
    server.start()
    try:
        with urllib.request.urlopen(server.url) as resp:
            assert resp.status == 200 and b"DNS Security Validator" in resp.read()
        with urllib.request.urlopen(server.url + "api/audit?domain=example.test&type=AAAA") as resp:
            payload = json.loads(resp.read())
        assert payload["domain"] == "example.test" and payload["rtype"] == "AAAA" and payload["grade"] == "A"
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(server.url + "api/audit?domain=")
        assert exc.value.code == 400
        req = urllib.request.Request(server.url + "api/render", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req) as resp:
            body = resp.read().decode()
            assert resp.headers["Content-Type"].startswith("text/html") and "window.__REPORT__" in body
    finally:
        server.stop()


def test_security_auditor_wires_components():
    auditor = SecurityAuditor(include_tamper=False)
    assert auditor.resolver.validator is auditor.validator
    assert auditor.denial.validator is auditor.validator
