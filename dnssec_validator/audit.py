"""One-shot DNSSEC security audit.

Runs every analysis in the toolkit against one domain - chain-of-trust
validation, root-anchored resolution, authenticated denial, key lifecycle and
the tampering scenarios - and folds the results into a single
:class:`AuditReport` with a score, a grade and a list of findings.  The CLI
(``dnssec-validator audit``), the HTML report and the web dashboard all build
on this module.
"""

from __future__ import annotations

import datetime as _dt
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .denial import DenialProver
from .lifecycle import LifecycleAnalyzer
from .models import DenialResult, LifecycleResult, ResolutionResult, Status, TamperScenario, ValidationResult
from .resolver import ValidatingResolver
from .tamper import TamperLab
from .transport import QueryError
from .validator import DNSSECValidator

WEIGHTS = {"validation": 40, "resolution": 20, "denial": 15, "lifecycle": 15, "tamper": 10}


@dataclass
class Finding:
    severity: str          # pass | info | warn | fail
    title: str
    detail: str = ""
    section: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"severity": self.severity, "title": self.title, "detail": self.detail, "section": self.section}


@dataclass
class SectionScore:
    name: str
    label: str
    points: int
    max_points: int
    status: str

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label, "points": self.points, "max_points": self.max_points,
                "status": self.status}


@dataclass
class AuditReport:
    domain: str
    rtype: str
    generated_at: str = ""
    duration_seconds: float = 0.0
    nameserver: str = ""
    validation: Optional[ValidationResult] = None
    resolution: Optional[ResolutionResult] = None
    denial: Optional[DenialResult] = None
    denial_query: str = ""
    lifecycle: Optional[LifecycleResult] = None
    tamper: List[TamperScenario] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    sections: List[SectionScore] = field(default_factory=list)
    score: int = 0
    grade: str = "F"
    verdict: str = ""
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "rtype": self.rtype,
            "generated_at": self.generated_at,
            "duration_seconds": self.duration_seconds,
            "nameserver": self.nameserver,
            "score": self.score,
            "grade": self.grade,
            "verdict": self.verdict,
            "sections": [s.to_dict() for s in self.sections],
            "findings": [f.to_dict() for f in self.findings],
            "validation": self.validation.to_dict() if self.validation else None,
            "resolution": self.resolution.to_dict() if self.resolution else None,
            "denial": self.denial.to_dict() if self.denial else None,
            "denial_query": self.denial_query,
            "lifecycle": self.lifecycle.to_dict() if self.lifecycle else None,
            "tamper": [t.to_dict() for t in self.tamper],
            "error": self.error,
        }


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 55:
        return "C"
    if score >= 30:
        return "D"
    return "F"


class SecurityAuditor:
    """Run the full pipeline for a domain and score the outcome."""

    def __init__(self, validator: Optional[DNSSECValidator] = None, resolver: Optional[ValidatingResolver] = None,
                 include_tamper: bool = True, resolver_mode: str = "iterative") -> None:
        self.validator = validator or DNSSECValidator()
        self.resolver = resolver or ValidatingResolver(self.validator, self.validator.client, mode=resolver_mode)
        self.denial = DenialProver(self.validator)
        self.lifecycle = LifecycleAnalyzer(self.validator)
        self.tamper = TamperLab(self.validator)
        self.include_tamper = include_tamper

    # ----------------------------------------------------------------- #
    def audit(self, domain: str, rtype: str = "A") -> AuditReport:
        started = time.time()
        report = AuditReport(domain=domain.rstrip(".") or ".", rtype=rtype.upper(),
                             generated_at=_dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
                             nameserver=f"{self.validator.client.nameserver}:{self.validator.client.port}")
        try:
            report.validation = self.validator.validate(domain, rtype)
            report.resolution = self.resolver.resolve(domain, rtype)
            report.denial_query = f"{secrets.token_hex(4)}-does-not-exist.{report.domain}".lstrip(".")
            if report.domain == ".":
                report.denial_query = f"{secrets.token_hex(4)}-nonexistent-tld"
            report.denial = self.denial.prove(report.denial_query, rtype)
            zone = report.validation.zone or report.domain
            report.lifecycle = self.lifecycle.analyze(zone, rtype)
            if self.include_tamper and report.validation.status is Status.VALID:
                try:
                    report.tamper = self.tamper.run(domain, rtype)
                except QueryError as exc:
                    report.findings.append(Finding("info", "Tampering lab skipped", str(exc), "tamper"))
        except QueryError as exc:
            report.error = str(exc)
        report.duration_seconds = round(time.time() - started, 2)
        return score_report(report)


# ---------------------------------------------------------------------- #
# Scoring (pure - unit tested with synthetic results)
# ---------------------------------------------------------------------- #

def score_report(report: AuditReport) -> AuditReport:
    findings: List[Finding] = list(report.findings)
    sections: List[SectionScore] = []

    # ---- validation ---------------------------------------------------
    v = report.validation
    if v is None:
        sections.append(SectionScore("validation", "Chain of trust", 0, WEIGHTS["validation"], "ERROR"))
        findings.append(Finding("fail", "Validation could not run", report.error or "", "validation"))
    elif v.status is Status.VALID:
        sections.append(SectionScore("validation", "Chain of trust", WEIGHTS["validation"], WEIGHTS["validation"],
                                     "VALID"))
        findings.append(Finding("pass", f"{report.domain} {report.rtype} is DNSSEC-valid",
                                f"RRSIG verified with key tag(s) {', '.join(map(str, v.signing_key_tags))}; "
                                f"DS {v.matched_ds_key_tag} matches the KSK", "validation"))
    elif v.status is Status.UNSIGNED:
        sections.append(SectionScore("validation", "Chain of trust", 0, WEIGHTS["validation"], "UNSIGNED"))
        findings.append(Finding("fail", "Zone is not DNSSEC-signed",
                                "No RRSIG/DS published - answers can be spoofed without detection. Sign the zone "
                                "and publish a DS record at the parent.", "validation"))
    elif v.status is Status.INVALID:
        sections.append(SectionScore("validation", "Chain of trust", 0, WEIGHTS["validation"], "INVALID"))
        findings.append(Finding("fail", f"Validation failed at {v.failure_stage.value if v.failure_stage else '?'}",
                                v.failure_reason or "", "validation"))
    else:
        sections.append(SectionScore("validation", "Chain of trust", 0, WEIGHTS["validation"], "ERROR"))
        findings.append(Finding("warn", "Validation error", v.failure_reason or "", "validation"))

    # ---- resolution ---------------------------------------------------
    r = report.resolution
    if r is None:
        sections.append(SectionScore("resolution", "Resolution path", 0, WEIGHTS["resolution"], "ERROR"))
    else:
        path = " -> ".join(r.path_labels)
        if r.status == "VERIFIED":
            pts, sev, title = WEIGHTS["resolution"], "pass", "Every zone on the path is SECURE"
        elif r.status == "INSECURE":
            pts, sev, title = 0, "warn", "Resolution path contains an unsigned delegation"
        elif r.status in ("NXDOMAIN", "NODATA"):
            pts, sev, title = WEIGHTS["resolution"], "info", f"Name resolves to {r.status}"
        elif r.status == "FAILED":
            bogus = next((h for h in r.path if h.status.value == "BOGUS"), None)
            pts, sev = 0, "fail"
            title = f"Chain of trust broken at zone {bogus.zone}" if bogus else "Answer RRset failed validation"
        else:
            pts, sev, title = 0, "warn", f"Resolution {r.status}"
        detail = f"Path: {path}" + (f" - {r.error}" if r.error else "")
        if r.status == "FAILED":
            bogus = next((h for h in r.path if h.status.value == "BOGUS"), None)
            if bogus and bogus.failure_reason:
                detail += f" - {bogus.failure_reason}"
            elif r.answer_validation and r.answer_validation.failure_reason:
                detail += f" - {r.answer_validation.failure_reason}"
        sections.append(SectionScore("resolution", "Resolution path", pts, WEIGHTS["resolution"], r.status))
        findings.append(Finding(sev, title, detail, "resolution"))

    # ---- denial -------------------------------------------------------
    d = report.denial
    if d is None:
        sections.append(SectionScore("denial", "Denial of existence", 0, WEIGHTS["denial"], "ERROR"))
    else:
        status = d.proof_status
        if status == "VALID":
            pts, sev, title = WEIGHTS["denial"], "pass", f"Non-existence is provable with {d.proof_type}"
            detail = f"{report.denial_query} -> {d.result}, signed {d.proof_type} covers the name"
        elif status == "NONE":
            pts, sev, title = 0, "warn", "No authenticated denial (NSEC/NSEC3 absent)"
            detail = "Negative answers can be forged - a spoofed NXDOMAIN cannot be detected."
        elif status == "INVALID":
            pts, sev, title = 0, "fail", f"{d.proof_type} proof did not validate"
            detail = "; ".join(s.detail for s in d.steps if not s.ok)
        else:
            pts, sev, title, detail = WEIGHTS["denial"] // 2, "info", f"Denial check: {d.result}", d.error or ""
        sections.append(SectionScore("denial", "Denial of existence", pts, WEIGHTS["denial"], status))
        findings.append(Finding(sev, title, detail, "denial"))

    # ---- lifecycle ----------------------------------------------------
    lc = report.lifecycle
    if lc is None:
        sections.append(SectionScore("lifecycle", "Key lifecycle", 0, WEIGHTS["lifecycle"], "ERROR"))
    else:
        s = lc.status
        if s == "STABLE":
            pts, sev = WEIGHTS["lifecycle"], "pass"
        elif "Rollover" in s:
            pts, sev = WEIGHTS["lifecycle"] - 3, "info"
        elif s == "DS NOT PUBLISHED":
            pts, sev = 4, "warn"
        elif s in ("DS MISMATCH", "SIGNATURES EXPIRED"):
            pts, sev = 0, "fail"
        elif s == "UNSIGNED":
            pts, sev = 0, "fail"
        else:
            pts, sev = 0, "warn"
        sections.append(SectionScore("lifecycle", "Key lifecycle", pts, WEIGHTS["lifecycle"], s))
        findings.append(Finding(sev, f"Key lifecycle: {s}", "; ".join(lc.observations[:3]), "lifecycle"))
        expiring = [sig for sig in lc.signatures if 0 <= sig.days_remaining < 3]
        if expiring and s not in ("UNSIGNED",):
            findings.append(Finding("info", "Short-lived signatures",
                                    ", ".join(f"{e.type_covered} expires in {e.days_remaining}d" for e in expiring),
                                    "lifecycle"))
        weak = [k for k in lc.keys
                if k.algorithm in (5, 7)  # RSASHA1 / RSASHA1-NSEC3-SHA1 are deprecated (RFC 8624)
                or (k.algorithm in (8, 10) and (k.bits or 0) < 2048 and k.role != "ZSK")]
        if weak:
            findings.append(Finding("warn", "Weak or deprecated key algorithm",
                                    ", ".join(f"{k.role} {k.key_tag} {k.algorithm_name}/{k.bits}" for k in weak),
                                    "lifecycle"))

    # ---- tamper -------------------------------------------------------
    if report.tamper:
        predicted = [t for t in report.tamper if t.result.failure_stage == t.expected_stage]
        ok = len(predicted) == len(report.tamper)
        sections.append(SectionScore("tamper", "Tamper detection", WEIGHTS["tamper"] if ok else 0, WEIGHTS["tamper"],
                                     "DETECTED" if ok else "UNEXPECTED"))
        attacks = [t for t in report.tamper if t.name != "baseline"]
        findings.append(Finding("pass" if ok else "fail",
                                f"{len(attacks)}/{len(attacks)} tampering attacks detected" if ok
                                else "A tampering scenario did not fail where expected",
                                "; ".join(f"{t.name} -> "
                                          f"{t.result.failure_stage.value if t.result.failure_stage else 'VALID'}"
                                          for t in attacks), "tamper"))
    else:
        sections.append(SectionScore("tamper", "Tamper detection", 0, WEIGHTS["tamper"],
                                     "SKIPPED" if (v and v.status is not Status.VALID) else "NOT RUN"))
        if v is not None and v.status is not Status.VALID:
            findings.append(Finding("info", "Tampering lab skipped",
                                    "Tamper scenarios need a validly signed record as the baseline.", "tamper"))

    report.sections = sections
    report.findings = findings
    report.score = sum(s.points for s in sections)
    broken = (v is not None and v.status is Status.INVALID) or (r is not None and r.status == "FAILED")
    if broken:
        # A bogus chain makes the whole zone unreachable through validating resolvers -
        # nothing else can compensate for that.
        report.score = min(report.score, 25)
    report.grade = grade_for(report.score)
    if v is not None and v.status is Status.UNSIGNED:
        report.verdict = "DNSSEC is not deployed - DNS answers for this domain cannot be authenticated."
    elif v is not None and v.status is Status.INVALID:
        report.verdict = "DNSSEC is deployed but BROKEN - validating resolvers will return SERVFAIL for this domain."
    elif report.grade == "A":
        report.verdict = ("Strong DNSSEC deployment - the chain of trust, denial proofs and key management "
                          "all check out.")
    elif report.grade in ("B", "C"):
        report.verdict = "DNSSEC works, with items worth attention (see findings)."
    elif report.error:
        report.verdict = f"Audit incomplete: {report.error}"
    else:
        report.verdict = "Significant DNSSEC problems found (see findings)."
    return report
