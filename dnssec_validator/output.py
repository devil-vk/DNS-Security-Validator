"""Human-readable rendering of result objects (JSON is handled by ``to_dict``)."""

from __future__ import annotations

import os
import sys
from typing import Iterable, List

from .models import (
    DenialResult,
    LifecycleResult,
    ResolutionResult,
    Step,
    TamperScenario,
    ValidationResult,
)

_COLOR = {
    "green": "\033[32m", "red": "\033[31m", "yellow": "\033[33m", "cyan": "\033[36m",
    "bold": "\033[1m", "dim": "\033[2m", "reset": "\033[0m",
}


class Printer:
    """Collects output lines; colour is optional so logs and tests stay clean."""

    def __init__(self, color: bool | None = None) -> None:
        if color is None:
            color = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        self.color = color
        self.lines: List[str] = []

    def paint(self, text: str, *styles: str) -> str:
        if not self.color:
            return text
        return "".join(_COLOR[s] for s in styles) + text + _COLOR["reset"]

    def status(self, value: str) -> str:
        good = {"VALID", "VERIFIED", "SECURE", "STABLE", "EXISTS", "NOT REQUIRED"}
        warn = {"UNSIGNED", "INSECURE", "NONE", "NXDOMAIN", "NODATA", "DS NOT PUBLISHED"}
        if value in good:
            return self.paint(value, "green", "bold")
        if value in warn:
            return self.paint(value, "yellow", "bold")
        if value in {"ERROR"}:
            return self.paint(value, "yellow", "bold")
        return self.paint(value, "red", "bold")

    def add(self, text: str = "") -> None:
        self.lines.append(text)

    def steps(self, steps: Iterable[Step], indent: str = "  ") -> None:
        for step in steps:
            mark = self.paint("[ OK ]", "green") if step.ok else self.paint("[FAIL]", "red")
            self.add(f"{indent}{mark} {step.name}")
            if step.detail:
                self.add(f"{indent}       {self.paint(step.detail, 'dim')}")

    def text(self) -> str:
        return "\n".join(self.lines)


# ---------------------------------------------------------------------- #

def render_validation(result: ValidationResult, printer: Printer | None = None, header: bool = True) -> str:
    p = printer or Printer()
    if header:
        p.add(f"Domain: {result.domain}")
        p.add(f"Record: {result.rtype}")
        if result.zone:
            p.add(f"Zone:   {result.zone}")
        if result.answers:
            p.add(f"Answer: {', '.join(result.answers)}")
    p.add(f"DNSSEC Validation: {p.status(result.status.value)}")
    if result.failure_stage:
        p.add(f"Failure Point:     {p.paint(result.failure_stage.value, 'red')}")
    p.add()
    p.add("Steps:")
    p.steps(result.steps)
    if result.failure_reason:
        p.add()
        p.add("Failure Reason:")
        for part in result.failure_reason.split(": ", 1):
            p.add(f"  - {part}")
    return p.text()


def render_resolution(result: ResolutionResult, printer: Printer | None = None, verbose: bool = True) -> str:
    p = printer or Printer()
    p.add(f"Query: {result.query}")
    p.add(f"Type:  {result.rtype}")
    p.add(f"IP: {', '.join(result.answers) if result.answers else 'NOT FOUND'}")
    if result.cname_chain:
        p.add("CNAME: " + " -> ".join(result.cname_chain))
    p.add(f"DNSSEC: {p.status(result.status)}")
    p.add("Path:")
    p.add("  " + " -> ".join(result.path_labels))
    if result.error:
        p.add(f"Note: {p.paint(result.error, 'yellow')}")

    if verbose:
        p.add()
        p.add(f"Chain of trust ({result.mode} mode):")
        for hop in result.path:
            label = p.status(hop.status.value)
            servers = f"  via {', '.join(hop.servers)}" if hop.servers else ""
            p.add(f"  [{label}] {hop.zone}{p.paint(servers, 'dim')}")
            p.steps(hop.steps, indent="      ")
        if result.answer_validation is not None:
            p.add()
            p.add("Answer RRset:")
            av = result.answer_validation
            p.add(f"  DNSSEC Validation: {p.status(av.status.value)}"
                  + (f"  ({av.failure_stage.value})" if av.failure_stage else ""))
            p.steps(av.steps, indent="      ")
        if result.denial is not None:
            p.add()
            p.add("Denial of existence:")
            render_denial(result.denial, p, header=False)
    return p.text()


def render_denial(result: DenialResult, printer: Printer | None = None, header: bool = True) -> str:
    p = printer or Printer()
    if header:
        p.add(f"Query: {result.query} {result.rtype}")
    if result.result in ("NXDOMAIN", "NODATA"):
        p.add(f"Result: {p.status('DOES NOT EXIST')} ({result.result})")
    elif result.result == "EXISTS":
        p.add(f"Result: {p.status('EXISTS')}")
    else:
        p.add(f"Result: {p.status('ERROR')} {result.error or ''}")
    if result.result != "EXISTS":
        p.add(f"Proof: {p.status(result.proof_status)} ({result.proof_type})")
    if result.zone:
        p.add(f"Zone:  {result.zone}")
    p.add()
    p.add("Checks:")
    p.steps(result.steps)
    return p.text()


def render_lifecycle(result: LifecycleResult, printer: Printer | None = None) -> str:
    p = printer or Printer()
    p.add(f"Domain: {result.domain}")
    p.add(f"Status: {p.status(result.status)}")
    p.add("Observations:")
    for obs in result.observations:
        p.add(f"  - {obs}")
    if result.error:
        p.add(f"  - {p.paint(result.error, 'red')}")
    if result.keys:
        p.add()
        p.add("DNSKEY records:")
        p.add(f"  {'Role':<5} {'Tag':>6}  {'Algorithm':<18} {'Bits':>5}  {'Signs':<18} DS")
        for k in result.keys:
            signs = "+".join(x for x, on in (("DNSKEY", k.signs_dnskey), ("zone-data", k.signs_data)) if on) or "-"
            ds = "yes" if k.ds_published else "-"
            p.add(f"  {k.role:<5} {k.key_tag:>6}  {k.algorithm_name:<18} {k.bits or '?':>5}  {signs:<18} {ds}")
    if result.ds_records:
        p.add()
        p.add("DS records (parent):")
        for d in result.ds_records:
            flag = p.paint("matches KSK", "green") if d.matches_key else p.paint("NO matching DNSKEY", "red")
            p.add(f"  tag={d.key_tag} alg={d.algorithm} digest={d.digest_type}  {flag}")
    if result.signatures:
        p.add()
        p.add("Signatures:")
        for s in result.signatures:
            state = p.paint("valid", "green") if s.valid_now else p.paint("EXPIRED", "red")
            p.add(f"  RRSIG {s.type_covered:<7} key {s.key_tag:>6}  {s.inception} -> {s.expiration}"
                  f"  ({s.days_remaining:>6.2f} d left, {state})")
    if result.cds_present or result.cdnskey_present:
        p.add()
        p.add("CDS/CDNSKEY: published")
    return p.text()


def render_tamper(scenarios: List[TamperScenario], analysis: List[str], printer: Printer | None = None) -> str:
    p = printer or Printer()
    for s in scenarios:
        title = "Part A - Baseline (before tampering)" if s.name == "baseline" else f"Part B/C - Scenario: {s.name}"
        p.add(p.paint("=" * 72, "dim"))
        p.add(p.paint(title, "bold", "cyan"))
        p.add(p.paint("=" * 72, "dim"))
        p.add(f"Tampering: {s.description}")
        p.add(f"Domain: {s.result.domain}")
        p.add(f"Record: {s.result.rtype}")
        if s.result.answers:
            p.add(f"Answer: {', '.join(s.result.answers)}")
        p.add(f"DNSSEC Validation: {p.status(s.result.status.value)}")
        if s.result.failure_stage:
            expect = ""
            if s.expected_stage:
                hit = s.result.failure_stage == s.expected_stage
                expect = p.paint(f"  (expected {s.expected_stage.value} - {'as predicted' if hit else 'UNEXPECTED'})",
                                 "green" if hit else "red")
            p.add(f"Failure Point:     {p.paint(s.result.failure_stage.value, 'red')}{expect}")
        p.add("Steps:")
        p.steps(s.result.steps)
        if s.result.failure_reason:
            p.add("Failure Reason:")
            for part in s.result.failure_reason.split(": ", 1):
                p.add(f"  - {part}")
        p.add()
    p.add(p.paint("=" * 72, "dim"))
    p.add(p.paint("Part D - Analysis", "bold", "cyan"))
    p.add(p.paint("=" * 72, "dim"))
    for line in analysis:
        p.add(line)
    return p.text()


def render_audit(report, printer: Printer | None = None, verbose: bool = False) -> str:
    """Consolidated terminal report for ``dnssec-validator audit``."""
    p = printer or Printer()
    grade_style = "green" if report.score >= 75 else "yellow" if report.score >= 55 else "red"
    p.add(p.paint("=" * 72, "dim"))
    p.add(p.paint(f"DNSSEC SECURITY AUDIT  {report.domain}  ({report.rtype})", "bold", "cyan"))
    p.add(p.paint("=" * 72, "dim"))
    p.add(f"Score:   {p.paint(f'{report.score}/100  grade {report.grade}', grade_style, 'bold')}")
    p.add(f"Verdict: {report.verdict}")
    p.add(p.paint(f"resolver {report.nameserver} · {report.generated_at} · {report.duration_seconds}s", "dim"))
    p.add()
    p.add("Sections:")
    for s in report.sections:
        filled = int(round(20 * s.points / s.max_points)) if s.max_points else 0
        color = "green" if filled == 20 else "yellow" if filled else "red"
        bar = p.paint("#" * filled, color) + p.paint("." * (20 - filled), "dim")
        p.add(f"  {s.label:<22} [{bar}] {s.points:>2}/{s.max_points:<2}  {p.status(s.status)}")
    p.add()
    p.add("Findings:")
    marks = {"pass": p.paint("PASS", "green"), "warn": p.paint("WARN", "yellow"),
             "fail": p.paint("FAIL", "red"), "info": p.paint("INFO", "cyan")}
    for f in report.findings:
        p.add(f"  [{marks.get(f.severity, f.severity)}] {f.title}")
        if f.detail:
            p.add(f"         {p.paint(f.detail, 'dim')}")
    if report.error:
        p.add(f"  {p.paint('ERROR ' + report.error, 'red')}")
    if verbose:
        if report.validation:
            p.add()
            p.add(p.paint("--- 1. Chain of trust", "bold"))
            render_validation(report.validation, p)
        if report.resolution:
            p.add()
            p.add(p.paint("--- 2. Resolution path", "bold"))
            render_resolution(report.resolution, p)
        if report.denial:
            p.add()
            p.add(p.paint("--- 3. Denial of existence", "bold"))
            render_denial(report.denial, p)
        if report.lifecycle:
            p.add()
            p.add(p.paint("--- 4. Key lifecycle", "bold"))
            render_lifecycle(report.lifecycle, p)
        if report.tamper:
            p.add()
            p.add(p.paint("--- 5. Tampering lab", "bold"))
            for t in report.tamper:
                stage = t.result.failure_stage.value if t.result.failure_stage else "-"
                p.add(f"  {t.name:<17} {p.status(t.result.status.value):<20} at {stage}")
    return p.text()
