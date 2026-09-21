"""Command line interface: ``dnssec-validator <command> ...``.

Commands
--------
audit      Run everything and produce one scored security report
web        Local web dashboard for the audit
validate   Validate one RRset through the chain of trust               (Q1)
resolve    Iteratively resolve from the root, validating every hop     (Q2)
denial     Prove that a name / type does not exist (NSEC / NSEC3)      (Q3)
lifecycle  Audit key material and detect rollovers / DS mismatches     (Q4)
tamper     Tampering lab: demo scenarios or a local tampered server     (Q5)

Exit codes: 0 secure/valid, 1 bogus/invalid, 2 insecure/unsigned/no proof, 3 error.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from typing import Optional

import dns.exception

from . import __version__
from .audit import SecurityAuditor
from .denial import DenialProver
from .lifecycle import LifecycleAnalyzer
from .models import Status
from .output import (
    Printer,
    render_audit,
    render_denial,
    render_lifecycle,
    render_resolution,
    render_tamper,
    render_validation,
)
from .resolver import ROOT_SERVERS, ValidatingResolver
from .tamper import DEFAULT_FAKE_IP, TamperedServer, TamperLab, analysis_text
from .transport import DEFAULT_RESOLVER, DEFAULT_TIMEOUT, DNSClient, QueryError
from .validator import DNSSECValidator, load_trust_anchor_file, trust_anchor_rrset
from .webui import render_html, serve_dashboard

EXIT_SECURE, EXIT_BOGUS, EXIT_INSECURE, EXIT_ERROR = 0, 1, 2, 3


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("-n", "--nameserver", default=DEFAULT_RESOLVER,
                        help="server to query (recursive resolver or authoritative; default %(default)s)")
    parser.add_argument("-p", "--port", type=int, default=53, help="port of --nameserver (default 53)")
    parser.add_argument("--ds-nameserver", default=None,
                        help="server to ask for DS records when it differs from --nameserver "
                             "(e.g. the parent zone's server in the SEED lab)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="query timeout in seconds")
    parser.add_argument("--trust-anchor", action="append", default=None, metavar="DS|DNSKEY",
                        help="root trust anchor as DS or DNSKEY rdata text (repeatable); default IANA root KSKs")
    parser.add_argument("--trust-anchor-file", default=None, metavar="FILE",
                        help="file with root DS/DNSKEY records (BIND K.+008+NNNNN.key or dsset- file)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON instead of text")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dnssec-validator",
        description="DNS Security Validator - DNSSEC chain-of-trust validation, validating resolver, "
                    "authenticated denial, key-lifecycle audit and tampering lab.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    v = sub.add_parser("validate", help="validate a record through RRSIG -> DNSKEY -> DS (Q1)")
    v.add_argument("domain")
    v.add_argument("rtype", nargs="?", default="A", help="record type (default A)")
    _common(v)

    r = sub.add_parser("resolve", help="root -> TLD -> authoritative resolution with per-hop validation (Q2)")
    r.add_argument("domain")
    r.add_argument("rtype", nargs="?", default="A")
    r.add_argument("--mode", choices=["iterative", "recursive"], default="iterative",
                   help="iterative = talk to authoritative servers directly; recursive = walk zone cuts "
                        "through --nameserver (default iterative, auto-falls back to recursive)")
    r.add_argument("--brief", action="store_true", help="only print the summary block")
    r.add_argument("--root-server", action="append", default=None, metavar="IP",
                   help="root server to start iterative resolution from (repeatable); default IANA root hints")
    _common(r)

    d = sub.add_parser("denial", help="authenticated denial of existence with NSEC/NSEC3 (Q3)")
    d.add_argument("domain")
    d.add_argument("rtype", nargs="?", default="A")
    _common(d)

    lc = sub.add_parser("lifecycle", help="key lifecycle / rollover analysis (Q4)")
    lc.add_argument("domain")
    lc.add_argument("--probe-type", default="A", help="record type whose RRSIG is inspected (default A)")
    _common(lc)

    a = sub.add_parser("audit", help="run every analysis and produce one scored security report")
    a.add_argument("domain")
    a.add_argument("rtype", nargs="?", default="A")
    a.add_argument("--html", metavar="FILE", help="also write a standalone HTML report")
    a.add_argument("--no-tamper", action="store_true", help="skip the tampering scenarios")
    a.add_argument("--mode", choices=["iterative", "recursive"], default="iterative", help="resolver mode")
    a.add_argument("--verbose", "-v", action="store_true", help="include every section's full step trace")
    _common(a)

    w = sub.add_parser("web", help="start the local web dashboard")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8053)
    w.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    w.add_argument("-n", "--nameserver", default=DEFAULT_RESOLVER, help="resolver used by the audits")
    w.add_argument("--mode", choices=["iterative", "recursive"], default="iterative", help="resolver mode")

    t = sub.add_parser("tamper", help="tampering lab (Q5)")
    tsub = t.add_subparsers(dest="tamper_command", required=True)

    demo = tsub.add_parser("demo", help="fetch genuine records, tamper with them in memory, validate each variant")
    demo.add_argument("domain", nargs="?", default="example.com")
    demo.add_argument("rtype", nargs="?", default="A")
    demo.add_argument("--scenario", action="append", choices=list(TamperLab.SCENARIOS),
                      help="run only this scenario (repeatable); default all")
    demo.add_argument("--fake-ip", default=DEFAULT_FAKE_IP, help="spoofed address to inject")
    _common(demo)

    serve = tsub.add_parser("serve", help="run a local nameserver that answers with a tampered A record")
    serve.add_argument("domain", nargs="?", default="example.com")
    serve.add_argument("--fake-ip", default=DEFAULT_FAKE_IP)
    serve.add_argument("--listen", default="127.0.0.1", help="address to bind (default 127.0.0.1)")
    serve.add_argument("--listen-port", type=int, default=5335, help="port to bind (default 5335)")
    serve.add_argument("--upstream", default=DEFAULT_RESOLVER, help="resolver used for genuine data / forwarding")
    serve.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)

    return parser


# ---------------------------------------------------------------------- #

def _clients(args) -> tuple[DNSClient, Optional[DNSClient]]:
    client = DNSClient(args.nameserver, port=args.port, timeout=args.timeout)
    ds_client = DNSClient(args.ds_nameserver, port=args.port, timeout=args.timeout) if args.ds_nameserver else None
    return client, ds_client


def _validator(args) -> DNSSECValidator:
    client, ds_client = _clients(args)
    anchors = None
    try:
        if args.trust_anchor_file:
            anchors = load_trust_anchor_file(args.trust_anchor_file)
        elif args.trust_anchor:
            anchors = trust_anchor_rrset(args.trust_anchor)
    except (OSError, ValueError, dns.exception.DNSException) as exc:
        raise SystemExit(f"ERROR: invalid trust anchor: {exc}") from exc
    return DNSSECValidator(client, ds_client, trust_anchors=anchors)


def _emit(args, payload, text: str) -> None:
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(text)


def cmd_validate(args) -> int:
    result = _validator(args).validate(args.domain, args.rtype)
    _emit(args, result.to_dict(), render_validation(result, Printer(not args.no_color and not args.json)))
    return {Status.VALID: EXIT_SECURE, Status.INVALID: EXIT_BOGUS,
            Status.UNSIGNED: EXIT_INSECURE}.get(result.status, EXIT_ERROR)


def cmd_resolve(args) -> int:
    validator = _validator(args)
    resolver = ValidatingResolver(validator, validator.client, mode=args.mode, fallback_resolver=args.nameserver,
                                  root_servers=args.root_server or ROOT_SERVERS)
    result = resolver.resolve(args.domain, args.rtype)
    _emit(args, result.to_dict(), render_resolution(result, Printer(not args.no_color and not args.json),
                                                    verbose=not args.brief))
    return {"VERIFIED": EXIT_SECURE, "FAILED": EXIT_BOGUS, "INSECURE": EXIT_INSECURE,
            "NXDOMAIN": EXIT_SECURE, "NODATA": EXIT_SECURE}.get(result.status, EXIT_ERROR)


def cmd_denial(args) -> int:
    result = DenialProver(_validator(args)).prove(args.domain, args.rtype)
    _emit(args, result.to_dict(), render_denial(result, Printer(not args.no_color and not args.json)))
    return {"VALID": EXIT_SECURE, "NOT REQUIRED": EXIT_SECURE, "INVALID": EXIT_BOGUS,
            "NONE": EXIT_INSECURE}.get(result.proof_status, EXIT_ERROR)


def cmd_lifecycle(args) -> int:
    result = LifecycleAnalyzer(_validator(args)).analyze(args.domain, args.probe_type)
    _emit(args, result.to_dict(), render_lifecycle(result, Printer(not args.no_color and not args.json)))
    if result.status == "ERROR":
        return EXIT_ERROR
    if result.status in ("DS MISMATCH", "SIGNATURES EXPIRED"):
        return EXIT_BOGUS
    if result.status in ("UNSIGNED", "DS NOT PUBLISHED"):
        return EXIT_INSECURE
    return EXIT_SECURE


def cmd_audit(args) -> int:
    validator = _validator(args)
    resolver = ValidatingResolver(validator, validator.client, mode=args.mode, fallback_resolver=args.nameserver)
    report = SecurityAuditor(validator, resolver, include_tamper=not args.no_tamper).audit(args.domain, args.rtype)
    _emit(args, report.to_dict(),
          render_audit(report, Printer(not args.no_color and not args.json), verbose=args.verbose))
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(report))
        if not args.json:
            print(f"\nHTML report written to {args.html}")
    if report.error:
        return EXIT_ERROR
    return EXIT_SECURE if report.score >= 75 else EXIT_INSECURE if report.score >= 30 else EXIT_BOGUS


def cmd_web(args) -> int:
    return serve_dashboard(args.host, args.port, open_browser=not args.no_browser,
                           nameserver=args.nameserver, resolver_mode=args.mode)


def cmd_tamper_demo(args) -> int:
    lab = TamperLab(_validator(args), fake_ip=args.fake_ip)
    try:
        scenarios = lab.run(args.domain, args.rtype, args.scenario)
    except QueryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    analysis = analysis_text(scenarios, args.domain)
    _emit(args, {"domain": args.domain, "scenarios": [s.to_dict() for s in scenarios], "analysis": analysis},
          render_tamper(scenarios, analysis, Printer(not args.no_color and not args.json)))
    ok = all((s.result.failure_stage == s.expected_stage) for s in scenarios)
    return EXIT_SECURE if ok else EXIT_BOGUS


def cmd_tamper_serve(args) -> int:
    client = DNSClient(args.upstream, timeout=args.timeout)
    lab = TamperLab(DNSSECValidator(client), fake_ip=args.fake_ip)
    try:
        genuine = lab.snapshot(args.domain, "A")
    except QueryError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_ERROR
    server = TamperedServer(genuine, fake_ip=args.fake_ip, host=args.listen, port=args.listen_port,
                            upstream=args.upstream, timeout=args.timeout)
    try:
        server.start()
    except OSError as exc:
        print(f"ERROR: cannot bind {args.listen}:{args.listen_port}: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Tampered nameserver listening on {args.listen}:{args.listen_port}")
    print(f"  {args.domain} A  genuine: {', '.join(genuine.addresses)}  ->  served: {args.fake_ip} "
          "(original RRSIG kept)")
    print("  every other query is forwarded unchanged to", args.upstream)
    print()
    print("Try, in another terminal:")
    print(f"  dig @{args.listen} -p {args.listen_port} {args.domain} A +dnssec")
    print(f"  dnssec-validator validate {args.domain} A --nameserver {args.listen} --port {args.listen_port}")
    print()
    print("Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
        print("\nServer stopped.")
    return EXIT_SECURE


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return cmd_validate(args)
    if args.command == "resolve":
        return cmd_resolve(args)
    if args.command == "denial":
        return cmd_denial(args)
    if args.command == "lifecycle":
        return cmd_lifecycle(args)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "web":
        return cmd_web(args)
    if args.command == "tamper":
        return cmd_tamper_demo(args) if args.tamper_command == "demo" else cmd_tamper_serve(args)
    parser.error("unknown command")
    return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
