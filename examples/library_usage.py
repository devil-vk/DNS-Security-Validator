#!/usr/bin/env python3
"""Using dnssec_validator as a library.

Run:  python examples/library_usage.py [domain]
"""

import json
import sys

from dnssec_validator import (
    DenialProver,
    DNSClient,
    DNSSECValidator,
    LifecycleAnalyzer,
    TamperLab,
    ValidatingResolver,
)

domain = sys.argv[1] if len(sys.argv) > 1 else "example.com"

# One client / validator shared by every component (DNSKEY lookups are cached).
client = DNSClient(nameserver="8.8.8.8", timeout=5)
validator = DNSSECValidator(client)

# Q1 - validate a record
result = validator.validate(domain, "A")
print(f"[validate]  {domain} A -> {result.status.value}"
      + (f" (failed at {result.failure_stage.value})" if result.failure_stage else ""))
for step in result.steps:
    print(f"    {'OK  ' if step.ok else 'FAIL'} {step.name}: {step.detail}")

# Q2 - resolve from the root with per-hop validation
path = ValidatingResolver(validator, client).resolve(domain, "A")
print(f"[resolve]   {path.status}  path: {' -> '.join(path.path_labels)}  ip: {', '.join(path.answers)}")

# Q3 - authenticated denial
denial = DenialProver(validator).prove(f"does-not-exist-12345.{domain}", "A")
print(f"[denial]    {denial.result} proof={denial.proof_type} -> {denial.proof_status}")

# Q4 - key lifecycle
life = LifecycleAnalyzer(validator).analyze(domain)
print(f"[lifecycle] {life.status}: " + "; ".join(life.observations[:2]))

# Q5 - tampering scenarios (in memory, using the genuine records fetched once)
for scenario in TamperLab(validator).run(domain, "A", ["tamper-ip", "forged-chain"]):
    stage = scenario.result.failure_stage.value if scenario.result.failure_stage else "-"
    print(f"[tamper]    {scenario.name:<14} -> {scenario.result.status.value:<8} at {stage}")

# Every result serialises to JSON.
print(json.dumps(result.to_dict(), indent=2)[:300] + " ...")
