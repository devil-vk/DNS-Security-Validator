"""DNS Security Validator - a DNSSEC chain-of-trust validation toolkit.

Public API
----------
SecurityAuditor     run everything, score it, one AuditReport            (audit.py)
DNSSECValidator     validate an RRset through RRSIG -> DNSKEY -> DS      (validator.py)
ValidatingResolver  root-anchored iterative resolver, per-hop validation (resolver.py)
DenialProver        NSEC / NSEC3 proof of non-existence                  (denial.py)
LifecycleAnalyzer   key inventory, rollover and DS-consistency audit     (lifecycle.py)
TamperLab           tampering experiments and a local tampered server    (tamper.py)
DNSClient           DNSSEC-aware transport with UDP -> TCP fallback      (transport.py)
"""

__version__ = "1.0.0"

from .audit import AuditReport, SecurityAuditor
from .denial import DenialProver
from .lifecycle import LifecycleAnalyzer
from .models import (
    DenialResult,
    FailureStage,
    HopResult,
    HopStatus,
    LifecycleResult,
    ResolutionResult,
    Status,
    Step,
    TamperScenario,
    ValidationResult,
)
from .resolver import ValidatingResolver
from .tamper import TamperedServer, TamperLab
from .transport import DNSClient, QueryError
from .validator import DNSSECValidator

__all__ = [
    "__version__",
    "SecurityAuditor", "AuditReport",
    "DNSSECValidator", "ValidatingResolver", "DenialProver", "LifecycleAnalyzer", "TamperLab", "TamperedServer",
    "DNSClient", "QueryError",
    "ValidationResult", "ResolutionResult", "DenialResult", "LifecycleResult", "TamperScenario",
    "HopResult", "HopStatus", "Status", "FailureStage", "Step",
]
