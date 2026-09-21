"""Result data structures shared by every validator component.

Each analysis (validation, resolution, denial proof, lifecycle audit,
tamper experiment) returns a plain dataclass so the same result can be
rendered as human-readable text, serialised to JSON, or asserted on in
tests without touching the network layer.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Status(str, Enum):
    """Outcome of a DNSSEC validation."""

    VALID = "VALID"          # every signature verified and chain of trust intact
    INVALID = "INVALID"      # a signature or chain step failed (bogus data)
    UNSIGNED = "UNSIGNED"    # zone publishes no DNSSEC material (insecure)
    ERROR = "ERROR"          # network / protocol problem, nothing was proven


class FailureStage(str, Enum):
    """Exact point in the validation pipeline where a failure occurred."""

    NO_ANSWER = "NO_ANSWER"                      # no records for the query
    MISSING_RRSIG = "MISSING_RRSIG"              # answer carries no signature
    MISSING_DNSKEY = "MISSING_DNSKEY"            # zone published no DNSKEY
    DNSKEY_MISMATCH = "DNSKEY_MISMATCH"          # RRSIG key tag not in DNSKEY set
    SIGNATURE_EXPIRED = "SIGNATURE_EXPIRED"      # RRSIG outside validity window
    RRSIG_VERIFICATION = "RRSIG_VERIFICATION"    # signature does not match data
    DNSKEY_SELF_SIGNATURE = "DNSKEY_SELF_SIGNATURE"  # DNSKEY RRset not signed by KSK
    MISSING_DS = "MISSING_DS"                    # parent publishes no DS
    CHAIN_OF_TRUST = "CHAIN_OF_TRUST"            # DS digest matches no KSK
    NETWORK = "NETWORK"                          # query failed


@dataclass
class Step:
    """One line of the validation audit trail."""

    name: str
    ok: bool
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ValidationResult:
    """Outcome of validating a single RRset through the chain of trust (Q1)."""

    domain: str
    rtype: str
    status: Status = Status.ERROR
    zone: Optional[str] = None
    answers: List[str] = field(default_factory=list)
    steps: List[Step] = field(default_factory=list)
    failure_stage: Optional[FailureStage] = None
    failure_reason: Optional[str] = None
    signing_key_tags: List[int] = field(default_factory=list)
    ksk_key_tags: List[int] = field(default_factory=list)
    matched_ds_key_tag: Optional[int] = None

    @property
    def valid(self) -> bool:
        return self.status is Status.VALID

    def add_step(self, name: str, ok: bool, detail: str = "") -> None:
        self.steps.append(Step(name, ok, detail))

    def fail(self, stage: FailureStage, reason: str, status: Status = Status.INVALID) -> "ValidationResult":
        self.status = status
        self.failure_stage = stage
        self.failure_reason = reason
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "rtype": self.rtype,
            "status": self.status.value,
            "zone": self.zone,
            "answers": self.answers,
            "steps": [s.to_dict() for s in self.steps],
            "failure_stage": self.failure_stage.value if self.failure_stage else None,
            "failure_reason": self.failure_reason,
            "signing_key_tags": self.signing_key_tags,
            "ksk_key_tags": self.ksk_key_tags,
            "matched_ds_key_tag": self.matched_ds_key_tag,
        }


class HopStatus(str, Enum):
    """Security state of one zone on the resolution path (RFC 4035 §4.3)."""

    SECURE = "SECURE"        # DNSKEY validated via DS from an already-secure parent
    INSECURE = "INSECURE"    # parent proved (with NSEC/NSEC3) that no DS exists
    BOGUS = "BOGUS"          # validation was expected and failed
    ERROR = "ERROR"


@dataclass
class HopResult:
    """Validation outcome for one zone visited by the resolver (Q2)."""

    zone: str
    status: HopStatus
    servers: List[str] = field(default_factory=list)
    steps: List[Step] = field(default_factory=list)
    failure_stage: Optional[FailureStage] = None
    failure_reason: Optional[str] = None
    cname_restart: bool = False   # first hop of a fresh root walk after following a CNAME

    def add_step(self, name: str, ok: bool, detail: str = "") -> None:
        self.steps.append(Step(name, ok, detail))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "zone": self.zone,
            "status": self.status.value,
            "servers": self.servers,
            "steps": [s.to_dict() for s in self.steps],
            "failure_stage": self.failure_stage.value if self.failure_stage else None,
            "failure_reason": self.failure_reason,
            "cname_restart": self.cname_restart,
        }


@dataclass
class ResolutionResult:
    """Outcome of a full root -> TLD -> authoritative resolution (Q2)."""

    query: str
    rtype: str
    answers: List[str] = field(default_factory=list)
    status: str = "FAILED"           # VERIFIED | INSECURE | FAILED | NXDOMAIN | NODATA | ERROR
    mode: str = "iterative"
    path: List[HopResult] = field(default_factory=list)
    cname_chain: List[str] = field(default_factory=list)
    answer_validation: Optional[ValidationResult] = None
    denial: Optional["DenialResult"] = None
    error: Optional[str] = None

    @property
    def path_labels(self) -> List[str]:
        labels = []
        for hop in self.path:
            if hop.zone == ".":
                label = "Root"
            elif "." not in hop.zone:
                label = "." + hop.zone
            else:
                label = hop.zone
            labels.append(f"[CNAME] {label}" if hop.cname_restart else label)
        return labels

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query": self.query,
            "rtype": self.rtype,
            "answers": self.answers,
            "status": self.status,
            "mode": self.mode,
            "path": [h.to_dict() for h in self.path],
            "path_text": " -> ".join(self.path_labels),
            "cname_chain": self.cname_chain,
            "answer_validation": self.answer_validation.to_dict() if self.answer_validation else None,
            "denial": self.denial.to_dict() if self.denial else None,
            "error": self.error,
        }


@dataclass
class DenialResult:
    """Outcome of an authenticated denial-of-existence check (Q3)."""

    query: str
    rtype: str
    result: str = "UNKNOWN"          # EXISTS | NXDOMAIN | NODATA | ERROR
    proof_type: str = "NONE"         # NSEC | NSEC3 | NONE
    zone: Optional[str] = None
    signature_ok: Optional[bool] = None
    coverage_ok: Optional[bool] = None
    steps: List[Step] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def proof_status(self) -> str:
        if self.result == "EXISTS":
            return "NOT REQUIRED"
        if self.proof_type == "NONE":
            return "NONE"
        if self.signature_ok and self.coverage_ok:
            return "VALID"
        return "INVALID"

    def add_step(self, name: str, ok: bool, detail: str = "") -> None:
        self.steps.append(Step(name, ok, detail))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query": self.query,
            "rtype": self.rtype,
            "result": self.result,
            "proof_type": self.proof_type,
            "proof_status": self.proof_status,
            "zone": self.zone,
            "signature_ok": self.signature_ok,
            "coverage_ok": self.coverage_ok,
            "steps": [s.to_dict() for s in self.steps],
            "error": self.error,
        }


@dataclass
class KeyInfo:
    """A single DNSKEY as seen by the lifecycle analyzer (Q4)."""

    key_tag: int
    role: str                 # KSK | ZSK | CSK
    flags: int
    algorithm: int
    algorithm_name: str
    bits: Optional[int]
    signs_dnskey: bool = False
    signs_data: bool = False
    ds_published: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DSInfo:
    key_tag: int
    algorithm: int
    digest_type: int
    matches_key: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SignatureInfo:
    type_covered: str
    key_tag: int
    algorithm: int
    inception: str
    expiration: str
    days_remaining: float
    valid_now: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class LifecycleResult:
    """Outcome of the key lifecycle audit (Q4)."""

    domain: str
    status: str = "UNKNOWN"
    keys: List[KeyInfo] = field(default_factory=list)
    ds_records: List[DSInfo] = field(default_factory=list)
    signatures: List[SignatureInfo] = field(default_factory=list)
    observations: List[str] = field(default_factory=list)
    cds_present: bool = False
    cdnskey_present: bool = False
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "status": self.status,
            "keys": [k.to_dict() for k in self.keys],
            "ds_records": [d.to_dict() for d in self.ds_records],
            "signatures": [s.to_dict() for s in self.signatures],
            "observations": self.observations,
            "cds_present": self.cds_present,
            "cdnskey_present": self.cdnskey_present,
            "error": self.error,
        }


@dataclass
class TamperScenario:
    """One before/after experiment from the tampering lab (Q5)."""

    name: str
    description: str
    expected_stage: Optional[FailureStage]
    result: ValidationResult

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "expected_stage": self.expected_stage.value if self.expected_stage else None,
            "result": self.result.to_dict(),
        }
