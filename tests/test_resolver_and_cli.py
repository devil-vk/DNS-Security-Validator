"""Q2 resolver helpers, result models and the CLI wiring.

Offline tests cover the pure logic; the ``network`` marked tests exercise the
real Internet path and run only with ``DNSSEC_NETWORK_TESTS=1``.
"""

import json

import dns.name
import pytest

from dnssec_validator import __version__
from dnssec_validator.cli import EXIT_INSECURE, EXIT_SECURE, build_parser, main
from dnssec_validator.models import HopResult, HopStatus, ResolutionResult, Status, ValidationResult
from dnssec_validator.resolver import ROOT_SERVERS, ValidatingResolver, _zone_text


def test_path_labels_follow_assignment_format():
    result = ResolutionResult(query="example.com", rtype="A")
    for zone in (".", "com", "example.com"):
        result.path.append(HopResult(zone=zone, status=HopStatus.SECURE))
    assert result.path_labels == ["Root", ".com", "example.com"]
    assert result.to_dict()["path_text"] == "Root -> .com -> example.com"


def test_final_status_combination():
    valid = ValidationResult("d", "A", status=Status.VALID)
    invalid = ValidationResult("d", "A", status=Status.INVALID)
    unsigned = ValidationResult("d", "A", status=Status.UNSIGNED)
    assert ValidatingResolver._final_status(HopStatus.SECURE, valid) == "VERIFIED"
    assert ValidatingResolver._final_status(HopStatus.SECURE, invalid) == "FAILED"
    assert ValidatingResolver._final_status(HopStatus.INSECURE, valid) == "INSECURE"
    assert ValidatingResolver._final_status(HopStatus.SECURE, unsigned) == "INSECURE"


def test_zone_text_and_root_hints():
    assert _zone_text(dns.name.root) == "."
    assert _zone_text(dns.name.from_text("example.com.")) == "example.com"
    assert len(ROOT_SERVERS) == 13


def test_cli_parser_has_all_commands():
    parser = build_parser()
    for argv in (["validate", "example.com"], ["resolve", "example.com", "AAAA", "--mode", "recursive"],
                 ["denial", "x.example.com", "TXT"], ["lifecycle", "example.com"],
                 ["tamper", "demo", "example.com", "--scenario", "tamper-ip"],
                 ["tamper", "serve", "--listen-port", "5335"]):
        args = parser.parse_args(argv)
        assert args.command == argv[0]


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


# ---------------------------------------------------------------------- #
# live tests (opt-in)
# ---------------------------------------------------------------------- #

@pytest.mark.network
def test_live_validate_example_com(capsys):
    assert main(["validate", "example.com", "A", "--json"]) == EXIT_SECURE
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "VALID" and payload["zone"] == "example.com"


@pytest.mark.network
def test_live_unsigned_domain_is_insecure(capsys):
    assert main(["validate", "iith.ac.in", "A", "--no-color"]) == EXIT_INSECURE


@pytest.mark.network
def test_live_resolve_and_denial(capsys):
    assert main(["resolve", "example.com", "A", "--json"]) == EXIT_SECURE
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "VERIFIED" and payload["path_text"] == "Root -> .com -> example.com"
    assert main(["denial", "mail.example.com", "TXT", "--json"]) == EXIT_SECURE
    payload = json.loads(capsys.readouterr().out)
    assert payload["proof_status"] == "VALID"


@pytest.mark.network
def test_live_tamper_demo_predictions_hold(capsys):
    assert main(["tamper", "demo", "example.com", "--json"]) == EXIT_SECURE
    payload = json.loads(capsys.readouterr().out)
    stages = {s["name"]: s["result"]["failure_stage"] for s in payload["scenarios"]}
    assert stages["tamper-ip"] == "RRSIG_VERIFICATION"
    assert stages["forged-chain"] == "CHAIN_OF_TRUST"
