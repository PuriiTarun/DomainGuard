import argparse
import importlib
import json
import sys
from unittest.mock import patch
import pytest

def test_import_does_not_run_checks():
    with patch("domain_guard.assessment.scan_domain", side_effect=AssertionError("scan started")):
        importlib.import_module("main")

def test_cli_escapes_dns_output(capsys):
    import main
    result = {
        "status": "incomplete", "addresses": ["93.184.215.14"],
        "checks": {"https": {"status": "pass", "status_code": 200, "message": "OK"}, "tls": {"status": "unavailable", "message": "unavailable"}},
        "records": {"A": {"status": "found", "values": ["ok\x1b[31m"]}},
        "spf": {"status": "found", "values": ["v=spf1\x1b[31m"]},
        "dmarc": {"status": "missing", "values": []}
    }
    with patch.object(sys, "argv", ["main.py", "EXAMPLE.COM"]), patch.object(main, "require_runtime"), patch.object(main, "run_scan", return_value=result) as scan:
        with pytest.raises(SystemExit) as error:
            main.main()
    assert error.value.code == 1
    assert scan.call_count == 1
    assert scan.call_args.args[0] == "example.com"
    output = capsys.readouterr().out
    assert "Target: example.com" in output
    assert "\x1b" not in output
    assert "ok?[31m" in output
    assert "Assessment: incomplete" in output

@pytest.mark.parametrize("json_mode", [False, True], ids=["text", "json"])
@pytest.mark.parametrize("status,has_addresses,exit_code,address_message", [
    ("complete", True, 0, "Public addresses verified"),
    ("incomplete", True, 1, "Public addresses verified"),
    ("incomplete", False, 1, "Could not resolve both address families"),
    ("rejected", False, 2, "Domain resolves to a non-public or invalid address"),
])
def test_cli_report(monkeypatch, capsys, json_mode, status, has_addresses, exit_code, address_message):
    import main
    arguments = ["main.py", "example.com"]
    if(json_mode):
        arguments.append("--json")
    monkeypatch.setattr(sys, "argv", arguments)
    addresses = ["93.184.215.14"] if has_addresses else []
    address_status = "pass" if has_addresses else status
    result = {
        "domain": "example.com",
        "schema_version": 1,
        "status": status,
        "addresses": addresses,
        "checks": {"address": {"status": address_status, "message": address_message}},
        "records": {"A": {"status": "found", "values": addresses}} if has_addresses else {},
    }
    with patch.object(main, "require_runtime"), patch.object(main, "run_scan", return_value=result):
        if(exit_code):
            with pytest.raises(SystemExit) as error:
                main.main()
            assert error.value.code == exit_code
        else:
            main.main()
    output = capsys.readouterr()
    if(json_mode):
        assert json.loads(output.out) == result
        assert output.err == ""
    elif(has_addresses):
        assert output.out == (
            "\n=== DomainGuard ===\n"
            "Target: example.com\n"
            "\n--- DNS Records ---\n"
            "A: Found\n"
            "  93.184.215.14\n"
            "\n--- Email Authentication ---\n"
            f"\nAssessment: {status}\n"
        )
        assert output.err == ""
    else:
        assert output.out == ""
        assert output.err == f"usage: main.py [-h] [--json] domain\nmain.py: error: {address_message}\n"

def test_cli_incomplete_address_diagnostic_is_localized(monkeypatch, capsys):
    import main
    translations = {
        "usage: ": "utilisation : ",
        "%(prog)s: error: %(message)s\n": "%(prog)s : erreur : %(message)s\n",
    }
    monkeypatch.setattr(argparse, "_", lambda message: translations.get(message, message))
    monkeypatch.setattr(sys, "argv", ["main.py", "example.com"])
    result = {
        "status": "incomplete",
        "addresses": [],
        "checks": {"address": {"status": "incomplete", "message": "Could not resolve both address families"}},
    }
    with patch.object(main, "require_runtime"), patch.object(main, "run_scan", return_value=result):
        with pytest.raises(SystemExit) as error:
            main.main()
    assert error.value.code == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert output.err == (
        "utilisation : main.py [-h] [--json] domain\n"
        "main.py : erreur : Could not resolve both address families\n"
    )
