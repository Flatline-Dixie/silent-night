import csv
import io
import json
from pathlib import Path

from silentnight.cli import main
from silentnight.config import load_custom_patterns
from silentnight.detection import find_candidates, mask_secret
from silentnight.entropy import shannon_entropy
from silentnight.reporting import write_report
from silentnight.scanner import scan_directory


def test_entropy_and_masking() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
    secret = "super-secret-value"
    assert secret not in mask_secret(secret)
    assert mask_secret("tiny") == "****"


def test_detects_credentials_connection_string_and_private_key(tmp_path: Path) -> None:
    source = tmp_path / "app.py"
    source.write_text(
        'username = "deploy-user"\n'
        'PASSWORD="S3cure-Password-42"\n'
        'DATABASE_URL = "postgres://dbuser:VerySecretPass@localhost/app"\n'
        'key = "-----BEGIN RSA PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert [(item.line, item.secret_type) for item in result.findings] == [
        (1, "hardcoded username"),
        (2, "hardcoded password"),
        (3, "database connection string"),
        (4, "private key header"),
    ]
    for raw_secret in ("deploy-user", "S3cure-Password-42", "dbuser:VerySecretPass"):
        assert all(raw_secret not in item.masked_value for item in result.findings)


def test_detects_underscore_separated_credential_names(tmp_path: Path) -> None:
    (tmp_path / "settings.yaml").write_text(
        'db_password: "Database-Password-77"\n'
        'aws_secret_access_key: "AbCdEfGhIjKlMnOpQrStUvWx"\n'
        'private_key: "-----BEGIN ENCRYPTED PRIVATE KEY-----"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert [item.secret_type for item in result.findings] == [
        "hardcoded password",
        "API key",
        "private key header",
    ]


def test_ignores_placeholders_and_finds_high_entropy(tmp_path: Path) -> None:
    source = tmp_path / ".env"
    source.write_text(
        'API_KEY="your_api_key"\n'
        'value = "j8F4kP2xQ9mL7vN3aB6cR1"\n'
        'test_token="testing"\n',
        encoding="utf-8",
    )

    result = scan_directory(tmp_path)

    assert len(result.findings) == 1
    assert result.findings[0].secret_type == "high-entropy string"
    assert result.findings[0].line == 2


def test_exclusions_binary_and_large_file_handling(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config.json").write_text('{"password":"ignored-secret"}', encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "secrets.py").write_text('password="excluded-secret"', encoding="utf-8")
    (tmp_path / "binary.json").write_bytes(b"\0not-text")
    (tmp_path / "large.json").write_text(" " * 100, encoding="utf-8")
    (tmp_path / "ok.py").write_text('password="included-secret"', encoding="utf-8")

    result = scan_directory(tmp_path, exclusions={"vendor"}, max_file_bytes=40)

    assert len(result.findings) == 1
    assert result.findings[0].filename == "ok.py"
    assert {item["reason"] for item in result.skipped_files} == {"binary file", "file exceeds size limit"}


def test_custom_patterns_and_json_csv_reports(tmp_path: Path) -> None:
    config_path = tmp_path / "patterns.json"
    config_path.write_text(
        json.dumps(
            {
                "patterns": [
                    {
                        "name": "internal-id",
                        "secret_type": "internal credential",
                        "regex": r"ACME-(?P<secret>[A-Z0-9]{10})",
                        "confidence": 0.91,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    patterns = load_custom_patterns(config_path)
    candidates = find_candidates("value = ACME-ABCD123456", 1, patterns)
    assert len(candidates) == 1
    assert candidates[0].secret_type == "internal credential"
    (tmp_path / "app.py").write_text("value = ACME-ABCD123456\n", encoding="utf-8")

    result = scan_directory(tmp_path, custom_patterns=patterns)
    json_output = io.StringIO()
    write_report(result, "json", json_output)
    assert "ABCD123456" not in json_output.getvalue()
    json_findings = json.loads(json_output.getvalue())["findings"]
    assert len(json_findings) == 1
    assert json_findings[0]["filename"] == "app.py"

    csv_output = io.StringIO()
    write_report(result, "csv", csv_output)
    assert set(next(csv.DictReader(io.StringIO(csv_output.getvalue()))).keys()) == {
        "filename", "line", "secret_type", "confidence", "masked_value"
    }


def test_cli_confidence_threshold(tmp_path: Path, capsys) -> None:
    (tmp_path / "config.ini").write_text("username = deploy\n", encoding="utf-8")

    status = main([str(tmp_path), "--format", "json", "--min-confidence", "0.9"])

    report = json.loads(capsys.readouterr().out)
    assert status == 0
    assert report["findings"] == []
