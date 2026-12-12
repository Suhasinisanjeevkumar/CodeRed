import json
import subprocess
from types import SimpleNamespace
from unittest.mock import patch

from analyzers.bandit_analyzer import (
    BANDIT_TIMEOUT_SECONDS,
    scan_file,
)


def command_result(returncode=0, report=None, stderr=""):
    if report is None:
        report = {"results": [], "errors": []}
    return SimpleNamespace(
        returncode=returncode,
        stdout=json.dumps(report),
        stderr=stderr,
    )


def test_scan_file_maps_bandit_findings(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text("value = 1\n", encoding="utf-8")
    report = {
        "results": [
            {
                "test_id": "B307",
                "issue_text": "Use of eval",
                "issue_severity": "MEDIUM",
                "issue_confidence": "HIGH",
                "line_number": 1,
            },
        ],
        "errors": [],
    }

    with patch(
        "analyzers.bandit_analyzer.subprocess.run",
        return_value=command_result(1, report),
    ) as run:
        result = scan_file(source_file)

    assert result["error"] is None
    assert result["findings"] == [
        {
            "issue_id": "B307",
            "issue_text": "Use of eval",
            "severity": "MEDIUM",
            "confidence": "HIGH",
            "line_number": 1,
        },
    ]
    assert run.call_args.kwargs["shell"] is False
    assert run.call_args.kwargs["timeout"] == BANDIT_TIMEOUT_SECONDS


def test_scan_file_rejects_malformed_report_shape(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text("value = 1\n", encoding="utf-8")

    with patch(
        "analyzers.bandit_analyzer.subprocess.run",
        return_value=command_result(report={"unexpected": []}),
    ):
        result = scan_file(source_file)

    assert result["findings"] == []
    assert "valid results list" in result["error"]


def test_scan_file_rejects_incomplete_finding_data(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text("value = 1\n", encoding="utf-8")

    with patch(
        "analyzers.bandit_analyzer.subprocess.run",
        return_value=command_result(
            report={"results": [{"test_id": "B307"}], "errors": []},
        ),
    ):
        result = scan_file(source_file)

    assert result["findings"] == []
    assert "incomplete finding" in result["error"]


def test_scan_file_surfaces_bandit_report_errors(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text("value = 1\n", encoding="utf-8")

    with patch(
        "analyzers.bandit_analyzer.subprocess.run",
        return_value=command_result(
            report={
                "results": [],
                "errors": [
                    {"filename": str(source_file), "reason": "parse failed"},
                ],
            },
        ),
    ):
        result = scan_file(source_file)

    assert result["findings"] == []
    assert result["error"] == "parse failed"


def test_scan_file_handles_timeout(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text("value = 1\n", encoding="utf-8")

    with patch(
        "analyzers.bandit_analyzer.subprocess.run",
        side_effect=subprocess.TimeoutExpired(
            "bandit",
            BANDIT_TIMEOUT_SECONDS,
            stderr=b"scanner stalled",
        ),
    ):
        result = scan_file(source_file)

    assert result["findings"] == []
    assert "timed out" in result["error"]
    assert "scanner stalled" in result["error"]


def test_bandit_scans_source_without_executing_it(tmp_path):
    source_file = tmp_path / "source.py"
    source_file.write_text(
        "raise RuntimeError('source must not execute')\n",
        encoding="utf-8",
    )

    result = scan_file(source_file)

    assert result == {
        "error": None,
        "findings": [],
    }


def test_bandit_reports_invalid_python_as_a_scan_error(tmp_path):
    source_file = tmp_path / "invalid.py"
    source_file.write_text("if True print('broken')\n", encoding="utf-8")

    result = scan_file(source_file)

    assert result["error"] is not None
    assert result["findings"] == []
