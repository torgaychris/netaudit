"""CLI end-to-end tests using Typer CliRunner."""

from pathlib import Path

from typer.testing import CliRunner

from netsight.cli import app

runner = CliRunner()
SAMPLES_DIR = Path(__file__).resolve().parents[1] / "samples"


def test_cli_rules_and_frameworks():
    res_rules = runner.invoke(app, ["rules"])
    assert res_rules.exit_code == 0
    assert "NS-MGMT-001" in res_rules.stdout
    assert "NS-FW-003" in res_rules.stdout

    res_fw = runner.invoke(app, ["frameworks"])
    assert res_fw.exit_code == 0
    assert "CIS Benchmark" in res_fw.stdout
    assert "DISA STIG" in res_fw.stdout


def test_cli_inspect_and_audit_all_formats(tmp_path: Path):
    res_inspect = runner.invoke(app, ["inspect", str(SAMPLES_DIR / "fortigate_corp_fw.conf")])
    assert res_inspect.exit_code == 0
    assert "CORP-FGT-EDGE-01" in res_inspect.stdout

    out_dir = tmp_path / "reports"
    res_audit = runner.invoke(
        app,
        [
            "audit",
            str(SAMPLES_DIR / "fortigate_corp_fw.conf"),
            str(SAMPLES_DIR / "juniper_srx_edge.conf"),
            "--format",
            "all",
            "--output",
            str(out_dir),
            "--fail-on",
            "CRITICAL",
        ],
    )
    # Expect exit code 2 because samples contain CRITICAL findings and --fail-on CRITICAL was set
    assert res_audit.exit_code == 2
    assert (out_dir / "netsight-report.html").exists()
    assert (out_dir / "netsight-report.json").exists()
    assert (out_dir / "netsight-report.md").exists()
