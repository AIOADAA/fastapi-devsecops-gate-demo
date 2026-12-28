from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "security_gate" / "gate.py"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, str(GATE), *args]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)


def main() -> int:
    fail = _run("samples/vulnerable_pr.py", "--format", "json")
    if fail.returncode != 1:
        raise AssertionError(f"Expected rc=1 for vulnerable sample, got {fail.returncode}")
    fail_data = json.loads(fail.stdout)
    if fail_data.get("verdict") != "BLOCK":
        raise AssertionError("Expected BLOCK for vulnerable sample")

    patched = _run("samples/patched_pr.py", "--format", "json")
    if patched.returncode != 0:
        raise AssertionError(f"Expected rc=0 for patched sample, got {patched.returncode}")
    patched_data = json.loads(patched.stdout)
    if patched_data.get("verdict") != "PASS":
        raise AssertionError("Expected PASS for patched sample")

    sbom_path = ROOT / "sbom.json"
    app_gate = _run(
        "app",
        "--requirements",
        "requirements.txt",
        "--dockerfile",
        "Dockerfile",
        "--sbom",
        str(sbom_path),
        "--format",
        "json",
    )
    if app_gate.returncode != 0:
        raise AssertionError(f"Expected rc=0 for app scan, got {app_gate.returncode}")
    app_data = json.loads(app_gate.stdout)
    if app_data.get("verdict") != "PASS":
        raise AssertionError("Expected PASS for app scan")

    docs = ROOT / "docs"
    docs.mkdir(parents=True, exist_ok=True)
    proof = docs / "GATE_PROOF.md"
    proof.write_text(
        "\n".join(
            [
                "# Gate Proof",
                "",
                "- vulnerable_pr.py -> BLOCK (rc=1)",
                "- patched_pr.py -> PASS (rc=0)",
                "- app + requirements + Dockerfile -> PASS (rc=0)",
                "",
                "## Raw JSON excerpts",
                "",
                "```json",
                json.dumps(
                    {
                        "vulnerable": {
                            "verdict": fail_data["verdict"],
                            "finding_count": fail_data["finding_count"],
                        },
                        "patched": {
                            "verdict": patched_data["verdict"],
                            "finding_count": patched_data["finding_count"],
                        },
                        "app": {
                            "verdict": app_data["verdict"],
                            "finding_count": app_data["finding_count"],
                            "sbom": Path(app_data["sbom"]).name if app_data.get("sbom") else None,
                        },
                    },
                    indent=2,
                    ensure_ascii=False,
                ),
                "```",
            ]
        ),
        encoding="utf-8",
    )

    print("demo verified: FAIL -> PATCH -> PASS")
    print(f"proof: {proof}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

