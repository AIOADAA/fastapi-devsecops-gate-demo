from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "security_gate" / "gate.py"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.main import health_handler, item_lookup_handler  # noqa: E402


class GateTests(unittest.TestCase):
    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(GATE), *args],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )

    def test_app_health_handler(self) -> None:
        status, payload = health_handler()
        self.assertEqual(int(status), 200)
        self.assertEqual(payload["status"], "ok")

    def test_item_lookup_validation(self) -> None:
        status_ok, payload_ok = item_lookup_handler("item-1")
        self.assertEqual(int(status_ok), 200)
        self.assertIn("item", payload_ok)

        status_bad, payload_bad = item_lookup_handler("bad id with spaces")
        self.assertEqual(int(status_bad), 400)
        self.assertEqual(payload_bad["error"], "invalid_item_id")

    def test_gate_blocks_vulnerable_sample(self) -> None:
        proc = self.run_gate("samples/vulnerable_pr.py", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "BLOCK")
        finding_types = {f["type"] for f in data["findings"]}
        self.assertIn("dangerous_call", finding_types)
        self.assertIn("hardcoded_secret", finding_types)

    def test_gate_passes_patched_sample(self) -> None:
        proc = self.run_gate("samples/patched_pr.py", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        data = json.loads(proc.stdout)
        self.assertEqual(data["verdict"], "PASS")

    def test_gate_passes_app_with_requirements_and_dockerfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sbom = Path(tmpdir) / "sbom.json"
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                "Dockerfile",
                "--sbom",
                str(sbom),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "PASS")
            self.assertTrue(sbom.exists())

    def test_unpinned_requirements_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            req = Path(tmpdir) / "requirements.txt"
            req.write_text("fastapi>=0.1\n", encoding="utf-8")
            proc = self.run_gate(
                "app",
                "--requirements",
                str(req),
                "--dockerfile",
                "Dockerfile",
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(
                any(f["type"] == "unpinned_dependency" for f in data["findings"])
            )

    def test_wildcard_requirements_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            req = Path(tmpdir) / "requirements.txt"
            req.write_text("fastapi==1.*\n", encoding="utf-8")
            proc = self.run_gate(
                "app",
                "--requirements",
                str(req),
                "--dockerfile",
                "Dockerfile",
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(
                any(f["type"] == "unpinned_dependency" for f in data["findings"])
            )

    def test_invalid_name_dependency_blocked_and_not_in_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            req = Path(tmpdir) / "requirements.txt"
            req.write_text("bad name==1.0\n", encoding="utf-8")
            sbom = Path(tmpdir) / "sbom.json"
            proc = self.run_gate(
                "app",
                "--requirements",
                str(req),
                "--dockerfile",
                "Dockerfile",
                "--sbom",
                str(sbom),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(
                any(f["type"] == "unpinned_dependency" for f in data["findings"])
            )
            self.assertTrue(
                all("bad name" not in f.get("message", "") for f in data["findings"])
            )

            sbom_data = json.loads(sbom.read_text(encoding="utf-8"))
            component_names = {c.get("name") for c in sbom_data.get("components", [])}
            self.assertNotIn("bad name", component_names)

    def test_invalid_version_dependency_blocked_and_not_in_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            req = Path(tmpdir) / "requirements.txt"
            req.write_text("demo==abc\n", encoding="utf-8")
            sbom = Path(tmpdir) / "sbom.json"
            proc = self.run_gate(
                "app",
                "--requirements",
                str(req),
                "--dockerfile",
                "Dockerfile",
                "--sbom",
                str(sbom),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(
                any(f["type"] == "unpinned_dependency" for f in data["findings"])
            )

            sbom_data = json.loads(sbom.read_text(encoding="utf-8"))
            component_names = {c.get("name") for c in sbom_data.get("components", [])}
            self.assertNotIn("demo", component_names)

    def test_root_dockerfile_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dockerfile = Path(tmpdir) / "Dockerfile"
            dockerfile.write_text(
                "FROM python:3.12-slim\nUSER root\n",
                encoding="utf-8",
            )
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                str(dockerfile),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "docker_user_root" for f in data["findings"]))

    def test_numeric_uid_dockerfile_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dockerfile = Path(tmpdir) / "Dockerfile"
            dockerfile.write_text(
                "FROM python:3.12-slim\nUSER 0:1000\n",
                encoding="utf-8",
            )
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                str(dockerfile),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "docker_user_root" for f in data["findings"]))

    def test_final_stage_last_user_non_root_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dockerfile = Path(tmpdir) / "Dockerfile"
            dockerfile.write_text(
                "\n".join(
                    [
                        "FROM python:3.12-slim AS builder",
                        "RUN useradd -m appuser",
                        "FROM python:3.12-slim",
                        "USER root",
                        "RUN mkdir -p /app",
                        "USER appuser",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                str(dockerfile),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "PASS")

    def test_final_stage_last_user_root_uid_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dockerfile = Path(tmpdir) / "Dockerfile"
            dockerfile.write_text(
                "\n".join(
                    [
                        "FROM python:3.12-slim",
                        "USER appuser",
                        "USER 0:1000",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                str(dockerfile),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "docker_user_root" for f in data["findings"]))

    def test_multistage_missing_final_user_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            dockerfile = Path(tmpdir) / "Dockerfile"
            dockerfile.write_text(
                "\n".join(
                    [
                        "FROM python:3.12-slim AS builder",
                        "RUN useradd -m appuser",
                        "USER appuser",
                        "FROM python:3.12-slim",
                        "COPY --from=builder /tmp /tmp",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                str(dockerfile),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "docker_user_missing" for f in data["findings"]))

    def test_cyclonedx_sbom_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sbom = Path(tmpdir) / "sbom.json"
            proc = self.run_gate(
                "app",
                "--requirements",
                "requirements.txt",
                "--dockerfile",
                "Dockerfile",
                "--sbom",
                str(sbom),
                "--format",
                "json",
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(sbom.read_text(encoding="utf-8"))
            self.assertEqual(data["bomFormat"], "CycloneDX")
            self.assertEqual(data["specVersion"], "1.5")
            self.assertEqual(data["metadata"]["component"]["version"], "1.2.0")
            self.assertIsInstance(data["components"], list)
            self.assertGreaterEqual(len(data["components"]), 1)

    def test_benign_numeric_config_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "config.py"
            sample.write_text(
                "TIMEOUT_SECONDS = 30\nMAX_RETRY_COUNT = 3\n",
                encoding="utf-8",
            )
            proc = self.run_gate(str(sample), "--format", "json")
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "PASS")

    def test_secret_named_numeric_config_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = Path(tmpdir) / "config.py"
            sample.write_text("SECRET_TOKEN = 30\n", encoding="utf-8")
            proc = self.run_gate(str(sample), "--format", "json")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "hardcoded_secret" for f in data["findings"]))

    def test_gate_blocks_missing_or_empty_target(self) -> None:
        proc_missing = self.run_gate("does_not_exist_dir", "--format", "json")
        self.assertEqual(proc_missing.returncode, 1)
        data_missing = json.loads(proc_missing.stdout)
        self.assertEqual(data_missing["verdict"], "BLOCK")
        self.assertTrue(any(f["type"] == "missing_target" for f in data_missing["findings"]))

        with tempfile.TemporaryDirectory() as tmpdir:
            proc_empty = self.run_gate(tmpdir, "--format", "json")
            self.assertEqual(proc_empty.returncode, 1)
            data_empty = json.loads(proc_empty.stdout)
            self.assertEqual(data_empty["verdict"], "BLOCK")
            self.assertTrue(any(f["type"] == "no_python_files" for f in data_empty["findings"]))


if __name__ == "__main__":
    unittest.main()

