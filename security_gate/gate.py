from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any


SECRET_NAME_RE = re.compile(r"(?i)(api_key|password|secret|token)")


def _iter_python_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_file() and target.suffix == ".py":
            files.append(target)
        elif target.is_dir():
            for path in target.rglob("*.py"):
                if "__pycache__" not in path.parts:
                    files.append(path)
    return sorted(set(files))


def _full_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        left = _full_name(node.value)
        return f"{left}.{node.attr}" if left else node.attr
    return ""


def _assign_target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names: list[str] = []
        for el in target.elts:
            names.extend(_assign_target_names(el))
        return names
    return []


def _constant_literal(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(
        node.value, (str, bytes, int, float)
    )


def _scan_python_file(path: Path) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    try:
        code = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        code = path.read_text(encoding="utf-8", errors="ignore")

    try:
        tree = ast.parse(code, filename=str(path))
    except SyntaxError as exc:
        issues.append(
            {
                "type": "syntax_error",
                "file": str(path),
                "line": exc.lineno or 1,
                "message": f"Syntax error: {exc.msg}",
            }
        )
        return issues

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _full_name(node.func)

            if name in {"eval", "exec"}:
                issues.append(
                    {
                        "type": "dangerous_call",
                        "file": str(path),
                        "line": node.lineno,
                        "message": f"Use of dangerous call: {name}",
                    }
                )

            if name == "os.system":
                issues.append(
                    {
                        "type": "dangerous_call",
                        "file": str(path),
                        "line": node.lineno,
                        "message": "Use of dangerous call: os.system",
                    }
                )

            if name == "pickle.loads":
                issues.append(
                    {
                        "type": "dangerous_call",
                        "file": str(path),
                        "line": node.lineno,
                        "message": "Use of unsafe deserialization: pickle.loads",
                    }
                )

            if name.startswith("subprocess."):
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        issues.append(
                            {
                                "type": "dangerous_call",
                                "file": str(path),
                                "line": node.lineno,
                                "message": f"subprocess call with shell=True: {name}",
                            }
                        )

        if isinstance(node, ast.Assign):
            targets: list[str] = []
            for t in node.targets:
                targets.extend(_assign_target_names(t))
            if _constant_literal(node.value):
                for tname in targets:
                    if SECRET_NAME_RE.search(tname):
                        issues.append(
                            {
                                "type": "hardcoded_secret",
                                "file": str(path),
                                "line": node.lineno,
                                "message": f"Possible hardcoded secret in assignment: {tname}",
                            }
                        )

        if isinstance(node, ast.AnnAssign):
            names = _assign_target_names(node.target)
            if node.value is not None and _constant_literal(node.value):
                for tname in names:
                    if SECRET_NAME_RE.search(tname):
                        issues.append(
                            {
                                "type": "hardcoded_secret",
                                "file": str(path),
                                "line": node.lineno,
                                "message": f"Possible hardcoded secret in assignment: {tname}",
                            }
                        )

    return issues


def _parse_requirements(path: Path) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    issues: list[dict[str, Any]] = []
    components: list[dict[str, str]] = []

    if not path.exists():
        issues.append(
            {
                "type": "missing_requirements",
                "file": str(path),
                "line": 1,
                "message": "requirements.txt not found",
            }
        )
        return components, issues

    lines = path.read_text(encoding="utf-8").splitlines()
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue

        if line.startswith("-e ") or line.startswith("--"):
            issues.append(
                {
                    "type": "unpinned_dependency",
                    "file": str(path),
                    "line": idx,
                    "message": f"Unpinned or invalid dependency at line {idx}",
                }
            )
            continue

        if "==" not in line:
            issues.append(
                {
                    "type": "unpinned_dependency",
                    "file": str(path),
                    "line": idx,
                    "message": f"Unpinned or invalid dependency at line {idx}",
                }
            )
            continue

        name, version = line.split("==", 1)
        name = name.strip()
        version = version.strip()
        if not name or not version:
            issues.append(
                {
                    "type": "unpinned_dependency",
                    "file": str(path),
                    "line": idx,
                    "message": f"Unpinned or invalid dependency at line {idx}",
                }
            )
            continue

        if "*" in version or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", version):
            issues.append(
                {
                    "type": "unpinned_dependency",
                    "file": str(path),
                    "line": idx,
                    "message": f"Unpinned or invalid dependency at line {idx}",
                }
            )
            continue

        components.append({"name": name, "version": version})

    components.sort(key=lambda c: (c["name"].lower(), c["version"]))
    return components, issues


def _scan_dockerfile(path: Path) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []

    if not path.exists():
        issues.append(
            {
                "type": "missing_dockerfile",
                "file": str(path),
                "line": 1,
                "message": "Dockerfile not found",
            }
        )
        return issues

    instructions: list[tuple[int, str]] = []
    for idx, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        instructions.append((idx, line))

    stages: list[list[tuple[int, str]]] = []
    current_stage: list[tuple[int, str]] = []
    for idx, line in instructions:
        if line.upper().startswith("FROM "):
            if current_stage:
                stages.append(current_stage)
            current_stage = [(idx, line)]
            continue
        current_stage.append((idx, line))

    if current_stage:
        stages.append(current_stage)

    final_stage = stages[-1] if stages else []
    user_lines: list[tuple[int, str]] = []
    for idx, line in final_stage:
        m = re.match(r"(?i)^USER\s+(.+)$", line)
        if m:
            user_lines.append((idx, m.group(1).strip()))

    if not user_lines:
        issues.append(
            {
                "type": "docker_user_missing",
                "file": str(path),
                "line": 1,
                "message": "Dockerfile must declare non-root USER",
            }
        )
        return issues

    for idx, user in user_lines:
        user_part = user.split(":", 1)[0].strip().lower()
        if user_part in {"root", "0"}:
            issues.append(
                {
                    "type": "docker_user_root",
                    "file": str(path),
                    "line": idx,
                    "message": f"Dockerfile USER must not be root: {user}",
                }
            )

    return issues


def _build_sbom(components: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "fastapi-devsecops-gate-demo",
                "version": "1.0.0",
            }
        },
        "components": [
            {
                "type": "library",
                "name": c["name"],
                "version": c["version"],
                "purl": f"pkg:pypi/{c['name']}@{c['version']}",
            }
            for c in components
        ],
    }


def run_gate(
    targets: list[Path],
    requirements_path: Path | None,
    dockerfile_path: Path | None,
    sbom_path: Path | None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    for target in targets:
        if not target.exists():
            findings.append(
                {
                    "type": "missing_target",
                    "file": str(target),
                    "line": 0,
                    "message": f"Target path does not exist: {target}",
                }
            )

    python_files = _iter_python_files(targets)
    if targets and not python_files:
        findings.append(
            {
                "type": "no_python_files",
                "file": str(targets[0]),
                "line": 0,
                "message": "No Python files found in target path(s); fail-closed BLOCK.",
            }
        )
    for pyfile in python_files:
        findings.extend(_scan_python_file(pyfile))

    components: list[dict[str, str]] = []
    if requirements_path is not None:
        components, req_issues = _parse_requirements(requirements_path)
        findings.extend(req_issues)

    if dockerfile_path is not None:
        findings.extend(_scan_dockerfile(dockerfile_path))

    findings.sort(key=lambda x: (x.get("file", ""), x.get("line", 0), x.get("type", "")))

    verdict = "BLOCK" if findings else "PASS"
    result = {
        "verdict": verdict,
        "targets": [str(t) for t in targets],
        "checked_python_files": len(python_files),
        "findings": findings,
        "finding_count": len(findings),
    }

    if sbom_path is not None:
        sbom_path.parent.mkdir(parents=True, exist_ok=True)
        sbom = _build_sbom(components)
        sbom_path.write_text(json.dumps(sbom, indent=2, ensure_ascii=False), encoding="utf-8")
        result["sbom"] = str(sbom_path)

    return result


def _print_text(result: dict[str, Any]) -> None:
    print(f"VERDICT: {result['verdict']}")
    print(f"checked_python_files: {result['checked_python_files']}")
    print(f"finding_count: {result['finding_count']}")
    for f in result["findings"]:
        print(f"- [{f['type']}] {f['file']}:{f['line']} - {f['message']}")
    if "sbom" in result:
        print(f"sbom: {result['sbom']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic zero-dependency PR security gate")
    parser.add_argument("targets", nargs="+", help="Target Python file(s) or directory(ies)")
    parser.add_argument("--requirements", help="Path to requirements.txt")
    parser.add_argument("--dockerfile", help="Path to Dockerfile")
    parser.add_argument("--sbom", help="Write CycloneDX 1.5 JSON SBOM to path")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    args = parser.parse_args(argv)

    targets = [Path(t).resolve() for t in args.targets]
    req = Path(args.requirements).resolve() if args.requirements else None
    dockerfile = Path(args.dockerfile).resolve() if args.dockerfile else None
    sbom = Path(args.sbom).resolve() if args.sbom else None

    result = run_gate(targets, req, dockerfile, sbom)

    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        _print_text(result)

    return 1 if result["verdict"] == "BLOCK" else 0


if __name__ == "__main__":
    sys.exit(main())

