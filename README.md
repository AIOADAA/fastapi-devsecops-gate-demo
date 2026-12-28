# fastapi-devsecops-gate-demo

[![security-gate](https://github.com/AIOADAA/fastapi-devsecops-gate-demo/actions/workflows/security-gate.yml/badge.svg)](https://github.com/AIOADAA/fastapi-devsecops-gate-demo/actions/workflows/security-gate.yml)

간단한 DevSecOps 포트폴리오 데모입니다.  
FastAPI가 있으면 FastAPI 앱으로 동작하고, 없어도 표준 라이브러리만으로 테스트/실행이 됩니다.

Brief English summary: a self-contained Python/FastAPI-compatible demo with a deterministic, zero-dependency security gate (SAST checks, secret heuristic, dependency pinning, Docker non-root check, CycloneDX SBOM output).

## 폴더 구조

```text
fastapi-devsecops-gate-demo/
├─ app/
│  ├─ __init__.py
│  └─ main.py
├─ security_gate/
│  └─ gate.py
├─ samples/
│  ├─ vulnerable_pr.py
│  └─ patched_pr.py
├─ scripts/
│  └─ demo_fail_then_pass.py
├─ tests/
│  └─ test_gate.py
├─ docs/
│  └─ GATE_PROOF.md        # demo script 실행 후 생성
├─ .github/workflows/
│  └─ security-gate.yml
├─ Dockerfile
├─ requirements.txt
├─ LICENSE
└─ .gitignore
```

## Quickstart (1 command)

```bash
python -m unittest discover -s tests -v && python scripts/demo_fail_then_pass.py
```

## Gate 동작 예시 (FAIL -> PATCH -> PASS)

```text
$ python security_gate/gate.py samples/vulnerable_pr.py --format text
VERDICT: BLOCK
finding_count: 2

$ python security_gate/gate.py samples/patched_pr.py --format text
VERDICT: PASS
finding_count: 0

$ python security_gate/gate.py app --requirements requirements.txt --dockerfile Dockerfile --sbom sbom.json --format text
VERDICT: PASS
finding_count: 0
sbom: .../sbom.json
```

## 범위와 한계

- 이 저장소는 **합성(synthetic) 데모 샘플**입니다.
- `security_gate/gate.py`는 **휴리스틱 기반 경량 게이트**이며, 상용급 전체 SAST/DAST/SCA를 대체하지 않습니다.
- 실제 운영 환경에서는 추가 규칙, CI 정책, 이미지 스캔, 런타임 탐지, 승인 프로세스가 필요합니다.

