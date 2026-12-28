# Gate Proof

- vulnerable_pr.py -> BLOCK (rc=1)
- patched_pr.py -> PASS (rc=0)
- app + requirements + Dockerfile -> PASS (rc=0)

## Raw JSON excerpts

```json
{
  "vulnerable": {
    "verdict": "BLOCK",
    "finding_count": 2
  },
  "patched": {
    "verdict": "PASS",
    "finding_count": 0
  },
  "app": {
    "verdict": "PASS",
    "finding_count": 0,
    "sbom": "C:\\Users\\dohye\\Projects\\fastapi-devsecops-gate-demo\\sbom.json"
  }
}
```