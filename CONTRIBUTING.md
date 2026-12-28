# Contributing

Thanks for contributing.

## Local verification

Run tests:

```bash
python -m unittest discover -s tests -v
```

Run demo proof flow:

```bash
python scripts/demo_fail_then_pass.py
```

Run security gate checks directly:

```bash
python security_gate/gate.py app --requirements requirements.txt --dockerfile Dockerfile --sbom sbom.json --format text
python security_gate/gate.py samples/vulnerable_pr.py --format text
python security_gate/gate.py samples/patched_pr.py --format text
```
