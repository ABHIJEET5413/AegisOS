## Summary
<!-- Briefly describe what this PR changes and why -->

## Category
- [ ] Security / Detection improvement (rules, canonicalizer, tokenizer, pure ML)
- [ ] Gateway / Zero-Code Edge Mode
- [ ] SDK (Node.js / Python ASGI & WSGI / Go)
- [ ] Engine / Orchestrator / Storage / Redis HA
- [ ] Dashboard / Documentation / Website / Packaging

## Verification Checklist
- [ ] All unit & integration tests pass (`npm test` in `sdk/node`, `gateway`, `honeypot`; `pytest sdk/python/tests engine/tests tests -v`; `go test -race ./...` in `sdk/go`)
- [ ] Any new or modified regex passes `is_redos_safe()` with 0% false positives on the hard benign corpus
- [ ] Pure ML (`engine/analyzer/ml_detector.py`) remains 100% signature-free (zero regex/keyword/tokenizer leakage)
- [ ] Dashboard (`npm run build`) and Website (`cd website && npm run build`) compile with zero errors/warnings
- [ ] Zero `TODO`, `FIXME`, `NotImplementedError`, or demo scaffolding introduced
