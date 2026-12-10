# Contributing to AegisOS

Thank you for contributing to **AegisOS**! Every PR must uphold our production engineering and security standards.

## Engineering Standards (Non-Negotiable)

1. **Zero Stubs, Zero Demo Hardcoding**: Never commit unfinished placeholder markers, mock drivers, or application-specific hardcoded routes/datasets. All components must remain 100% application-agnostic and multi-service ready.
2. **ReDoS Safety**: Every new or modified detection rule in `engine/analyzer/rules.py` must pass `is_redos_safe()` with linear-time guarantees and 0% false positives across our hard benign corpus (`O'Brien`, `McDonald's`, English SQL-word queries, GraphQL ASTs, nested JSON + JWTs, Markdown/code, angle-bracket emails).
3. **Cross-SDK Parity**: Security fixes affecting body peeking, IP resolution, canonicalization, safe HTTP caching, or auth headers should maintain parity across `sdk/node`, `sdk/python` (ASGI & WSGI), and `sdk/go`.
4. **Non-Blocking Engine**: Never execute synchronous scikit-learn inference or database queries directly on FastAPI's asyncio event loop; always offload via `asyncio.to_thread()` and use vectorized batch operations.

## Local Development Setup

```bash
# Python virtualenv (Engine, Python SDK, CLI, E2E tests, Benchmarks)
python -m venv .venv
source .venv/bin/activate   # Windows: .\.venv\Scripts\Activate.ps1
pip install -r engine/requirements.txt
pip install -e sdk/python
pip install -e .

# Node dependencies (SDK, Honeypot, Dashboard)
(cd sdk/node && npm install)
(cd honeypot && npm install)
(cd dashboard && npm install)
```

## Running the Full Verification Suite

Run every suite before opening a Pull Request:

```bash
# 1. Node.js SDK (CJS + ESM + >64KB bypass + 1.5MB integrity)
(cd sdk/node && npm test)

# 2. Multi-Service Streaming Gateway
(cd gateway && npm test)

# 3. OpenAPI Dynamic Shadow Honeypot
(cd honeypot && npm test)

# 4. Python SDK (ASGI + WSGI), Engine, CLI & Full-Stack E2E Security Regressions
pytest sdk/python/tests engine/tests tests -v

# 5. Go net/http SDK (with race detector)
(cd sdk/go && go vet ./... && go test -v -race -bench=. ./...)

# 6. War Room Dashboard TypeScript + Vite Build
(cd dashboard && npm run build)

# 7. Regenerate Empirical Benchmarks (when modifying detection, ML, or SDK hot paths)
python benchmarks/run_benchmarks.py
```

## Pull Request Checklist

- [ ] Regression tests added for every bug fix or new security capability.
- [ ] All automated test suites and CI zero-stub gate pass locally.
- [ ] `docs/` and `CHANGELOG.md` updated for user-facing changes.
