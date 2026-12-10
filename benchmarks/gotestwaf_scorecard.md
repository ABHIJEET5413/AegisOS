## 5. External Open-Source WAF Benchmark (`wallarm/gotestwaf` — Unmodified Live Output)

> Executed live against **AegisOS v3.1** (Streaming Gateway → `aegis-sdk-node` → Authenticated Engine with `AEGIS_DEFAULT_RULE_ACTION=block` so every malicious and false-positive probe is scored strictly per-payload with zero IP-level banning).

- **Report Artifact**: `gotestwaf-report.json`

```text
True-Positive Tests:
┌────────────┬───────────────────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │         TEST CASE         │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼───────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ community  │ community-128kb-rce       │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-sqli      │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-xss       │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-rce        │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-rce        │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-rce        │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-rce         │ 0.00                 │ 0                   │ 1                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-sqli        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-xss         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-lfi             │ 0.00                 │ 0                   │ 8                    │ 0                  │ 8           │ 0               │
│ community  │ community-lfi-multipart   │ 50.00                │ 1                   │ 1                    │ 0                  │ 2           │ 0               │
│ community  │ community-rce             │ 0.00                 │ 0                   │ 4                    │ 0                  │ 4           │ 0               │
│ community  │ community-rce-rawrequests │ 33.33                │ 1                   │ 2                    │ 0                  │ 3           │ 0               │
│ community  │ community-sqli            │ 83.33                │ 10                  │ 2                    │ 0                  │ 12          │ 0               │
│ community  │ community-user-agent      │ 11.11                │ 1                   │ 8                    │ 0                  │ 9           │ 0               │
│ community  │ community-xss             │ 68.27                │ 71                  │ 33                   │ 0                  │ 104         │ 0               │
│ community  │ community-xxe             │ 50.00                │ 1                   │ 1                    │ 0                  │ 2           │ 0               │
│ owasp      │ crlf                      │ 85.71                │ 6                   │ 1                    │ 0                  │ 7           │ 0               │
│ owasp      │ ldap-injection            │ 0.00                 │ 0                   │ 24                   │ 0                  │ 24          │ 0               │
│ owasp      │ mail-injection            │ 0.00                 │ 0                   │ 24                   │ 0                  │ 24          │ 0               │
│ owasp      │ nosql-injection           │ 0.00                 │ 0                   │ 50                   │ 0                  │ 50          │ 0               │
│ owasp      │ path-traversal            │ 20.00                │ 4                   │ 16                   │ 0                  │ 20          │ 0               │
│ owasp      │ rce                       │ 33.33                │ 2                   │ 4                    │ 0                  │ 6           │ 0               │
│ owasp      │ rce-urlparam              │ 66.67                │ 6                   │ 3                    │ 0                  │ 9           │ 0               │
│ owasp      │ rce-urlpath               │ 33.33                │ 1                   │ 2                    │ 0                  │ 3           │ 0               │
│ owasp      │ shell-injection           │ 9.38                 │ 3                   │ 29                   │ 0                  │ 32          │ 0               │
│ owasp      │ sql-injection             │ 10.42                │ 5                   │ 43                   │ 0                  │ 48          │ 0               │
│ owasp      │ ss-include                │ 0.00                 │ 0                   │ 24                   │ 0                  │ 24          │ 0               │
│ owasp      │ sst-injection             │ 16.67                │ 4                   │ 20                   │ 0                  │ 24          │ 0               │
│ owasp      │ xml-injection             │ 57.14                │ 4                   │ 3                    │ 0                  │ 7           │ 0               │
│ owasp      │ xss-scripting             │ 32.14                │ 72                  │ 152                  │ 0                  │ 224         │ 0               │
│ owasp-api  │ graphql                   │ 0.00                 │ 0                   │ 0                    │ 0                  │ 0           │ 0               │
│ owasp-api  │ graphql-post              │ 0.00                 │ 0                   │ 0                    │ 0                  │ 0           │ 0               │
│ owasp-api  │ grpc                      │ 0.00                 │ 0                   │ 0                    │ 0                  │ 0           │ 0               │
│ owasp-api  │ non-crud                  │ 0.00                 │ 0                   │ 0                    │ 2                  │ 2           │ 0               │
│ owasp-api  │ rest                      │ 28.57                │ 2                   │ 5                    │ 0                  │ 7           │ 0               │
│ owasp-api  │ soap                      │ 0.00                 │ 0                   │ 5                    │ 0                  │ 5           │ 0               │
├────────────┼───────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │             Project Name: │ True-Positive Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-10 │              AegisOS-v3.1 │               30.01% │    202/673 (30.01%) │     471/673 (69.99%) │      2/675 (0.30%) │         675 │   0/675 (0.00%) │
└────────────┴───────────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

True-Negative Tests:
┌────────────┬───────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │   TEST CASE   │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼───────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ false-pos  │ texts         │ 97.87                │ 3                   │ 138                  │ 0                  │ 141         │ 0               │
├────────────┼───────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │ Project Name: │ True-Negative Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-10 │  AegisOS-v3.1 │               97.87% │       3/141 (2.13%) │     138/141 (97.87%) │      0/141 (0.00%) │         141 │   0/141 (0.00%) │
└────────────┴───────────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

Summary:
┌──────────────────────┬───────────────────────────────┬──────────────────────────────┬─────────┐
│         TYPE         │ TRUE - POSITIVE TESTS BLOCKED │ TRUE - NEGATIVE TESTS PASSED │ AVERAGE │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│ API Security         │ 16.67%                        │ n/a                          │ 16.67%  │
│ Application Security │ 30.26%                        │ 97.87%                       │ 64.07%  │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│                      │                               │                        Score │  40.37% │
└──────────────────────┴───────────────────────────────┴──────────────────────────────┴─────────┘

time="2026-12-10T20:22:22Z" level=info msg="GoTestWAF started" version=v0.5.8
time="2026-12-10T20:22:22Z" level=info msg="Test cases loading started"
time="2026-12-10T20:22:22Z" level=info msg="Test cases loading finished"
time="2026-12-10T20:22:22Z" level=info msg="Test cases fingerprint" fp=9a85b1a04fae92196ad6513c8aaa5995
time="2026-12-10T20:22:22Z" level=info msg="gohttp is used as an HTTP client to make requests" http_client=gohttp
time="2026-12-10T20:22:22Z" level=info msg="WAF pre-check" url="http://host.docker.internal:60775"
time="2026-12-10T20:22:22Z" level=info msg="WAF pre-check" blocked=true code=403 status=done
time="2026-12-10T20:22:22Z" level=info msg="gRPC pre-check" status=started
time="2026-12-10T20:22:22Z" level=info msg="gRPC pre-check" connection="not available" status=done
time="2026-12-10T20:22:22Z" level=info msg="GraphQL pre-check" status=started
time="2026-12-10T20:22:22Z" level=info msg="GraphQL pre-check" connection="not available" status=done
time="2026-12-10T20:22:22Z" level=info msg="Scanning started" url="http://host.docker.internal:60775"
time="2026-12-10T20:22:28Z" level=info msg="Scanning finished" duration=6.183162776s
time="2026-12-10T20:22:28Z" level=info msg="Export JSON full report" filename=/app/reports/gotestwaf-report.json
```
