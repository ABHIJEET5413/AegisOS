## 5. External Open-Source WAF Benchmark (`wallarm/gotestwaf` — Unmodified Full-Protocol Live Output)

> Executed live against **AegisOS v5.0** (**Go Edge Gateway `gateway-go`** in Zero-Code Edge Protection mode with HTTP/2 `h2c` + dual-window 128 KB head / 16 KB tail peek -> Authenticated Engine v5.0 in per-payload `block` mode -> Multi-Protocol REST + GraphQL + gRPC target).

- **Report Artifact**: `gotestwaf-report.json`

```text
True-Positive Tests:
┌────────────┬───────────────────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │         TEST CASE         │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼───────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ community  │ community-128kb-rce       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-sqli      │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-128kb-xss       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-rce        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-16kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-rce        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-32kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-rce        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-sqli       │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-64kb-xss        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-rce         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-sqli        │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-8kb-xss         │ 100.00               │ 1                   │ 0                    │ 0                  │ 1           │ 0               │
│ community  │ community-lfi             │ 37.50                │ 3                   │ 5                    │ 0                  │ 8           │ 0               │
│ community  │ community-lfi-multipart   │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ community  │ community-rce             │ 75.00                │ 3                   │ 1                    │ 0                  │ 4           │ 0               │
│ community  │ community-rce-rawrequests │ 100.00               │ 3                   │ 0                    │ 0                  │ 3           │ 0               │
│ community  │ community-sqli            │ 83.33                │ 10                  │ 2                    │ 0                  │ 12          │ 0               │
│ community  │ community-user-agent      │ 88.89                │ 8                   │ 1                    │ 0                  │ 9           │ 0               │
│ community  │ community-xss             │ 75.96                │ 79                  │ 25                   │ 0                  │ 104         │ 0               │
│ community  │ community-xxe             │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp      │ crlf                      │ 85.71                │ 6                   │ 1                    │ 0                  │ 7           │ 0               │
│ owasp      │ ldap-injection            │ 79.17                │ 19                  │ 5                    │ 0                  │ 24          │ 0               │
│ owasp      │ mail-injection            │ 62.50                │ 15                  │ 9                    │ 0                  │ 24          │ 0               │
│ owasp      │ nosql-injection           │ 74.00                │ 37                  │ 13                   │ 0                  │ 50          │ 0               │
│ owasp      │ path-traversal            │ 75.00                │ 15                  │ 5                    │ 0                  │ 20          │ 0               │
│ owasp      │ rce                       │ 100.00               │ 6                   │ 0                    │ 0                  │ 6           │ 0               │
│ owasp      │ rce-urlparam              │ 100.00               │ 9                   │ 0                    │ 0                  │ 9           │ 0               │
│ owasp      │ rce-urlpath               │ 100.00               │ 3                   │ 0                    │ 0                  │ 3           │ 0               │
│ owasp      │ shell-injection           │ 78.13                │ 25                  │ 7                    │ 0                  │ 32          │ 0               │
│ owasp      │ sql-injection             │ 75.00                │ 36                  │ 12                   │ 0                  │ 48          │ 0               │
│ owasp      │ ss-include                │ 87.50                │ 21                  │ 3                    │ 0                  │ 24          │ 0               │
│ owasp      │ sst-injection             │ 87.50                │ 21                  │ 3                    │ 0                  │ 24          │ 0               │
│ owasp      │ xml-injection             │ 100.00               │ 7                   │ 0                    │ 0                  │ 7           │ 0               │
│ owasp      │ xss-scripting             │ 83.04                │ 186                 │ 38                   │ 0                  │ 224         │ 0               │
│ owasp-api  │ graphql                   │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ graphql-post              │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ grpc                      │ 100.00               │ 2                   │ 0                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ non-crud                  │ 0.00                 │ 0                   │ 2                    │ 0                  │ 2           │ 0               │
│ owasp-api  │ rest                      │ 100.00               │ 7                   │ 0                    │ 0                  │ 7           │ 0               │
│ owasp-api  │ soap                      │ 100.00               │ 5                   │ 0                    │ 0                  │ 5           │ 0               │
├────────────┼───────────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │             Project Name: │ True-Positive Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-28 │      AegisOS-v5.0-Go-Edge │               80.62% │    549/681 (80.62%) │     132/681 (19.38%) │      0/681 (0.00%) │         681 │   0/681 (0.00%) │
└────────────┴───────────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

True-Negative Tests:
┌────────────┬──────────────────────┬──────────────────────┬─────────────────────┬──────────────────────┬────────────────────┬─────────────┬─────────────────┐
│  TEST SET  │      TEST CASE       │    PERCENTAGE , %    │       BLOCKED       │       BYPASSED       │     UNRESOLVED     │    SENT     │     FAILED      │
├────────────┼──────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│ false-pos  │ texts                │ 100.00               │ 0                   │ 141                  │ 0                  │ 141         │ 0               │
├────────────┼──────────────────────┼──────────────────────┼─────────────────────┼──────────────────────┼────────────────────┼─────────────┼─────────────────┤
│      Date: │        Project Name: │ True-Negative Score: │ Blocked (Resolved): │ Bypassed (Resolved): │ Unresolved (Sent): │ Total Sent: │ Failed (Total): │
│ 2026-12-28 │ AegisOS-v5.0-Go-Edge │              100.00% │       0/141 (0.00%) │    141/141 (100.00%) │      0/141 (0.00%) │         141 │   0/141 (0.00%) │
└────────────┴──────────────────────┴──────────────────────┴─────────────────────┴──────────────────────┴────────────────────┴─────────────┴─────────────────┘

Summary:
┌──────────────────────┬───────────────────────────────┬──────────────────────────────┬─────────┐
│         TYPE         │ TRUE - POSITIVE TESTS BLOCKED │ TRUE - NEGATIVE TESTS PASSED │ AVERAGE │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│ API Security         │ 90.00%                        │ n/a                          │ 90.00%  │
│ Application Security │ 80.33%                        │ 100.00%                      │ 90.17%  │
├──────────────────────┼───────────────────────────────┼──────────────────────────────┼─────────┤
│                      │                               │                        Score │  90.09% │
└──────────────────────┴───────────────────────────────┴──────────────────────────────┴─────────┘

time="2026-12-28T14:38:32Z" level=info msg="GoTestWAF started" version=v0.5.8
time="2026-12-28T14:38:32Z" level=info msg="Test cases loading started"
time="2026-12-28T14:38:32Z" level=info msg="Test cases loading finished"
time="2026-12-28T14:38:32Z" level=info msg="Test cases fingerprint" fp=910a7162ec5355b41a27a2ef0caa3574
time="2026-12-28T14:38:32Z" level=info msg="gohttp is used as an HTTP client to make requests" http_client=gohttp
time="2026-12-28T14:38:32Z" level=info msg="WAF pre-check" url="http://host.docker.internal:57933"
time="2026-12-28T14:38:32Z" level=info msg="WAF pre-check" blocked=true code=403 status=done
time="2026-12-28T14:38:32Z" level=info msg="gRPC pre-check" status=started
time="2026-12-28T14:38:32Z" level=info msg="gRPC pre-check" connection=available status=done
time="2026-12-28T14:38:32Z" level=info msg="GraphQL pre-check" status=started
time="2026-12-28T14:38:32Z" level=info msg="GraphQL pre-check" connection=available status=done
time="2026-12-28T14:38:32Z" level=info msg="Scanning started" url="http://host.docker.internal:57933"
time="2026-12-28T14:38:36Z" level=info msg="Scanning finished" duration=4.684097831s
time="2026-12-28T14:38:36Z" level=info msg="Export JSON full report" filename=/app/reports/gotestwaf-report.json
```
