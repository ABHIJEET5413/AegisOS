from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class ProtocolFinding:
    protocol: str  # graphql | grpc | jsonrpc
    rule_id: str
    rule_name: str
    attack_type: str
    action: str  # block | honeypot | rate_limit
    severity: str
    score: float
    reason: str


@dataclass(frozen=True)
class ProtocolParseResult:
    protocol: str  # http | graphql | grpc | jsonrpc
    extracted_strings: Tuple[str, ...] = ()
    finding: Optional[ProtocolFinding] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class GraphQLPolicy:
    max_depth: int = 8
    max_aliases: int = 12
    max_selection_fields: int = 64
    max_batch_size: int = 10
    block_introspection: bool = False
    max_query_bytes: int = 131072


@dataclass
class GRPCPolicy:
    max_message_bytes: int = 4 * 1024 * 1024
    max_extracted_strings: int = 64
    max_string_len: int = 4096


# Linear-time GraphQL lexical token patterns (no nested quantifiers, strictly O(n))
_GQL_TOKEN_RE = re.compile(
    r"""
    (?P<ws>[\s,]+)
    |(?P<comment>\#[^\r\n]*)
    |(?P<block_str>\"\"\"(?:\\.|[^\\])*?\"\"\")
    |(?P<str>\"(?:\\.|[^\"\\\r\n])*\")
    |(?P<spread>\.\.\.)
    |(?P<punct>[{}():@\[\]=!|$])
    |(?P<num>-?\d+(?:\.\d+)?)
    |(?P<name>[_A-Za-z][_0-9A-Za-z]*)
    """,
    re.VERBOSE,
)

_GQL_OPERATION_KEYWORDS = frozenset({"query", "mutation", "subscription", "fragment", "on"})
_GQL_INTROSPECTION_FIELDS = frozenset({"__schema", "__type", "__typename"})
_GQL_SENSITIVE_INTROSPECTION = frozenset({"__schema", "__type"})
_GRPC_PATH_RE = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _unescape_gql_string(raw: str) -> str:
    if raw.startswith('"""') and raw.endswith('"""') and len(raw) >= 6:
        return raw[3:-3]
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        try:
            return json.loads(raw)
        except Exception:
            return raw[1:-1]
    return raw


def _collect_json_strings(obj: Any, out: List[str], limit: int = 64, depth: int = 0) -> None:
    if depth > 12 or len(out) >= limit:
        return
    if isinstance(obj, str):
        if obj and len(out) < limit:
            out.append(obj[:4096])
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if len(out) >= limit:
                return
            if isinstance(k, str) and k and len(out) < limit:
                out.append(k[:256])
            _collect_json_strings(v, out, limit, depth + 1)
    elif isinstance(obj, list):
        for item in obj[:100]:
            if len(out) >= limit:
                return
            _collect_json_strings(item, out, limit, depth + 1)


def _analyze_single_graphql_query(
    query_str: str,
    variables: Any,
    policy: GraphQLPolicy,
    extracted_out: List[str],
) -> Tuple[Optional[ProtocolFinding], Dict[str, Any]]:
    """
    Single-pass linear-time GraphQL lexical/structural analyzer.
    Tracks:
      - Brace nesting depth (selection set depth)
      - Field alias count (`alias: fieldName`) inside selection sets (excluding argument pairs inside `(...)`)
      - Total selection fields (complexity budget)
      - Introspection queries (`__schema`, `__type`)
      - Extracts all string literals and variable values for downstream OWASP / tokenizer inspection.
    """
    if len(query_str) > policy.max_query_bytes:
        return (
            ProtocolFinding(
                protocol="graphql",
                rule_id="protocol-graphql-oversize",
                rule_name="GraphQL Query Size Limit Exceeded",
                attack_type="graphql_abuse",
                action="block",
                severity="high",
                score=0.92,
                reason=f"GraphQL query size {len(query_str)} exceeds cap ({policy.max_query_bytes})",
            ),
            {"depth": 0, "aliases": 0, "fields": 0},
        )

    tokens: List[Tuple[str, str]] = []
    pos = 0
    n = len(query_str)
    while pos < n and len(tokens) < 4096:
        m = _GQL_TOKEN_RE.match(query_str, pos)
        if not m:
            pos += 1
            continue
        pos = m.end()
        kind = m.lastgroup or ""
        if kind in ("ws", "comment"):
            continue
        val = m.group(0)
        if kind in ("str", "block_str"):
            un = _unescape_gql_string(val)
            if un and len(extracted_out) < 64:
                extracted_out.append(un[:4096])
        tokens.append((kind, val))

    if variables is not None:
        _collect_json_strings(variables, extracted_out, limit=64)

    depth = 0
    max_depth = 0
    paren_depth = 0
    bracket_depth = 0
    aliases = 0
    fields = 0
    introspection_hit = False
    tlen = len(tokens)
    i = 0

    while i < tlen:
        kind, val = tokens[i]
        if kind == "punct":
            if val == "{":
                if paren_depth == 0:
                    depth += 1
                    if depth > max_depth:
                        max_depth = depth
            elif val == "}":
                if paren_depth == 0:
                    depth = max(0, depth - 1)
            elif val == "(":
                paren_depth += 1
            elif val == ")":
                paren_depth = max(0, paren_depth - 1)
            elif val == "[":
                bracket_depth += 1
            elif val == "]":
                bracket_depth = max(0, bracket_depth - 1)
            i += 1
            continue

        # Inside a selection set (depth > 0) and outside argument parens/lists/directives
        if kind == "name" and depth > 0 and paren_depth == 0 and bracket_depth == 0:
            prev_kind, prev_val = tokens[i - 1] if i > 0 else ("", "")
            if prev_val in ("@", "..."):
                i += 1
                continue
            if val in _GQL_OPERATION_KEYWORDS:
                i += 1
                continue
            # Check alias syntax: `aliasName : realField`
            if i + 2 < tlen and tokens[i + 1] == ("punct", ":") and tokens[i + 2][0] == "name":
                aliases += 1
                fields += 1
                real_field = tokens[i + 2][1]
                if real_field in _GQL_SENSITIVE_INTROSPECTION:
                    introspection_hit = True
                i += 3
                continue
            fields += 1
            if val in _GQL_SENSITIVE_INTROSPECTION:
                introspection_hit = True
        i += 1

    meta = {
        "depth": max_depth,
        "aliases": aliases,
        "fields": fields,
        "introspection": introspection_hit,
    }

    if max_depth > policy.max_depth:
        return (
            ProtocolFinding(
                protocol="graphql",
                rule_id="protocol-graphql-depth",
                rule_name="GraphQL Nesting Depth Abuse",
                attack_type="graphql_dos",
                action="block",
                severity="high",
                score=0.94,
                reason=f"GraphQL query depth {max_depth} exceeds max_depth={policy.max_depth}",
            ),
            meta,
        )

    if aliases > policy.max_aliases:
        return (
            ProtocolFinding(
                protocol="graphql",
                rule_id="protocol-graphql-aliases",
                rule_name="GraphQL Alias Amplification Attack",
                attack_type="graphql_dos",
                action="block",
                severity="high",
                score=0.94,
                reason=f"GraphQL query aliases {aliases} exceeds max_aliases={policy.max_aliases}",
            ),
            meta,
        )

    if fields > policy.max_selection_fields:
        return (
            ProtocolFinding(
                protocol="graphql",
                rule_id="protocol-graphql-complexity",
                rule_name="GraphQL Field Complexity Budget Exceeded",
                attack_type="graphql_dos",
                action="block",
                severity="high",
                score=0.91,
                reason=f"GraphQL selection field count {fields} exceeds max_selection_fields={policy.max_selection_fields}",
            ),
            meta,
        )

    if policy.block_introspection and introspection_hit:
        return (
            ProtocolFinding(
                protocol="graphql",
                rule_id="protocol-graphql-introspection",
                rule_name="GraphQL Introspection Probe Blocked",
                attack_type="graphql_recon",
                action="block",
                severity="medium",
                score=0.88,
                reason="GraphQL schema introspection (__schema/__type) disabled by policy",
            ),
            meta,
        )

    return None, meta


def parse_graphql_request(
    path: str,
    query_string: str,
    body_preview: str,
    content_type: str = "",
    policy: Optional[GraphQLPolicy] = None,
) -> Optional[ProtocolParseResult]:
    """
    Detects and inspects GraphQL over HTTP (application/graphql, JSON POST `{query, variables}`,
    batched JSON array `[{query...}, ...]`, or GET `?query=...`).
    """
    pol = policy or GraphQLPolicy()
    ct = (content_type or "").lower().split(";")[0].strip()
    is_gql_path = "graphql" in (path or "").lower()
    is_gql_ct = ct == "application/graphql"

    queries: List[Tuple[str, Any]] = []
    batch_size = 1

    if is_gql_ct and body_preview.strip():
        queries.append((body_preview, None))
    elif body_preview and body_preview.lstrip()[:1] in ("{", "["):
        # Parse only if GraphQL endpoint or body contains `"query"` key
        if is_gql_path or '"query"' in body_preview[:512]:
            try:
                parsed = json.loads(body_preview)
            except Exception:
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("query"), str):
                queries.append((parsed["query"], parsed.get("variables")))
            elif isinstance(parsed, list) and parsed and all(isinstance(x, dict) and "query" in x for x in parsed[:5]):
                batch_size = len(parsed)
                if batch_size > pol.max_batch_size:
                    extracted: List[str] = []
                    for item in parsed[: pol.max_batch_size]:
                        if isinstance(item, dict) and isinstance(item.get("query"), str):
                            extracted.append(item["query"][:1024])
                    return ProtocolParseResult(
                        protocol="graphql",
                        extracted_strings=tuple(extracted),
                        finding=ProtocolFinding(
                            protocol="graphql",
                            rule_id="protocol-graphql-batch",
                            rule_name="GraphQL Batch Query Amplification",
                            attack_type="graphql_dos",
                            action="block",
                            severity="high",
                            score=0.94,
                            reason=f"GraphQL batch array size {batch_size} exceeds max_batch_size={pol.max_batch_size}",
                        ),
                        metadata={"batch_size": batch_size},
                    )
                for item in parsed:
                    if isinstance(item, dict) and isinstance(item.get("query"), str):
                        queries.append((item["query"], item.get("variables")))
    elif is_gql_path and query_string and "query=" in query_string:
        from urllib.parse import parse_qs, unquote

        qs = parse_qs(query_string, keep_blank_values=False)
        q_list = qs.get("query") or []
        v_raw = (qs.get("variables") or [None])[0]
        v_obj = None
        if v_raw:
            try:
                v_obj = json.loads(v_raw)
            except Exception:
                v_obj = v_raw
        if q_list:
            q0 = q_list[0].strip()
            for _ in range(2):
                if "%" not in q0:
                    break
                dec = unquote(q0)
                if dec == q0:
                    break
                q0 = dec.strip()
            if q0.startswith("{"):
                try:
                    wrapped = json.loads(q0)
                    if isinstance(wrapped, dict) and isinstance(wrapped.get("query"), str):
                        queries.append((wrapped["query"], wrapped.get("variables", v_obj)))
                    else:
                        queries.append((q0, v_obj))
                except Exception:
                    queries.append((q0, v_obj))
            else:
                queries.append((q0, v_obj))

    if not queries:
        return None

    extracted_strings: List[str] = []
    worst_finding: Optional[ProtocolFinding] = None
    max_depth = 0
    total_aliases = 0
    total_fields = 0

    for q_text, q_vars in queries:
        finding, meta = _analyze_single_graphql_query(q_text, q_vars, pol, extracted_strings)
        max_depth = max(max_depth, int(meta.get("depth", 0)))
        total_aliases += int(meta.get("aliases", 0))
        total_fields += int(meta.get("fields", 0))
        if finding is not None and worst_finding is None:
            worst_finding = finding

    # Also enforce aggregate alias/field budget across batched queries
    if worst_finding is None and total_aliases > pol.max_aliases:
        worst_finding = ProtocolFinding(
            protocol="graphql",
            rule_id="protocol-graphql-aliases",
            rule_name="GraphQL Batched Alias Amplification",
            attack_type="graphql_dos",
            action="block",
            severity="high",
            score=0.94,
            reason=f"Aggregate GraphQL aliases {total_aliases} across batch exceeds max_aliases={pol.max_aliases}",
        )
    elif worst_finding is None and total_fields > pol.max_selection_fields * 2:
        worst_finding = ProtocolFinding(
            protocol="graphql",
            rule_id="protocol-graphql-complexity",
            rule_name="GraphQL Batched Field Complexity Exceeded",
            attack_type="graphql_dos",
            action="block",
            severity="high",
            score=0.92,
            reason=f"Aggregate GraphQL fields {total_fields} across batch exceeds budget",
        )

    return ProtocolParseResult(
        protocol="graphql",
        extracted_strings=tuple(extracted_strings),
        finding=worst_finding,
        metadata={
            "batch_size": batch_size,
            "max_depth": max_depth,
            "total_aliases": total_aliases,
            "total_fields": total_fields,
        },
    )


def _read_varint(buf: bytes, idx: int) -> Tuple[int, int]:
    """Reads a Protobuf base-128 varint safely without raising on truncation."""
    result = 0
    shift = 0
    n = len(buf)
    while idx < n and shift < 64:
        b = buf[idx]
        idx += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, idx
        shift += 7
    return result, idx


def extract_protobuf_utf8_strings(
    raw: bytes,
    max_strings: int = 64,
    max_string_len: int = 4096,
    depth: int = 0,
) -> List[str]:
    """
    Linear-time, non-destructive Protobuf wire-format scanner that extracts printable UTF-8
    length-delimited (wire_type == 2) string slices from gRPC payloads without needing a .proto file.
    """
    if not raw or depth > 4:
        return []
    out: List[str] = []
    idx = 0
    n = len(raw)

    while idx < n and len(out) < max_strings:
        tag, next_idx = _read_varint(raw, idx)
        if next_idx == idx or tag == 0:
            break
        idx = next_idx
        wire_type = tag & 0x07
        field_num = tag >> 3
        if field_num <= 0 or field_num > 536870911:
            break

        if wire_type == 0:  # varint
            _, idx = _read_varint(raw, idx)
        elif wire_type == 1:  # 64-bit
            idx += 8
        elif wire_type == 5:  # 32-bit
            idx += 4
        elif wire_type == 2:  # length-delimited (string / bytes / nested message)
            length, idx = _read_varint(raw, idx)
            if length < 0 or idx + length > n:
                # Truncated frame (e.g. body preview cutoff) -> inspect available slice
                avail = raw[idx:n]
                if len(avail) >= 2:
                    _maybe_append_utf8(avail[:max_string_len], out)
                break
            slice_bytes = raw[idx : idx + length]
            idx += length
            if len(slice_bytes) == 0:
                continue
            if _maybe_append_utf8(slice_bytes[:max_string_len], out):
                continue
            # Otherwise might be a nested Protobuf message -> recurse bounded
            nested = extract_protobuf_utf8_strings(
                slice_bytes,
                max_strings=max_strings - len(out),
                max_string_len=max_string_len,
                depth=depth + 1,
            )
            out.extend(nested)
        else:
            # Invalid or deprecated group wire type -> stop wire walk cleanly
            break

    return out[:max_strings]


def _maybe_append_utf8(data: bytes, out: List[str]) -> bool:
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not decoded:
        return False
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in ("\n", "\r", "\t"))
    if printable / len(decoded) >= 0.85:
        out.append(decoded)
        return True
    return False


def parse_grpc_request(
    path: str,
    body_preview: str,
    content_type: str = "",
    content_length: int = 0,
    headers_preview: str = "",
    raw_body_bytes: Optional[bytes] = None,
    policy: Optional[GRPCPolicy] = None,
) -> Optional[ProtocolParseResult]:
    """
    Inspects gRPC (`application/grpc`, `application/grpc+proto`, `application/grpc-web`,
    `application/grpc-web-text`) requests:
      - Validates `:path` service/method naming
      - Parses 5-byte gRPC Length-Prefixed-Message header (`compressed:1 + msg_len:4`)
      - Enforces `max_message_bytes` framing cap
      - Extracts printable UTF-8 Protobuf fields (wire_type == 2) for OWASP/tokenizer scanning
      - Preserves binary framing completely (zero mutation of upstream wire bytes).
    """
    pol = policy or GRPCPolicy()
    ct = (content_type or "").lower().split(";")[0].strip()
    if not ct.startswith("application/grpc"):
        return None

    is_web_text = ct.startswith("application/grpc-web-text")
    raw_bytes = raw_body_bytes if raw_body_bytes is not None else body_preview.encode("latin1", errors="ignore")

    if is_web_text and raw_bytes:
        import base64

        try:
            raw_bytes = base64.b64decode(raw_bytes.strip(), validate=False)
        except Exception:
            pass

    meta: Dict[str, Any] = {
        "grpc_content_type": ct,
        "grpc_path": path,
        "compressed": False,
        "declared_frame_len": 0,
    }

    if path and path != "/" and not _GRPC_PATH_RE.match(path):
        return ProtocolParseResult(
            protocol="grpc",
            extracted_strings=(path,),
            finding=ProtocolFinding(
                protocol="grpc",
                rule_id="protocol-grpc-invalid-path",
                rule_name="Malformed gRPC Service/Method Path",
                attack_type="grpc_abuse",
                action="block",
                severity="high",
                score=0.90,
                reason=f"gRPC :path '{path[:80]}' violates /package.Service/Method syntax",
            ),
            metadata=meta,
        )

    if content_length > pol.max_message_bytes:
        return ProtocolParseResult(
            protocol="grpc",
            extracted_strings=(),
            finding=ProtocolFinding(
                protocol="grpc",
                rule_id="protocol-grpc-oversize",
                rule_name="gRPC Content-Length Limit Exceeded",
                attack_type="grpc_dos",
                action="block",
                severity="high",
                score=0.91,
                reason=f"gRPC content_length {content_length} exceeds max_message_bytes={pol.max_message_bytes}",
            ),
            metadata=meta,
        )

    extracted: List[str] = []
    if len(raw_bytes) >= 5:
        compressed_flag = raw_bytes[0]
        frame_len = int.from_bytes(raw_bytes[1:5], "big")
        meta["compressed"] = bool(compressed_flag)
        meta["declared_frame_len"] = frame_len
        if compressed_flag not in (0, 1):
            return ProtocolParseResult(
                protocol="grpc",
                extracted_strings=(),
                finding=ProtocolFinding(
                    protocol="grpc",
                    rule_id="protocol-grpc-bad-frame",
                    rule_name="Invalid gRPC Compression Flag",
                    attack_type="grpc_abuse",
                    action="block",
                    severity="high",
                    score=0.90,
                    reason=f"Invalid gRPC LPM compression flag: {compressed_flag}",
                ),
                metadata=meta,
            )
        if frame_len > pol.max_message_bytes:
            return ProtocolParseResult(
                protocol="grpc",
                extracted_strings=(),
                finding=ProtocolFinding(
                    protocol="grpc",
                    rule_id="protocol-grpc-frame-oversize",
                    rule_name="gRPC Frame Length Bomb",
                    attack_type="grpc_dos",
                    action="block",
                    severity="high",
                    score=0.93,
                    reason=f"gRPC LPM declared frame length {frame_len} exceeds cap ({pol.max_message_bytes})",
                ),
                metadata=meta,
            )
        if compressed_flag == 0:
            payload_slice = raw_bytes[5 : 5 + min(frame_len, len(raw_bytes) - 5)]
            extracted.extend(
                extract_protobuf_utf8_strings(
                    payload_slice,
                    max_strings=pol.max_extracted_strings,
                    max_string_len=pol.max_string_len,
                )
            )
            if not extracted and body_preview:
                extracted.extend(re.findall(r"[\x20-\x7e]{4,}", body_preview)[: pol.max_extracted_strings])
    elif raw_bytes:
        # Fallback: direct protobuf payload or readable preview without LPM header
        extracted.extend(
            extract_protobuf_utf8_strings(
                raw_bytes,
                max_strings=pol.max_extracted_strings,
                max_string_len=pol.max_string_len,
            )
        )
        if not extracted and body_preview:
            extracted.append(body_preview[: pol.max_string_len])

    if headers_preview:
        extracted.append(headers_preview[:2048])

    return ProtocolParseResult(
        protocol="grpc",
        extracted_strings=tuple(extracted[: pol.max_extracted_strings]),
        finding=None,
        metadata=meta,
    )


def parse_jsonrpc_request(
    body_preview: str,
    content_type: str = "",
) -> Optional[ProtocolParseResult]:
    """Inspects JSON-RPC 2.0 payloads (`{"jsonrpc":"2.0","method":...,"params":...}`) cleanly."""
    if not body_preview or '"jsonrpc"' not in body_preview[:256]:
        return None
    ct = (content_type or "").lower().split(";")[0].strip()
    if ct and "json" not in ct:
        return None
    try:
        parsed = json.loads(body_preview)
    except Exception:
        return None

    items = parsed if isinstance(parsed, list) else [parsed]
    if not items or not all(isinstance(it, dict) and str(it.get("jsonrpc")) in ("2.0", "1.0") for it in items[:5]):
        return None

    extracted: List[str] = []
    methods: List[str] = []
    for item in items[:25]:
        if not isinstance(item, dict):
            continue
        m = item.get("method")
        if isinstance(m, str) and m:
            methods.append(m[:128])
            extracted.append(m[:256])
        if "params" in item:
            _collect_json_strings(item["params"], extracted, limit=64)

    return ProtocolParseResult(
        protocol="jsonrpc",
        extracted_strings=tuple(extracted),
        finding=None,
        metadata={"methods": methods[:10], "batch_size": len(items)},
    )


def inspect_protocol_payload(
    *,
    path: str,
    query_string: str = "",
    body_preview: str = "",
    content_type: str = "",
    content_length: int = 0,
    headers_preview: str = "",
    raw_body_bytes: Optional[bytes] = None,
    graphql_policy: Optional[GraphQLPolicy] = None,
    grpc_policy: Optional[GRPCPolicy] = None,
) -> ProtocolParseResult:
    """
    Unified fast-path entry point for native protocol inspection (gRPC -> GraphQL -> JSON-RPC).
    Returns immediately with `protocol="http"` for regular REST traffic (zero overhead).
    """
    ct_low = (content_type or "").lower()
    if ct_low.startswith("application/grpc"):
        res = parse_grpc_request(
            path=path,
            body_preview=body_preview,
            content_type=content_type,
            content_length=content_length,
            headers_preview=headers_preview,
            raw_body_bytes=raw_body_bytes,
            policy=grpc_policy,
        )
        if res is not None:
            return res

    if ct_low.startswith("application/graphql") or "graphql" in (path or "").lower() or '"query"' in (body_preview or "")[:512]:
        res = parse_graphql_request(
            path=path,
            query_string=query_string,
            body_preview=body_preview,
            content_type=content_type,
            policy=graphql_policy,
        )
        if res is not None:
            return res

    if body_preview and '"jsonrpc"' in body_preview[:256]:
        res = parse_jsonrpc_request(body_preview=body_preview, content_type=content_type)
        if res is not None:
            return res

    return ProtocolParseResult(protocol="http")
