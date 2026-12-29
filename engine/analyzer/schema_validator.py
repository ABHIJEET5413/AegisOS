from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs

from .redos import is_redos_safe

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
_INT_RE = re.compile(r"^-?\d+$")
_NUM_RE = re.compile(r"^-?\d+(?:\.\d+)?$")

# High-risk privilege-escalation / mass-assignment field names flagged immediately when undeclared in schema
_MASS_ASSIGNMENT_FIELDS = frozenset(
    {
        "role",
        "roles",
        "is_admin",
        "isadmin",
        "admin",
        "permissions",
        "scopes",
        "privilege",
        "privileges",
        "is_superuser",
        "superuser",
        "account_tier",
        "verified",
        "email_verified",
    }
)


@dataclass(frozen=True)
class SchemaViolation:
    violation_type: str  # undocumented_endpoint | disallowed_method | invalid_param | missing_required | mass_assignment | invalid_body_type
    field: str
    message: str
    severity: str = "medium"  # low | medium | high | critical
    route_template: str = ""


@dataclass(frozen=True)
class SchemaValidationResult:
    service_name: str
    mode: str  # off | monitor | enforce
    valid: bool
    matched_template: str = ""
    violations: Tuple[SchemaViolation, ...] = ()
    risk_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "service_name": self.service_name,
            "mode": self.mode,
            "valid": self.valid,
            "matched_template": self.matched_template,
            "risk_score": self.risk_score,
            "violations": [
                {
                    "violation_type": v.violation_type,
                    "field": v.field,
                    "message": v.message,
                    "severity": v.severity,
                    "route_template": v.route_template,
                }
                for v in self.violations
            ],
        }


@dataclass
class _CompiledRoute:
    template: str
    regex: re.Pattern[str]
    param_names: Tuple[str, ...]
    methods: Dict[str, Dict[str, Any]]
    static_segment_count: int


def _resolve_ref(spec: Dict[str, Any], schema: Any, depth: int = 0) -> Dict[str, Any]:
    if not isinstance(schema, dict) or depth > 6:
        return {}
    ref = schema.get("$ref")
    if not ref or not isinstance(ref, str) or not ref.startswith("#/"):
        return schema
    cur: Any = spec
    for part in ref[2:].split("/"):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return {}
    return _resolve_ref(spec, cur, depth + 1) if isinstance(cur, dict) else {}


def _compile_path_template(template: str) -> Tuple[re.Pattern[str], Tuple[str, ...], int]:
    clean = template.strip() or "/"
    if len(clean) > 1 and clean.endswith("/"):
        clean = clean.rstrip("/")
    parts = clean.split("/")
    regex_parts: List[str] = []
    param_names: List[str] = []
    static_count = 0
    for seg in parts:
        if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            pname = seg[1:-1].strip()
            param_names.append(pname)
            regex_parts.append(r"([^/]+)")
        else:
            if seg:
                static_count += 1
            regex_parts.append(re.escape(seg))
    pat = "^" + "/".join(regex_parts) + "/?$"
    return re.compile(pat), tuple(param_names), static_count


def _validate_scalar_string(
    raw_val: str,
    schema: Dict[str, Any],
    spec: Dict[str, Any],
    location: str,
    name: str,
    route_template: str,
) -> Optional[SchemaViolation]:
    s = _resolve_ref(spec, schema)
    stype = str(s.get("type") or "").lower()
    fmt = str(s.get("format") or "").lower()
    enum_vals = s.get("enum")

    if stype == "integer":
        if not _INT_RE.match(raw_val):
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Expected integer, got '{raw_val[:40]}'", "medium", route_template)
        ival = int(raw_val)
        if "minimum" in s and ival < s["minimum"]:
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Value {ival} < minimum {s['minimum']}", "low", route_template)
        if "maximum" in s and ival > s["maximum"]:
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Value {ival} > maximum {s['maximum']}", "low", route_template)
        if isinstance(enum_vals, list) and ival not in enum_vals and raw_val not in enum_vals:
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Value {ival} not in enum", "medium", route_template)
        return None

    if stype == "number":
        if not _NUM_RE.match(raw_val):
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Expected number, got '{raw_val[:40]}'", "medium", route_template)
        fval = float(raw_val)
        if "minimum" in s and fval < s["minimum"]:
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Value {fval} < minimum {s['minimum']}", "low", route_template)
        if "maximum" in s and fval > s["maximum"]:
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Value {fval} > maximum {s['maximum']}", "low", route_template)
        return None

    if stype == "boolean":
        if raw_val.lower() not in ("true", "false", "1", "0"):
            return SchemaViolation("invalid_param", f"{location}.{name}", f"Expected boolean, got '{raw_val[:40]}'", "medium", route_template)
        return None

    if isinstance(enum_vals, list) and raw_val not in [str(x) for x in enum_vals]:
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Value '{raw_val[:40]}' not in allowed enum", "medium", route_template)

    if fmt == "uuid" and not _UUID_RE.match(raw_val):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Invalid UUID format: '{raw_val[:40]}'", "medium", route_template)
    if fmt == "email" and not _EMAIL_RE.match(raw_val):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Invalid email format: '{raw_val[:40]}'", "medium", route_template)
    if fmt == "date" and not _DATE_RE.match(raw_val):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Invalid date format: '{raw_val[:40]}'", "low", route_template)
    if fmt == "date-time" and not _DATETIME_RE.match(raw_val):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Invalid date-time format: '{raw_val[:40]}'", "low", route_template)

    if "minLength" in s and len(raw_val) < int(s["minLength"]):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Length < minLength {s['minLength']}", "low", route_template)
    if "maxLength" in s and len(raw_val) > int(s["maxLength"]):
        return SchemaViolation("invalid_param", f"{location}.{name}", f"Length > maxLength {s['maxLength']}", "medium", route_template)

    pat = s.get("pattern")
    if isinstance(pat, str) and pat:
        safe, _ = is_redos_safe(pat)
        if safe:
            try:
                if not re.search(pat, raw_val):
                    return SchemaViolation("invalid_param", f"{location}.{name}", f"Value fails schema pattern", "medium", route_template)
            except re.error:
                pass
    return None


def _validate_json_node(
    value: Any,
    raw_schema: Dict[str, Any],
    spec: Dict[str, Any],
    path_label: str,
    route_template: str,
    violations: List[SchemaViolation],
    depth: int = 0,
) -> None:
    if depth > 8 or len(violations) >= 16:
        return
    schema = _resolve_ref(spec, raw_schema)
    if not schema:
        return

    stype = str(schema.get("type") or "").lower()
    if not stype and isinstance(schema.get("properties"), dict):
        stype = "object"
    elif not stype and "items" in schema:
        stype = "array"

    if stype == "object":
        if not isinstance(value, dict):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected JSON object at {path_label}", "medium", route_template)
            )
            return
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        addl = schema.get("additionalProperties", True)

        for req_key in required:
            if req_key not in value:
                violations.append(
                    SchemaViolation("missing_required", f"{path_label}.{req_key}", f"Missing required property '{req_key}'", "medium", route_template)
                )

        for k, v in value.items():
            if len(violations) >= 16:
                return
            if k in props:
                _validate_json_node(v, props[k], spec, f"{path_label}.{k}", route_template, violations, depth + 1)
            else:
                low_k = str(k).lower()
                if addl is False:
                    sev = "critical" if low_k in _MASS_ASSIGNMENT_FIELDS else "high"
                    vtype = "mass_assignment" if low_k in _MASS_ASSIGNMENT_FIELDS else "unexpected_property"
                    violations.append(
                        SchemaViolation(
                            vtype,
                            f"{path_label}.{k}",
                            f"Unexpected property '{k}' forbidden by schema additionalProperties: false",
                            sev,
                            route_template,
                        )
                    )
                elif props and low_k in _MASS_ASSIGNMENT_FIELDS:
                    # Even when additionalProperties isn't explicitly false, injecting undeclared privilege fields
                    # into a strictly typed object schema is a classic API6:2023 Mass Assignment indicator.
                    violations.append(
                        SchemaViolation(
                            "mass_assignment",
                            f"{path_label}.{k}",
                            f"Undeclared privilege-sensitive field '{k}' injected into typed schema object",
                            "high",
                            route_template,
                        )
                    )
        return

    if stype == "array":
        if not isinstance(value, list):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected JSON array at {path_label}", "medium", route_template)
            )
            return
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for idx, item in enumerate(value[:50]):
                _validate_json_node(item, item_schema, spec, f"{path_label}[{idx}]", route_template, violations, depth + 1)
        return

    if stype == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected integer at {path_label}", "medium", route_template)
            )
        return

    if stype == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected number at {path_label}", "medium", route_template)
            )
        return

    if stype == "boolean":
        if not isinstance(value, bool):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected boolean at {path_label}", "medium", route_template)
            )
        return

    if stype == "string":
        if not isinstance(value, str):
            violations.append(
                SchemaViolation("invalid_body_type", path_label, f"Expected string at {path_label}", "medium", route_template)
            )
            return
        v_hit = _validate_scalar_string(value, schema, spec, "body", path_label, route_template)
        if v_hit is not None:
            violations.append(v_hit)


class OpenAPISchemaValidator:
    """
    Pre-compiled per-service Positive-Security OpenAPI 3.x request validator.
    Supports per-service enforcement mode: `off` | `monitor` | `enforce`.
    Default mode when a spec is registered is `monitor` (zero client breakage until opted into `enforce`).
    """

    def __init__(self) -> None:
        self._specs: Dict[str, Dict[str, Any]] = {}
        self._compiled: Dict[str, List[_CompiledRoute]] = {}
        self._modes: Dict[str, str] = {}

    def register_spec(self, service_name: str, spec: Dict[str, Any], mode: Optional[str] = None) -> int:
        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            raise ValueError("OpenAPI 3.x specification with a 'paths' object is required")
        svc = service_name or "default"
        routes: List[_CompiledRoute] = []
        for path_tpl, ops in spec["paths"].items():
            if not isinstance(ops, dict):
                continue
            rx, pnames, static_cnt = _compile_path_template(str(path_tpl))
            path_level_params = ops.get("parameters") if isinstance(ops.get("parameters"), list) else []
            methods: Dict[str, Dict[str, Any]] = {}
            for m_key, op_val in ops.items():
                ml = str(m_key).lower()
                if ml in ("get", "post", "put", "patch", "delete", "head", "options") and isinstance(op_val, dict):
                    merged_params = list(path_level_params) + list(op_val.get("parameters") or [])
                    methods[ml.upper()] = {
                        **op_val,
                        "_merged_parameters": merged_params,
                    }
            routes.append(
                _CompiledRoute(
                    template=str(path_tpl),
                    regex=rx,
                    param_names=pnames,
                    methods=methods,
                    static_segment_count=static_cnt,
                )
            )
        # Sort by specificity: more static segments first, then fewer path params
        routes.sort(key=lambda r: (-r.static_segment_count, len(r.param_names), -len(r.template)))
        self._specs[svc] = spec
        self._compiled[svc] = routes
        if mode in ("off", "monitor", "enforce"):
            self._modes[svc] = mode
        elif svc not in self._modes:
            self._modes[svc] = "monitor"
        return len(routes)

    def set_mode(self, service_name: str, mode: str) -> str:
        if mode not in ("off", "monitor", "enforce"):
            raise ValueError("Schema mode must be one of: off, monitor, enforce")
        svc = service_name or "default"
        self._modes[svc] = mode
        return mode

    def get_mode(self, service_name: str) -> str:
        return self._modes.get(service_name or "default", "off")

    def has_spec(self, service_name: str) -> bool:
        return (service_name or "default") in self._compiled

    def get_spec(self, service_name: str) -> Optional[Dict[str, Any]]:
        svc = service_name or "default"
        spec = self._specs.get(svc)
        if spec is None:
            return None
        return {
            "service_name": svc,
            "mode": self._modes.get(svc, "monitor"),
            "spec": spec,
        }

    def list_services(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for svc, routes in self._compiled.items():
            out[svc] = {
                "service_name": svc,
                "mode": self._modes.get(svc, "monitor"),
                "route_count": len(routes),
            }
        return out

    def validate(
        self,
        *,
        service_name: str,
        method: str,
        path: str,
        query_string: str = "",
        body_preview: str = "",
        content_type: str = "",
        headers: Optional[Dict[str, str]] = None,
    ) -> Optional[SchemaValidationResult]:
        svc = service_name or "default"
        routes = self._compiled.get(svc)
        mode = self._modes.get(svc, "off")
        if not routes or mode == "off":
            return None

        clean_path = (path or "/").split("?")[0]
        if len(clean_path) > 1 and clean_path.endswith("/"):
            clean_path = clean_path.rstrip("/")
        m_upper = (method or "GET").upper()
        spec = self._specs[svc]

        matched_route: Optional[_CompiledRoute] = None
        matched_groups: Tuple[str, ...] = ()
        for r in routes:
            m = r.regex.match(clean_path)
            if m:
                matched_route = r
                matched_groups = tuple(m.groups())
                break

        if matched_route is None:
            v = SchemaViolation(
                violation_type="undocumented_endpoint",
                field="path",
                message=f"Undocumented shadow endpoint: {m_upper} {clean_path}",
                severity="high",
                route_template="",
            )
            return SchemaValidationResult(
                service_name=svc,
                mode=mode,
                valid=False,
                matched_template="",
                violations=(v,),
                risk_score=0.82,
            )

        op = matched_route.methods.get(m_upper)
        if op is None:
            allowed = sorted(matched_route.methods.keys())
            v = SchemaViolation(
                violation_type="disallowed_method",
                field="method",
                message=f"Method {m_upper} not allowed on {matched_route.template} (allowed: {', '.join(allowed)})",
                severity="high",
                route_template=matched_route.template,
            )
            return SchemaValidationResult(
                service_name=svc,
                mode=mode,
                valid=False,
                matched_template=matched_route.template,
                violations=(v,),
                risk_score=0.84,
            )

        violations: List[SchemaViolation] = []
        path_param_map = dict(zip(matched_route.param_names, matched_groups))
        qs_map = parse_qs(query_string or "", keep_blank_values=True) if query_string else {}
        hdr_map = {k.lower(): v for k, v in (headers or {}).items()}

        # Validate path, query, and header parameters
        for raw_p in op.get("_merged_parameters", []):
            param = _resolve_ref(spec, raw_p)
            loc = str(param.get("in") or "").lower()
            pname = str(param.get("name") or "")
            if not pname:
                continue
            p_schema = param.get("schema") if isinstance(param.get("schema"), dict) else {}
            is_req = bool(param.get("required", loc == "path"))

            if loc == "path":
                pval = path_param_map.get(pname)
                if pval is not None:
                    vhit = _validate_scalar_string(pval, p_schema, spec, "path", pname, matched_route.template)
                    if vhit:
                        violations.append(vhit)
            elif loc == "query":
                vals = qs_map.get(pname)
                if not vals:
                    if is_req:
                        violations.append(
                            SchemaViolation("missing_required", f"query.{pname}", f"Missing required query parameter '{pname}'", "medium", matched_route.template)
                        )
                else:
                    for v_str in vals[:5]:
                        vhit = _validate_scalar_string(v_str, p_schema, spec, "query", pname, matched_route.template)
                        if vhit:
                            violations.append(vhit)
            elif loc == "header":
                hval = hdr_map.get(pname.lower())
                if hval is None:
                    if is_req and hdr_map:
                        violations.append(
                            SchemaViolation("missing_required", f"header.{pname}", f"Missing required header '{pname}'", "medium", matched_route.template)
                        )
                else:
                    vhit = _validate_scalar_string(hval, p_schema, spec, "header", pname, matched_route.template)
                    if vhit:
                        violations.append(vhit)

        # Validate JSON requestBody when declared
        req_body = _resolve_ref(spec, op.get("requestBody"))
        if req_body:
            content = req_body.get("content") if isinstance(req_body.get("content"), dict) else {}
            json_media = content.get("application/json")
            if isinstance(json_media, dict) and isinstance(json_media.get("schema"), dict):
                stripped_body = (body_preview or "").strip()
                if not stripped_body:
                    if req_body.get("required"):
                        violations.append(
                            SchemaViolation("missing_required", "body", "Required JSON request body is empty", "medium", matched_route.template)
                        )
                else:
                    ct_low = (content_type or "").lower()
                    if not ct_low or "json" in ct_low:
                        try:
                            parsed_body = json.loads(stripped_body)
                            _validate_json_node(
                                parsed_body,
                                json_media["schema"],
                                spec,
                                "body",
                                matched_route.template,
                                violations,
                            )
                        except json.JSONDecodeError:
                            # Only flag malformed JSON if body is small enough not to be a truncated preview
                            if len(stripped_body) < 120000:
                                violations.append(
                                    SchemaViolation("invalid_body_type", "body", "Malformed JSON request body", "medium", matched_route.template)
                                )

        if not violations:
            return SchemaValidationResult(
                service_name=svc,
                mode=mode,
                valid=True,
                matched_template=matched_route.template,
                violations=(),
                risk_score=0.0,
            )

        sev_scores = {"low": 0.45, "medium": 0.72, "high": 0.88, "critical": 0.96}
        risk = max(sev_scores.get(v.severity, 0.7) for v in violations)
        return SchemaValidationResult(
            service_name=svc,
            mode=mode,
            valid=False,
            matched_template=matched_route.template,
            violations=tuple(violations),
            risk_score=risk,
        )
