from __future__ import annotations

import hashlib
import json
import os
import pathlib
import re
import subprocess
from typing import Any

SKIP_DIRS = {
    ".git",
    ".gradle",
    ".idea",
    "build",
    "target",
    "out",
    "dist",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "vendor",
    "generated",
}

AUDITABLE_EXTS = {
    ".kt",
    ".java",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".jsx",
    ".go",
    ".cs",
    ".rb",
    ".php",
    ".sql",
}

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
REDACT_GUARD_RE = re.compile(r"(?i)\b(?:redact|mask|obfuscate|anonymize|pseudonymize|tokenize|sha256|hmac|hash(?:Email|Phone|Pii|Ssn)?|sanitize(?:Log|Pii|Body)?)\s*\(")
LOG_SINK_RE = re.compile(r"(?i)(?:\b(?:logger|log|logging|console|slog|zap|pino|winston|bunyan|_logger)\s*\.\s*(?:info|debug|warn|warning|error|trace|log|fatal|printf|println|logInformation|logError|logWarning)\s*\(|\b(?:print|println|fmt\.Printf|fmt\.Println|System\.out\.println)\s*\()")
PII_FIELD_RE = re.compile(r"(?i)\b(?:email|phone(?:Number)?|mobile|ssn|socialSecurity|dob|dateOfBirth|birthDate|nationalId|passport(?:Number)?|diagnosis|icd10|mrn|medicalRecord|creditCard|cardNumber|card_number|pan|cvv|cvc|iban|routingNumber|bankAccount|password|passwd|secret(?:Key)?|accessToken|refreshToken|authToken|sessionToken|cookie|authorization|bearer)\b")
RAW_BODY_RE = re.compile(r"(?i)\b(?:req\.body|request\.body|req\.headers|request\.headers|request\.getHeaders|request\.cookies|req\.cookies|ctx\.Request\.Header|requestBody|rawPayload|authorizationHeader)\b")
ENTITY_DUMP_RE = re.compile(r"(?i)(?:JSON\.stringify|writeValueAsString|toJson|json\.dumps)\s*\(\s*(?:user|patient|customer|cardholder|payment|account|profile|claim|member|req|request)\b")
OTEL_SINK_RE = re.compile(r"(?i)(?:\.setAttribute\s*\(|\.set_attribute\s*\(|\.addEvent\s*\(|\.setTag\s*\(|baggage\.set\s*\(|MDC\.put\s*\()")
SENTRY_PII_RE = re.compile(r"(?i)(?:sendDefaultPii\s*:\s*true|send_default_pii\s*=\s*True|Sentry\.setUser\s*\(|sentry_sdk\.set_user\s*\(|setExtra\s*\(\s*[\"'](?:req|body|user|patient|headers)[\"'])")
METRIC_TAG_RE = re.compile(r"(?i)(?:counter|histogram|gauge|meter|metrics)\.[A-Za-z0-9_]+\s*\([^)]*\b(?:email|phone|ssn|user_?id|patient_?id|ip_?addr|card_?number)\b")
LOMBOK_DATA_RE = re.compile(r"@(?:Data|ToString)\b")
KOTLIN_DATA_CLASS_RE = re.compile(r"\bdata\s+class\s+([A-Za-z_][A-Za-z0-9_]*)")
SENSITIVE_DTO_FIELD_RE = re.compile(r"(?i)\b(?:password|passwordHash|ssn|cvv|cvc|cardNumber|card_number|secretKey|privateKey|mfaSecret|refreshToken|nationalId|diagnosis|dateOfBirth)\b")
JSON_IGNORE_GUARD_RE = re.compile(r'(?i)(?:@JsonIgnore|WRITE_ONLY|json:"-"|exclude\s*=\s*True|@Transient|@ToString\.Exclude)')
SELECT_STAR_PII_RE = re.compile(r"(?i)\bSELECT\s+\*\s+FROM\s+[`\"\[]?(?:users|patients|customers|payments|cards|accounts|medical_records|billing_profiles)\b")
ERR_HTTP_ECHO_RE = re.compile(r"(?i)(?:res\.status\s*\(\s*5\d\d\s*\)|ResponseEntity\.internalServerError|jsonify\s*\(|http\.Error\s*\().*(?:err\.stack|error\.stack|traceback\.format_exc|ex\.getMessage|e\.getMessage|stackTrace)")
PLAINTEXT_EXPORT_RE = re.compile(r"(?i)(?:csv\.writer|DictWriter|to_csv\s*\(|writeFileSync\s*\(|Files\.writeString\s*\(|os\.WriteFile\s*\()")
URL_QUERY_PII_RE = re.compile(r"(?i)[?&](?:ssn|email|password|passwd|token|api_key|apikey|card|card_number|cvv|dob|phone|secret)=")
PUBLIC_CACHE_RE = re.compile(r"(?i)Cache-Control[\"']?\s*[:=,]\s*[\"'][^\"']*\bpublic\b")
PII_ROUTE_HINT_RE = re.compile(r"(?i)(?:/users|/patients|/profile|/account|/billing|/payment|/claims|/records)")
SSN_LIT_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
IBAN_LIT_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,28}\b")
PAN_LIT_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{10,}")
TOKEN_RE = re.compile(r"(?i)\b(?:sk_live_|rk_live_|sb_secret_|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk-proj-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,})[A-Za-z0-9_-]*\b")
PRIV_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
KV_SECRET_RE = re.compile(r"(?i)(\b(?:api[_-]?key|secret[_-]?key|access[_-]?key|password|token)\b\s*[:=]\s*['\"])([^'\"\r\n]{6,})(['\"])")


def is_valid_luhn_pan(candidate: str) -> bool:
    digits = "".join(ch for ch in candidate if ch.isdigit())
    if not (13 <= len(digits) <= 19):
        return False
    p2 = int(digits[:2])
    p4 = int(digits[:4])
    valid_prefix = (
        digits.startswith("4")
        or (51 <= p2 <= 55)
        or (2221 <= p4 <= 2720)
        or digits.startswith("34")
        or digits.startswith("37")
        or digits.startswith("6011")
        or digits.startswith("65")
        or digits.startswith("62")
    )
    if not valid_prefix:
        return False
    total = 0
    dbl = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if dbl:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        dbl = not dbl
    return total % 10 == 0


def redact_sensitive(text: str) -> str:
    if not text:
        return text
    out = JWT_RE.sub("[REDACTED_JWT]", text)
    out = TOKEN_RE.sub("[REDACTED_TOKEN]", out)
    out = PRIV_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    out = KV_SECRET_RE.sub(lambda m: m.group(0) if m.group(2).startswith("[REDACTED") else f"{m.group(1)}[REDACTED_SECRET]{m.group(3)}", out)
    out = SSN_LIT_RE.sub("[REDACTED_SSN]", out)
    out = IBAN_LIT_RE.sub("[REDACTED_IBAN]", out)
    out = PAN_LIT_RE.sub(lambda m: "[REDACTED_PAN]" if is_valid_luhn_pan(m.group(0)) else m.group(0), out)
    return out


def fingerprint(rule_id: str, rel_path: str, sanitized_evidence: str) -> str:
    norm = re.sub(r"\s+", " ", sanitized_evidence.strip())[:180]
    digest = hashlib.sha256(f"{rule_id}|{rel_path.replace(chr(92), '/')}|{norm}".encode("utf-8")).hexdigest()[:16].upper()
    return f"PW-{digest}"


def is_auditable_file(rel_path: str) -> bool:
    low = rel_path.lower().replace("\\", "/")
    if low.endswith(".piiweir.yml") or low.endswith(".piiweir-baseline.json"):
        return False
    return pathlib.Path(low).suffix in AUDITABLE_EXTS


def load_baseline(root: pathlib.Path) -> set[str]:
    bf = root / ".piiweir-baseline.json"
    if not bf.is_file():
        return set()
    try:
        data = json.loads(bf.read_text(encoding="utf-8"))
        return {str(x).strip() for x in data.get("findingIds", []) if str(x).strip()}
    except Exception:
        return set()


def run_git(root: pathlib.Path, args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), "-c", "core.quotepath=false", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        return proc.returncode, proc.stdout
    except Exception:
        return -1, ""


def resolve_base_ref(root: pathlib.Path, requested: str) -> str | None:
    candidates: list[str] = []
    if requested.strip():
        candidates.append(requested.strip())
    gh_base = os.environ.get("GITHUB_BASE_REF", "").strip()
    if gh_base:
        candidates.extend([f"origin/{gh_base}", gh_base])
    candidates.extend(["origin/main", "main", "origin/master", "master", "HEAD~1"])
    for ref in candidates:
        if ref.startswith("-"):
            continue
        rc, _ = run_git(root, ["rev-parse", "--verify", "--quiet", ref])
        if rc == 0:
            return ref
    return None


def parse_unified_diff(raw: str) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    cur_file: str | None = None
    cur_line = 0
    for line in raw.splitlines():
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
        elif line.startswith("+++ "):
            cand = line[4:].strip()
            if cand != "/dev/null":
                cur_file = cand[2:] if cand.startswith("b/") else cand
        elif line.startswith("@@ "):
            m = HUNK_RE.match(line)
            if m:
                cur_line = int(m.group(1))
        elif line.startswith("+") and not line.startswith("+++"):
            if cur_file:
                ln = cur_line if cur_line > 0 else 1
                out.setdefault(cur_file, []).append((ln, line[1:]))
                cur_line = ln + 1
        elif line.startswith(" "):
            if cur_line > 0:
                cur_line += 1
    return out


def collect_workspace_lines(target: pathlib.Path, root: pathlib.Path) -> dict[str, list[tuple[int, str]]]:
    out: dict[str, list[tuple[int, str]]] = {}
    if target.is_file():
        rel = str(target.relative_to(root) if target.is_relative_to(root) else target.name).replace("\\", "/")
        if is_auditable_file(rel):
            out[rel] = [(i + 1, l) for i, l in enumerate(target.read_text(encoding="utf-8", errors="ignore").splitlines())]
        return out
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = pathlib.Path(dirpath) / fn
            try:
                rel = str(fp.relative_to(root)).replace("\\", "/")
            except ValueError:
                rel = str(fp).replace("\\", "/")
            if not is_auditable_file(rel) or fp.stat().st_size > 512 * 1024:
                continue
            out[rel] = [(i + 1, l) for i, l in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines())]
    return out


def collect_diff_lines(root: pathlib.Path, base_ref: str) -> dict[str, list[tuple[int, str]]]:
    rc, is_repo = run_git(root, ["rev-parse", "--is-inside-work-tree"])
    if rc != 0 or is_repo.strip() != "true":
        return collect_workspace_lines(root, root)
    resolved = resolve_base_ref(root, base_ref)
    if resolved:
        rc_mb, mb = run_git(root, ["merge-base", resolved, "HEAD"])
        base_oid = mb.strip() if rc_mb == 0 and mb.strip() else resolved
        rc_d, diff_out = run_git(root, ["diff", "-U0", "--no-color", f"{base_oid}...HEAD"])
        if rc_d == 0 and diff_out.strip():
            return {k: v for k, v in parse_unified_diff(diff_out).items() if is_auditable_file(k)}
    rc_w, work_out = run_git(root, ["diff", "-U0", "--no-color", "HEAD"])
    if rc_w == 0 and work_out.strip():
        return {k: v for k, v in parse_unified_diff(work_out).items() if is_auditable_file(k)}
    return {}


def classify_standards(text: str) -> list[str]:
    low = text.lower()
    if any(k in low for k in ("card", "cvv", "cvc", "pan", "iban", "payment")):
        return ["PCI-DSS", "SOC2"]
    if any(k in low for k in ("patient", "diagnosis", "mrn", "icd10", "medical", "ssn")):
        return ["HIPAA", "SOC2"]
    if any(k in low for k in ("password", "token", "secret", "authorization", "cookie")):
        return ["SOC2", "PCI-DSS"]
    return ["GDPR", "SOC2"]


def audit_lines(file_map: dict[str, list[tuple[int, str]]], baseline: set[str]) -> tuple[list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    folded = 0

    for rel_path, lines in sorted(file_map.items()):
        full_text = "\n".join(l for _, l in lines)
        has_custom_tostring = "override fun toString(" in full_text or "String toString(" in full_text
        has_tostring_exclude = "@ToString.Exclude" in full_text
        has_pii_route = bool(PII_ROUTE_HINT_RE.search(full_text))

        for idx, (ln, raw) in enumerate(lines):
            st = raw.strip()
            if not st:
                continue
            is_redacted = bool(REDACT_GUARD_RE.search(raw))

            def add(rule_id: str, sev: str, stds: list[str], sink: str, title: str, msg: str, fix: str) -> None:
                nonlocal folded
                clean_ev = redact_sensitive(st)[:200]
                fid = fingerprint(rule_id, rel_path, clean_ev)
                if fid in baseline:
                    folded += 1
                    return
                findings.append(
                    {
                        "id": fid,
                        "ruleId": rule_id,
                        "severity": sev,
                        "standards": stds,
                        "sink": sink,
                        "title": title,
                        "message": msg,
                        "filePath": rel_path,
                        "line": ln,
                        "evidence": clean_ev,
                        "fix": redact_sensitive(fix),
                    }
                )

            if LOG_SINK_RE.search(raw) and not is_redacted:
                if RAW_BODY_RE.search(raw):
                    add("PW-LOG-RAW-BODY", "CRITICAL", ["PCI-DSS", "GDPR", "SOC2"], "Log", "Raw HTTP request body or headers logged verbatim", "Logging raw request payloads or Authorization headers writes plaintext PII and tokens into log aggregators.", 'logger.info("request_id={} status={}", reqId, status)')
                elif ENTITY_DUMP_RE.search(raw):
                    add("PW-LOG-ENTITY-DUMP", "HIGH", ["GDPR", "HIPAA", "SOC2"], "Log", "Full regulated domain object serialized into log", "Dumping entire User/Patient/Payment objects bypasses field-level redaction.", 'logger.info("processed entity_id={}", user.id)')
                elif PII_FIELD_RE.search(raw):
                    add("PW-LOG-PII-FIELD", "CRITICAL", classify_standards(raw), "Log", "Unredacted PII/PHI/PCI field written to log sink", "Sensitive field written directly to logs without masking or hashing.", 'logger.info("subject_hash={}", sha256(email)[:12])')

            if OTEL_SINK_RE.search(raw) and not is_redacted and (PII_FIELD_RE.search(raw) or RAW_BODY_RE.search(raw)):
                add("PW-OTEL-PII-ATTR", "CRITICAL", classify_standards(raw), "OTel Span", "Unredacted PII/PHI attached to OpenTelemetry span or MDC", "Span attributes propagate across distributed traces and APM SaaS backends.", 'span.setAttribute("enduser.pseudo_id", sha256(userId)[:16])')

            if SENTRY_PII_RE.search(raw) and not is_redacted:
                add("PW-SENTRY-USER-LEAK", "HIGH", ["GDPR", "HIPAA", "SOC2"], "Sentry", "Error tracker transmits unredacted user PII or request payloads", "sendDefaultPii=true or raw user context sends regulated data to error-tracking SaaS.", "Sentry.init({ dsn, sendDefaultPii: false, beforeSend: scrubPii })")

            if METRIC_TAG_RE.search(raw) and not is_redacted:
                add("PW-METRIC-HIGH-CARD-PII", "HIGH", ["GDPR", "SOC2"], "Metrics", "Personal identifier placed in metric tag/label", "Embedding PII in metric labels leaks personal data and explodes cardinality.", 'metrics.increment("checkout.ok", {"tier": plan_tier})')

            if (LOMBOK_DATA_RE.search(raw) and not has_tostring_exclude) or (KOTLIN_DATA_CLASS_RE.search(raw) and not has_custom_tostring):
                window = "\n".join(lines[k][1] for k in range(idx, min(len(lines), idx + 18)))
                if SENSITIVE_DTO_FIELD_RE.search(window):
                    add("PW-DTO-LOMBOK-TOSTRING", "HIGH", ["PCI-DSS", "HIPAA", "SOC2"], "toString()", "Auto-generated toString() on sensitive DTO exposes regulated fields", "Lombok @Data/@ToString or Kotlin data class auto-generates toString() containing every sensitive property.", 'override fun toString() = "AccountDto(id=$id, redacted=true)"')

            is_field_decl = (st.startswith("val ") or st.startswith("var ") or st.startswith("private ") or st.startswith("public ") or 'json:"' in st) and not LOG_SINK_RE.search(raw) and "(" not in st
            if is_field_decl and SENSITIVE_DTO_FIELD_RE.search(raw):
                prev_win = "\n".join(lines[k][1] for k in range(max(0, idx - 2), idx + 1))
                if not JSON_IGNORE_GUARD_RE.search(prev_win):
                    add("PW-DTO-JSON-EXPOSURE", "CRITICAL", ["PCI-DSS", "SOC2", "GDPR"], "JSON DTO", "Sensitive model field missing @JsonIgnore / json:\"-\" guard", "Sensitive fields serialize automatically into JSON API responses unless excluded.", f"@JsonIgnore {st}")

            if SELECT_STAR_PII_RE.search(raw):
                add("PW-DTO-SELECT-STAR-USER", "MEDIUM", ["GDPR", "HIPAA"], "SQL", "SELECT * on regulated table violates data minimization", "Selecting all columns from users/patients/payments exposes sensitive fields.", "SELECT id, display_name, plan_tier FROM users WHERE id = ?")

            if ERR_HTTP_ECHO_RE.search(raw) and not is_redacted:
                add("PW-ERR-STACK-ECHO", "HIGH", ["SOC2", "GDPR"], "HTTP 5xx", "Raw exception stack trace echoed in HTTP response", "Echoing err.stack/traceback in HTTP responses leaks PII bindings and internal paths.", 'res.status(500).json({ error: "Internal error", correlationId })')

            if PLAINTEXT_EXPORT_RE.search(raw) and not is_redacted:
                exp_win = "\n".join(lines[k][1] for k in range(max(0, idx - 3), min(len(lines), idx + 5)))
                if PII_FIELD_RE.search(exp_win) or "patient" in exp_win.lower() or "cardholder" in exp_win.lower():
                    add("PW-EXPORT-PLAINTEXT-PII", "CRITICAL", ["HIPAA", "GDPR", "PCI-DSS"], "File Export", "Regulated PII/PHI exported to plaintext CSV/file", "Persisting unmasked patient or cardholder fields to plaintext disk violates encryption controls.", "Encrypt exported archive with AES-256-GCM and mask regulated columns")

            if URL_QUERY_PII_RE.search(raw):
                add("PW-URL-QUERY-PII", "CRITICAL", ["PCI-DSS", "GDPR", "SOC2"], "URL Query", "Sensitive PII or credential passed in URL query string", "URL query parameters are stored in CDN, proxy, and browser logs.", "Move sensitive identifiers into an encrypted HTTPS POST body or Authorization header")

            if PUBLIC_CACHE_RE.search(raw) and (has_pii_route or PII_FIELD_RE.search(full_text)):
                add("PW-CACHE-PII-RESPONSE", "MEDIUM", ["GDPR", "HIPAA"], "HTTP Cache", "Cache-Control: public set on regulated user/patient route", "Public caching of PII-bearing responses risks cross-tenant disclosure.", "Cache-Control: private, no-store, max-age=0")

            for pm in PAN_LIT_RE.finditer(raw):
                if is_valid_luhn_pan(pm.group(0)):
                    add("PW-LIT-LUHN-PAN", "CRITICAL", ["PCI-DSS", "SOC2"], "Literal", "Luhn-valid payment card PAN hardcoded in source", "Hardcoding Luhn-valid card numbers violates PCI-DSS Req. 3.4.", "Use tokenized payment processor vault references instead of raw PANs")
                    break

            if SSN_LIT_RE.search(raw) or IBAN_LIT_RE.search(raw):
                add("PW-LIT-SSN-TAXID", "CRITICAL", ["HIPAA", "GDPR", "SOC2"], "Literal", "Hardcoded SSN or IBAN identifier committed in source", "Live-format national IDs or bank IBANs must never enter Git history.", "Replace with clearly synthetic non-routable placeholder IDs")

            if JWT_RE.search(raw) or TOKEN_RE.search(raw) or PRIV_KEY_RE.search(raw):
                add("PW-LIT-AUTH-CRED", "CRITICAL", ["SOC2", "PCI-DSS"], "Credential", "Hardcoded live token, JWT, or private key detected", "Embedded production credentials expose regulated datastores.", "Rotate credential immediately and inject via secret manager")

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    findings.sort(key=lambda f: (-sev_rank.get(f["severity"], 0), f["filePath"], f["line"]))
    return findings, folded


def build_compliance_matrix(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    refs = {
        "GDPR": "Art. 32 Security & Art. 5(1)(c) Minimization",
        "HIPAA": "§164.312 Technical Safeguards & §164.514 PHI",
        "PCI-DSS": "v4.0 Req. 3.4 / 3.5 / 4.2 Cardholder Protection",
        "SOC2": "CC6.1 Logical Access & CC7.2 Monitoring",
    }
    rows: list[dict[str, Any]] = []
    for std, ref in refs.items():
        matched = [f for f in findings if std in f["standards"]]
        crit = sum(1 for f in matched if f["severity"] == "CRITICAL")
        high = sum(1 for f in matched if f["severity"] == "HIGH")
        status = "FAIL" if crit > 0 else ("REVIEW" if matched else "PASS")
        rules = ", ".join(sorted({f["ruleId"] for f in matched})[:5]) or "All checks passed"
        rows.append({"standard": std, "controlRef": ref, "status": status, "critical": crit, "high": high, "total": len(matched), "rules": rules})
    return rows


def build_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        rules_map.setdefault(
            f["ruleId"],
            {"id": f["ruleId"], "shortDescription": {"text": f["title"]}, "help": {"text": f["fix"]}},
        )
        level = "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        results.append(
            {
                "ruleId": f["ruleId"],
                "level": level,
                "message": {"text": redact_sensitive(f"[{'/'.join(f['standards'])}] {f['title']}: {f['message']} | Safe Fix: {f['fix']}")},
                "partialFingerprints": {"piiweirId": f["id"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["filePath"]},
                            "region": {"startLine": max(1, int(f["line"]))},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "PiiWeir Compliance Gate",
                        "informationUri": "https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp",
                        "version": "1.0.0",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def render_summary(verdict: str, files_scanned: int, findings: list[dict[str, Any]], matrix: list[dict[str, Any]], folded: int) -> str:
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    at_risk = sum(1 for r in matrix if r["total"] > 0)
    lines = [
        f"## PiiWeir PII, HIPAA & PCI Compliance Gate — `{verdict}`",
        "",
        f"- **Files Audited**: {files_scanned} | **Active Leaks**: {len(findings)} (CRITICAL={crit}, HIGH={high}) | **Standards at Risk**: {at_risk}/4 | **Baseline Folded**: {folded}",
        "",
        "### Regulatory Compliance Control Matrix",
        "| Standard | Control Reference | Status | Critical | High | Triggered Rules |",
        "| :--- | :--- | :--- | ---: | ---: | :--- |",
    ]
    for r in matrix:
        lines.append(f"| **{r['standard']}** | {r['controlRef']} | `{r['status']}` | {r['critical']} | {r['high']} | {r['rules']} |")
    lines.append("")
    if not findings:
        lines.append("All checked source diffs passed GDPR, HIPAA, PCI-DSS, and SOC 2 data-flow checks with zero leaks.")
    else:
        lines.append("### Sanitized Findings (All PANs, SSNs & Tokens Auto-Redacted)")
        lines.append("| Severity | Standards | Sink | Rule | Location | Finding |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in findings[:25]:
            lines.append(f"| `{f['severity']}` | {'/'.join(f['standards'])} | {f['sink']} | `{f['ruleId']}` | `{f['filePath']}:{f['line']}` | {f['title']} |")
    lines.extend(
        [
            "",
            "<details><summary>Block PII/HIPAA/PCI leaks locally before commit & in Claude Code / Cursor MCP</summary>",
            "",
            "Install [PiiWeir for JetBrains IDEs (#37461)](https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp) for real-time Commit Dialog blocking, HTML audit evidence exports, and a bundled zero-port `stdio` MCP server.",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_output(name: str, value: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def main() -> int:
    mode = os.environ.get("PW_MODE", "diff").strip().lower()
    path_arg = os.environ.get("PW_PATH", ".").strip() or "."
    base_ref = os.environ.get("PW_BASE_REF", "").strip()
    sarif_file = os.environ.get("PW_SARIF_FILE", "piiweir.sarif.json").strip() or "piiweir.sarif.json"
    fail_on_critical = os.environ.get("PW_FAIL_ON_CRITICAL", "true").strip().lower() == "true"
    write_summary = os.environ.get("PW_WRITE_SUMMARY", "true").strip().lower() == "true"

    root = pathlib.Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target = (root / path_arg).resolve() if not pathlib.Path(path_arg).is_absolute() else pathlib.Path(path_arg).resolve()
    baseline = load_baseline(root)

    if mode == "workspace":
        file_map = collect_workspace_lines(target, root)
    else:
        file_map = collect_diff_lines(root, base_ref)
        if path_arg not in (".", "./"):
            norm_prefix = path_arg.replace("\\", "/").strip("./")
            file_map = {k: v for k, v in file_map.items() if k == norm_prefix or k.startswith(norm_prefix + "/")}

    findings, folded = audit_lines(file_map, baseline)
    matrix = build_compliance_matrix(findings)
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    at_risk = sum(1 for r in matrix if r["total"] > 0)
    verdict = "BLOCK" if crit > 0 else ("WARN" if findings else "PASS")

    sarif_path = pathlib.Path(sarif_file)
    sarif_path.parent.mkdir(parents=True, exist_ok=True)
    sarif_path.write_text(json.dumps(build_sarif(findings), indent=2) + "\n", encoding="utf-8")

    summary_md = render_summary(verdict, len(file_map), findings, matrix, folded)
    if write_summary:
        gh_sum = os.environ.get("GITHUB_STEP_SUMMARY")
        if gh_sum:
            with open(gh_sum, "a", encoding="utf-8") as fh:
                fh.write(summary_md)

    write_output("verdict", verdict)
    write_output("findings-count", str(len(findings)))
    write_output("critical-count", str(crit))
    write_output("standards-at-risk", str(at_risk))
    write_output("sarif-file", str(sarif_path))

    print(f"PIIWEIR_VERDICT={verdict} FILES={len(file_map)} FINDINGS={len(findings)} CRITICAL={crit} STANDARDS_AT_RISK={at_risk} FOLDED={folded} SARIF={sarif_path}")
    if fail_on_critical and crit > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
