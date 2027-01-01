"""Offline, redacted HTTP response header inspection."""
from __future__ import annotations
import argparse
from collections import Counter
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import stat
import sys

from . import __version__

MAX_BYTES = 512 * 1024
MAX_LINE_BYTES = 16 * 1024
MAX_LINES = 2000
MAX_HEADERS = 1000
TOKEN = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
STATUS = re.compile(rb"^HTTP/(?:1\.[01]|[23](?:\.0)?)[ \t]+[1-5][0-9]{2}(?:[ \t]+[^\x00-\x08\x0a-\x1f\x7f]*)?$")
KNOWN = {
    "strict-transport-security": "Strict-Transport-Security",
    "content-security-policy": "Content-Security-Policy",
    "content-security-policy-report-only": "Content-Security-Policy-Report-Only",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-embedder-policy": "Cross-Origin-Embedder-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
    "set-cookie": "Set-Cookie",
}
REPEATABLE = {"content-security-policy", "content-security-policy-report-only", "referrer-policy", "set-cookie"}
REFERRER_POLICIES = {"no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url"}


class InputError(Exception):
    """Generic safe input/limit diagnostic."""


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def read_input(path: str) -> bytes:
    try:
        if path == "-":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
        else:
            if path.startswith(("//", "\\\\")):
                raise InputError("Network-style input paths are not supported")
            file = Path(path)
            info = file.lstat()
            if is_link(info) or not stat.S_ISREG(info.st_mode):
                raise InputError("Input must be a regular local file, not a link or special device")
            if os.name == "posix" and hasattr(os, "O_NOFOLLOW"):
                fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0))
                try:
                    if not stat.S_ISREG(os.fstat(fd).st_mode):
                        raise InputError("Input changed during opening")
                    with os.fdopen(fd, "rb", closefd=False) as stream:
                        data = stream.read(MAX_BYTES + 1)
                finally:
                    os.close(fd)
            else:
                with open(file, "rb") as stream:
                    if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                        raise InputError("Input changed during opening")
                    data = stream.read(MAX_BYTES + 1)
    except OSError:
        raise InputError("Could not read local input") from None
    if len(data) > MAX_BYTES:
        raise InputError("Input exceeds 512 KiB limit")
    return data


def field_controls(value: bytes) -> bool:
    return any(byte < 32 and byte != 9 or byte == 127 for byte in value)


@dataclass
class Parsed:
    counts: Counter = field(default_factory=Counter)
    values: dict[str, list[str]] = field(default_factory=dict)
    invalid: list[dict] = field(default_factory=list)
    status_present: bool = False
    valid_headers: int = 0

    def issue(self, line: int, reason: str) -> None:
        self.invalid.append({"line": line, "reason": reason})


def parse_headers(data: bytes) -> Parsed:
    if len(data) > MAX_BYTES:
        raise InputError("Input exceeds 512 KiB limit")
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()  # final newline is not an additional line
    if len(lines) > MAX_LINES:
        raise InputError("Input exceeds line count limit")
    result = Parsed()
    closed = False
    any_header_attempt = False
    for number, original in enumerate(lines, 1):
        if len(original) > MAX_LINE_BYTES:
            raise InputError("Header line exceeds 16 KiB limit")
        has_lf = number < len(lines) or data.endswith(b"\n")
        line = original[:-1] if has_lf and original.endswith(b"\r") else original
        if closed:
            if line.strip(b" \t"):
                result.issue(number, "unexpected_content_after_header_block")
            continue
        if line == b"":
            closed = True
            continue
        if number == 1 and line.startswith(b"HTTP/"):
            if STATUS.fullmatch(line):
                result.status_present = True
            else:
                result.issue(number, "invalid_status_line")
            continue
        any_header_attempt = True
        if line.startswith((b" ", b"\t")):
            result.issue(number, "obsolete_fold_or_leading_whitespace")
            continue
        if b":" not in line:
            result.issue(number, "missing_colon")
            continue
        raw_name, raw_value = line.split(b":", 1)
        if not TOKEN.fullmatch(raw_name):
            result.issue(number, "invalid_field_name")
            continue
        if field_controls(raw_value):
            result.issue(number, "invalid_field_value_control")
            continue
        result.valid_headers += 1
        if result.valid_headers > MAX_HEADERS:
            raise InputError("Input exceeds header count limit")
        name = raw_name.decode("ascii").lower()
        result.counts[name] += 1
        # Never retain arbitrary values such as Authorization, Cookie, or
        # Set-Cookie; retain only fields needed for fixed local classifications.
        if name in KNOWN and name != "set-cookie":
            result.values.setdefault(name, []).append(raw_value.strip(b" \t").decode("latin-1"))
    if not any_header_attempt and not result.status_present and not result.invalid:
        result.issue(1, "empty_header_input")
    return result


def check_hsts(values: list[str], scheme: str) -> tuple[str, str]:
    if not values:
        if scheme == "https":
            return "missing", "not_observed_on_supplied_https_response"
        return "context_dependent", "not_observed_https_context_required"
    if len(values) != 1:
        return "review", "multiple_hsts_fields"
    ages = []
    for directive in values[0].split(";"):
        key, sep, value = directive.strip().partition("=")
        if key.strip().lower() == "max-age":
            age = value.strip()
            if len(age) >= 2 and age.startswith('"') and age.endswith('"'):
                age = age[1:-1]
            if not sep or not re.fullmatch(r"[0-9]+", age) or len(age) > 20:
                return "review", "max_age_not_recognized"
            ages.append(age)
    if len(ages) != 1:
        return "review", "max_age_missing_or_repeated"
    if int(ages[0]) == 0:
        return "review", "max_age_zero_observed"
    if scheme != "https":
        return "context_dependent", "positive_max_age_observed_https_context_required"
    return "present", "positive_max_age_observed_policy_not_fully_validated"


def csp_frame_ancestors(values: list[str]) -> bool:
    return any(bool(re.match(r"^frame-ancestors(?:[ \t]+|$)", directive.strip(), re.IGNORECASE | re.ASCII)) for value in values for directive in value.split(";"))


def nonempty(values: list[str]) -> bool:
    return bool(values) and all(value.strip() for value in values)


def single_value(values: list[str], accepted: set[str], missing_reason: str) -> tuple[str, str]:
    if not values:
        return "missing", missing_reason
    if len(values) != 1:
        return "review", "multiple_fields_require_review"
    if values[0].strip().lower() in accepted:
        return "present", "recognized_value_observed"
    return "review", "value_not_recognized"


def evaluate(parsed: Parsed, scheme: str) -> list[dict]:
    values = parsed.values
    output = []

    def add(key: str, verdict: tuple[str, str]):
        output.append({"header": KNOWN[key], "status": verdict[0], "reason": verdict[1], "occurrences": parsed.counts[key]})

    add("strict-transport-security", check_hsts(values.get("strict-transport-security", []), scheme))
    csp = values.get("content-security-policy", [])
    monitor = values.get("content-security-policy-report-only", [])
    if not csp:
        verdict = ("missing", "report_only_observed_not_enforcement" if monitor else "enforcing_policy_not_observed")
    elif not nonempty(csp):
        verdict = ("review", "empty_policy_field_observed")
    else:
        verdict = ("present", "policy_text_observed_directives_not_validated")
    add("content-security-policy", verdict)
    add("content-security-policy-report-only", ("context_dependent", "report_only_policy_observed_not_enforcement" if nonempty(monitor) else "report_only_not_observed_or_empty"))
    add("x-content-type-options", single_value(values.get("x-content-type-options", []), {"nosniff"}, "nosniff_header_not_observed"))
    xfo = values.get("x-frame-options", [])
    if not xfo and csp_frame_ancestors(csp):
        verdict = ("context_dependent", "csp_frame_ancestors_text_observed_effectiveness_not_validated")
    elif not xfo:
        verdict = ("context_dependent", "framing_policy_depends_on_response_context")
    else:
        verdict = single_value(xfo, {"deny", "sameorigin"}, "framing_header_not_observed")
    add("x-frame-options", verdict)
    ref = values.get("referrer-policy", [])
    if not ref:
        verdict = ("context_dependent", "not_observed_browser_defaults_and_context_apply")
    else:
        tokens = [token.strip().lower() for value in ref for token in value.split(",")]
        recognized = [token for token in tokens if token in REFERRER_POLICIES]
        if not recognized or not nonempty(ref):
            verdict = ("review", "no_recognized_policy_or_empty_field")
        elif recognized[-1] == "unsafe-url":
            verdict = ("context_dependent", "last_recognized_policy_allows_broad_referrer_sharing")
        else:
            verdict = ("present", "recognized_policy_observed_context_still_applies")
    add("referrer-policy", verdict)
    permissions = values.get("permissions-policy", [])
    add("permissions-policy", ("context_dependent", "policy_text_observed_features_not_validated" if nonempty(permissions) else "policy_not_observed_or_empty_context_dependent"))
    for key, accepted in (
        ("cross-origin-opener-policy", {"unsafe-none", "same-origin", "same-origin-allow-popups", "noopener-allow-popups"}),
        ("cross-origin-embedder-policy", {"unsafe-none", "require-corp", "credentialless"}),
        ("cross-origin-resource-policy", {"same-site", "same-origin", "cross-origin"}),
    ):
        fields = values.get(key, [])
        if not fields:
            verdict = ("context_dependent", "not_observed_resource_and_isolation_context_required")
        elif len(fields) > 1:
            verdict = ("review", "multiple_fields_require_review")
        elif fields[0].lower() in accepted:
            verdict = ("context_dependent", "recognized_value_observed_context_required")
        else:
            verdict = ("review", "value_not_recognized")
        add(key, verdict)
    return output


def make_report(parsed: Parsed, scheme: str) -> dict:
    known_duplicates = [{"header": KNOWN[name], "occurrences": parsed.counts[name], "reason": "repeatable_or_list_policy_context" if name in REPEATABLE else "repeated_field_review"} for name in KNOWN if parsed.counts[name] > 1]
    unknown_duplicates = sum(count > 1 for name, count in parsed.counts.items() if name not in KNOWN)
    checks = evaluate(parsed, scheme)
    return {"format": "headercheck/v1", "scheme_context": scheme, "status_line_present": parsed.status_present, "valid_headers": parsed.valid_headers, "invalid_lines": parsed.invalid, "unknown_header_occurrences": sum(count for name, count in parsed.counts.items() if name not in KNOWN), "set_cookie_occurrences": parsed.counts["set-cookie"], "duplicate_known_headers": known_duplicates, "duplicate_other_header_names": unknown_duplicates, "checks": checks}


def render(report: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, ensure_ascii=True, indent=2) + "\n"
    lines = ["Offline response header review (not a security audit)", f"Scheme context: {report['scheme_context']} | Valid fields: {report['valid_headers']} | Invalid lines: {len(report['invalid_lines'])}"]
    for item in report["checks"]:
        lines.append(f"{item['header']}: {item['status']} ({item['reason']}; fields={item['occurrences']})")
    for item in report["invalid_lines"]:
        lines.append(f"Line {item['line']}: {item['reason']}")
    for item in report["duplicate_known_headers"]:
        lines.append(f"Repeated {item['header']}: {item['occurrences']} ({item['reason']})")
    lines.append(f"Other field occurrences: {report['unknown_header_occurrences']} | Other repeated field names: {report['duplicate_other_header_names']} | Set-Cookie fields: {report['set_cookie_occurrences']} (values not inspected)")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect a saved HTTP response header block locally; no network requests.")
    parser.add_argument("input", help="Header-only local file, or - for stdin")
    parser.add_argument("--scheme", choices=("unknown", "https", "http"), default="unknown", help="Explicit response scheme context (default unknown)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on-review", action="store_true", help="Exit 1 for missing/review classifications or repeated non-list known fields")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        result = make_report(parse_headers(read_input(args.input)), args.scheme)
        sys.stdout.write(render(result, args.format))
        if result["invalid_lines"]:
            return 1
        if args.fail_on_review and (any(item["status"] in {"missing", "review"} for item in result["checks"]) or any(item["reason"] == "repeated_field_review" for item in result["duplicate_known_headers"])):
            return 1
        return 0
    except InputError as exc:
        print(f"headercheck: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeError):
        print("headercheck: local input or output error", file=sys.stderr)
        return 2
