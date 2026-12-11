#!/usr/bin/env python3
"""Universal Live Site Integrity, Security Header, Script Allowlist, TLS & DNS Drift Monitor.

Standard-library-only defensive monitoring script for static Hugo deployments
(Cloudflare Pages, Netlify, GitHub Pages, Vercel, S3/CloudFront). Designed to run
in GitHub Actions, locally, or from external cron/n8n with zero third-party
Python dependencies.

Checks performed:
  1. Core endpoint availability & optional anti-defacement marker (/, /sitemap.xml,
     /robots.txt, /.well-known/security.txt).
  2. Live edge HTTP security headers (HSTS, X-Content-Type-Options, X-Frame-Options,
     Content-Security-Policy, Referrer-Policy, Permissions-Policy).
  3. Rendered HTML <script> and <iframe> host allowlist + SRI checks to detect
     unauthorized script injection or defacement.
  4. Direct TLS certificate validity, SAN match, and expiration window.
  5. DNS-over-HTTPS (Google + Cloudflare automatic fallback) record snapshot &
     optional authoritative NS drift verification.
  6. Optional Certificate Transparency (crt.sh) recent issuance check (best-effort).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Set, Tuple


USER_AGENT = "HugoDevSecOps-IntegrityMonitor/1.0"
DEFAULT_TIMEOUT = 15

DEFAULT_SRI_REQUIRED_HOSTS = {
    "cdn.jsdelivr.net",
    "unpkg.com",
    "cdnjs.cloudflare.com",
}


@dataclass
class CheckResult:
    name: str
    status: str  # PASS, WARN, FAIL
    detail: str
    meta: Dict[str, object] = field(default_factory=dict)


class ScriptIframeParser(HTMLParser):
    """Extract title, external <script>, and <iframe> tags from HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.in_title = False
        self.title_parts: List[str] = []
        self.scripts: List[Dict[str, str]] = []
        self.iframes: List[Dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t == "script" and "src" in attr_map:
            self.scripts.append(
                {
                    "src": attr_map.get("src", "").strip(),
                    "integrity": attr_map.get("integrity", "").strip(),
                    "crossorigin": attr_map.get("crossorigin", "").strip(),
                }
            )
        elif t == "iframe":
            self.iframes.append({"src": attr_map.get("src", "").strip()})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self.in_title = False

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)

    @property
    def title(self) -> str:
        return "".join(self.title_parts).strip()


def http_fetch(
    url: str,
    timeout: int = DEFAULT_TIMEOUT,
    accept: str = "*/*",
) -> Tuple[int, str, Dict[str, str], bytes]:
    """Fetch a URL and return (status_code, final_url, lowercased_headers, body)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": accept,
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp.geturl(), headers, resp.read()
    except urllib.error.HTTPError as exc:
        headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = exc.read() if exc.fp else b""
        return exc.code, exc.geturl(), headers, body


def normalize_host(url_or_src: str, base_host: str) -> str:
    """Resolve a script/iframe src to its lowercase hostname (or base_host if relative)."""
    parsed = urllib.parse.urlparse(url_or_src)
    if not parsed.netloc:
        return base_host.lower()
    return (parsed.hostname or "").lower()


def check_core_endpoints(
    base_url: str,
    expected_marker: str,
    timeout: int,
) -> Tuple[List[CheckResult], Optional[Dict[str, str]], Optional[str]]:
    """Verify homepage, sitemap, robots.txt, and security.txt."""
    results: List[CheckResult] = []
    parsed_base = urllib.parse.urlparse(base_url)
    expected_host = (parsed_base.hostname or "").lower()

    home_headers: Optional[Dict[str, str]] = None
    home_html: Optional[str] = None

    try:
        status, final_url, headers, body = http_fetch(base_url, timeout=timeout)
        final_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
        home_headers = headers
        home_html = body.decode("utf-8", errors="replace")
        body_sha = hashlib.sha256(body).hexdigest()[:16]

        if status != 200:
            results.append(CheckResult("Homepage Availability", "FAIL", f"Expected HTTP 200, got {status}"))
        elif final_host != expected_host:
            results.append(
                CheckResult(
                    "Homepage Availability",
                    "FAIL",
                    f"Unexpected redirect to foreign host '{final_host}' (expected '{expected_host}')",
                )
            )
        elif expected_marker and expected_marker.lower() not in home_html.lower():
            results.append(
                CheckResult(
                    "Homepage Availability",
                    "FAIL",
                    f"Expected marker '{expected_marker}' missing from homepage HTML (possible defacement)",
                )
            )
        else:
            marker_note = ", marker matched" if expected_marker else ""
            results.append(
                CheckResult(
                    "Homepage Availability",
                    "PASS",
                    f"HTTP 200, host verified ({final_host}){marker_note}, sha256={body_sha}",
                    meta={"sha256_prefix": body_sha, "bytes": len(body)},
                )
            )
    except Exception as exc:
        results.append(CheckResult("Homepage Availability", "FAIL", f"Request failed: {exc}"))

    aux_checks = [
        ("Sitemap", "/sitemap.xml", "<urlset"),
        ("Robots.txt", "/robots.txt", "user-agent"),
        ("Security.txt", "/.well-known/security.txt", "contact:"),
    ]
    for label, path, marker in aux_checks:
        target = urllib.parse.urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            status, _, _, body = http_fetch(target, timeout=timeout)
            text = body.decode("utf-8", errors="replace")
            if status != 200:
                results.append(CheckResult(label, "FAIL", f"{path} returned HTTP {status}"))
            elif marker.lower() not in text.lower():
                results.append(CheckResult(label, "WARN", f"{path} returned HTTP 200 but missing '{marker}'"))
            else:
                results.append(CheckResult(label, "PASS", f"{path} HTTP 200 ({len(body)} bytes)"))
        except Exception as exc:
            results.append(CheckResult(label, "FAIL", f"{path} request failed: {exc}"))

    return results, home_headers, home_html


def check_security_headers(headers: Optional[Dict[str, str]]) -> List[CheckResult]:
    """Verify live edge security headers match baseline expectations."""
    if headers is None:
        return [CheckResult("Live Security Headers", "FAIL", "No homepage headers captured")]

    required_rules: List[Tuple[str, Optional[str]]] = [
        ("strict-transport-security", "max-age="),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", None),
        ("content-security-policy", "frame-ancestors"),
        ("referrer-policy", None),
        ("permissions-policy", None),
    ]

    missing: List[str] = []
    weak: List[str] = []
    present_summary: Dict[str, str] = {}

    for header_name, required_substr in required_rules:
        val = headers.get(header_name)
        if not val:
            missing.append(header_name)
            continue
        present_summary[header_name] = val
        if required_substr and required_substr.lower() not in val.lower():
            weak.append(f"{header_name}='{val}' (expected '{required_substr}')")

    if missing or weak:
        parts = []
        if missing:
            parts.append(f"missing={', '.join(missing)}")
        if weak:
            parts.append(f"weak={'; '.join(weak)}")
        return [
            CheckResult(
                "Live Security Headers",
                "FAIL",
                "; ".join(parts),
                meta={"headers": present_summary},
            )
        ]

    return [
        CheckResult(
            "Live Security Headers",
            "PASS",
            f"All {len(required_rules)} required edge security headers verified",
            meta={"headers": present_summary},
        )
    ]


def check_scripts_and_iframes(
    base_url: str,
    paths: List[str],
    allowed_script_hosts: Set[str],
    sri_required_hosts: Set[str],
    allowed_iframe_hosts: Set[str],
    timeout: int,
    cached_home_html: Optional[str] = None,
) -> List[CheckResult]:
    """Scan rendered HTML across key paths for unauthorized external scripts or iframes."""
    base_host = (urllib.parse.urlparse(base_url).hostname or "").lower()
    effective_script_hosts = {h.lower() for h in allowed_script_hosts} | {base_host}
    effective_iframe_hosts = {h.lower() for h in allowed_iframe_hosts} | {base_host}

    unauthorized_scripts: List[str] = []
    missing_sri: List[str] = []
    unauthorized_iframes: List[str] = []
    seen_external_hosts: Set[str] = set()
    scanned_paths = 0

    for path in paths:
        if path == "/" and cached_home_html is not None:
            html_text = cached_home_html
            status = 200
        else:
            target = urllib.parse.urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                status, _, _, body = http_fetch(target, timeout=timeout)
                html_text = body.decode("utf-8", errors="replace")
            except Exception as exc:
                return [
                    CheckResult(
                        "Script & Iframe Allowlist",
                        "FAIL",
                        f"Failed to fetch {path} for DOM inspection: {exc}",
                    )
                ]

        if status != 200:
            continue

        scanned_paths += 1
        parser = ScriptIframeParser()
        parser.feed(html_text)

        for script in parser.scripts:
            src = script["src"]
            if not src:
                continue
            host = normalize_host(src, base_host)
            if host != base_host:
                seen_external_hosts.add(host)
            if host not in effective_script_hosts:
                unauthorized_scripts.append(f"{path} -> {src} (host={host})")
            if host in sri_required_hosts and not script["integrity"].startswith("sha"):
                missing_sri.append(f"{path} -> {src}")

        for iframe in parser.iframes:
            src = iframe["src"]
            host = normalize_host(src, base_host) if src else base_host
            if host not in effective_iframe_hosts:
                unauthorized_iframes.append(f"{path} -> {src or '<empty>'}")

    issues: List[str] = []
    if unauthorized_scripts:
        issues.append(f"unauthorized scripts: {unauthorized_scripts}")
    if missing_sri:
        issues.append(f"missing SRI: {missing_sri}")
    if unauthorized_iframes:
        issues.append(f"unauthorized iframes: {unauthorized_iframes}")

    if issues:
        return [
            CheckResult(
                "Script & Iframe Allowlist",
                "FAIL",
                "; ".join(issues),
                meta={"external_hosts": sorted(seen_external_hosts), "scanned_paths": scanned_paths},
            )
        ]

    hosts_str = ", ".join(sorted(seen_external_hosts)) or "none (100% first-party)"
    return [
        CheckResult(
            "Script & Iframe Allowlist",
            "PASS",
            f"Scanned {scanned_paths} pages; 0 unauthorized scripts/iframes; external hosts: {hosts_str}",
            meta={"external_hosts": sorted(seen_external_hosts), "scanned_paths": scanned_paths},
        )
    ]


def check_tls_certificate(hostname: str, warn_days: int = 21, fail_days: int = 7, timeout: int = DEFAULT_TIMEOUT) -> CheckResult:
    """Inspect live TLS certificate validity and expiration."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return CheckResult("TLS Certificate", "FAIL", "Peer returned empty certificate")

                not_after_str = cert.get("notAfter", "")
                not_after = dt.datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(
                    tzinfo=dt.timezone.utc
                )
                days_left = (not_after - dt.datetime.now(dt.timezone.utc)).days

                issuer_parts = []
                for rdn in cert.get("issuer", ()):
                    for key, val in rdn:
                        if key in ("organizationName", "commonName"):
                            issuer_parts.append(val)
                issuer = " / ".join(issuer_parts) or "unknown"

                meta = {
                    "issuer": issuer,
                    "not_after": not_after.isoformat(),
                    "days_left": days_left,
                    "tls_version": ssock.version(),
                }

                if days_left < fail_days:
                    return CheckResult(
                        "TLS Certificate",
                        "FAIL",
                        f"Certificate expires in {days_left} days ({not_after.date()}), issuer={issuer}",
                        meta=meta,
                    )
                if days_left < warn_days:
                    return CheckResult(
                        "TLS Certificate",
                        "WARN",
                        f"Certificate expires in {days_left} days ({not_after.date()}), issuer={issuer}",
                        meta=meta,
                    )
                return CheckResult(
                    "TLS Certificate",
                    "PASS",
                    f"Valid ({ssock.version()}), {days_left} days left (expires {not_after.date()}), issuer={issuer}",
                    meta=meta,
                )
    except Exception as exc:
        return CheckResult("TLS Certificate", "FAIL", f"TLS handshake/verification failed: {exc}")


def doh_query(domain: str, record_type: str, timeout: int = DEFAULT_TIMEOUT) -> List[str]:
    """Query DNS-over-HTTPS JSON API (with automatic Google/Cloudflare fallback)."""
    endpoints = [
        f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(record_type)}",
        f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={urllib.parse.quote(record_type)}",
    ]
    errors: List[str] = []
    for query_url in endpoints:
        try:
            status, _, _, body = http_fetch(query_url, timeout=timeout, accept="application/dns-json")
            if status != 200:
                errors.append(f"{query_url} -> HTTP {status}")
                continue
            payload = json.loads(body.decode("utf-8"))
            answers = payload.get("Answer", []) or []
            return sorted({str(ans.get("data", "")).strip() for ans in answers if ans.get("data")})
        except Exception as exc:
            errors.append(f"{query_url} -> {exc}")
    raise RuntimeError("; ".join(errors))


def check_dns_drift(
    hostname: str,
    expected_ns_substr: Optional[str],
    timeout: int = DEFAULT_TIMEOUT,
) -> CheckResult:
    """Verify DNS resolution and optional authoritative NS drift via DoH."""
    parts = hostname.lower().split(".")
    apex = ".".join(parts[-2:]) if len(parts) >= 2 else hostname.lower()

    try:
        a_recs = doh_query(hostname, "A", timeout=timeout)
        aaaa_recs = doh_query(hostname, "AAAA", timeout=timeout)
        ns_recs = doh_query(apex, "NS", timeout=timeout)

        meta = {"a": a_recs, "aaaa": aaaa_recs, "ns": ns_recs, "apex": apex}

        if not a_recs and not aaaa_recs:
            return CheckResult("DNS & NS Integrity", "FAIL", f"No A or AAAA records resolved for {hostname}", meta=meta)

        if expected_ns_substr:
            if not ns_recs:
                return CheckResult(
                    "DNS & NS Integrity",
                    "FAIL",
                    f"No NS records returned for {apex} (expected substring '{expected_ns_substr}')",
                    meta=meta,
                )
            mismatched = [ns for ns in ns_recs if expected_ns_substr.lower() not in ns.lower()]
            if mismatched:
                return CheckResult(
                    "DNS & NS Integrity",
                    "FAIL",
                    f"NS drift detected on {apex}: {ns_recs} (unexpected: {mismatched})",
                    meta=meta,
                )

        return CheckResult(
            "DNS & NS Integrity",
            "PASS",
            f"A={len(a_recs)}, AAAA={len(aaaa_recs)}, NS={', '.join(ns_recs) or 'none'}",
            meta=meta,
        )
    except Exception as exc:
        return CheckResult("DNS & NS Integrity", "FAIL", f"DNS-over-HTTPS query failed: {exc}")


def check_certificate_transparency(hostname: str, lookback_days: int = 30, timeout: int = DEFAULT_TIMEOUT) -> CheckResult:
    """Best-effort query against crt.sh to surface recently issued certificates."""
    url = f"https://crt.sh/?q={urllib.parse.quote(hostname)}&output=json"
    try:
        status, _, _, body = http_fetch(url, timeout=timeout, accept="application/json")
        if status != 200:
            return CheckResult(
                "Certificate Transparency (crt.sh)",
                "WARN",
                f"crt.sh returned HTTP {status} (transient upstream issue; non-blocking)",
            )
        entries = json.loads(body.decode("utf-8"))
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=lookback_days)
        recent_issuers: Set[str] = set()
        recent_count = 0

        for item in entries:
            logged = item.get("entry_timestamp") or item.get("not_before") or ""
            try:
                ts = dt.datetime.fromisoformat(logged.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=dt.timezone.utc)
                if ts >= cutoff:
                    recent_count += 1
                    recent_issuers.add(str(item.get("issuer_name", "unknown")))
            except ValueError:
                continue

        return CheckResult(
            "Certificate Transparency (crt.sh)",
            "PASS",
            f"{recent_count} cert(s) logged in last {lookback_days}d (total records: {len(entries)})",
            meta={"recent_count": recent_count, "recent_issuers": sorted(recent_issuers)[:5]},
        )
    except Exception as exc:
        return CheckResult(
            "Certificate Transparency (crt.sh)",
            "WARN",
            f"crt.sh unavailable ({exc}); skipped without failing run",
        )


def format_markdown_summary(url: str, results: List[CheckResult]) -> str:
    """Render a concise GitHub Step Summary / Markdown report."""
    icon = {"PASS": "✅", "WARN": "⚠️", "FAIL": "❌"}
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        f"### 🛡️ Live Security & Integrity Monitor — `{url}`",
        f"- **Checked:** `{now_utc}`",
        "",
        "| Check | Status | Details |",
        "| :--- | :---: | :--- |",
    ]
    for r in results:
        safe_detail = r.detail.replace("|", "\\|").replace("\n", " ")
        lines.append(f"| {r.name} | {icon.get(r.status, '•')} **{r.status}** | {safe_detail} |")
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Universal live site integrity, header, script allowlist, TLS & DNS drift monitor."
    )
    parser.add_argument("--url", required=True, help="Base URL to monitor (e.g. https://example.com)")
    parser.add_argument("--expected-marker", default="", help="Optional case-insensitive marker expected on homepage")
    parser.add_argument("--expected-ns", default="", help="Expected substring in authoritative NS records (e.g. cloudflare.com)")
    parser.add_argument(
        "--paths",
        default="/",
        help="Comma-separated paths to scan for unauthorized scripts/iframes (default: /)",
    )
    parser.add_argument(
        "--allowed-script-hosts",
        default="",
        help="Comma-separated external hostnames permitted in <script src> (default: first-party only)",
    )
    parser.add_argument(
        "--sri-required-hosts",
        default=",".join(sorted(DEFAULT_SRI_REQUIRED_HOSTS)),
        help="Comma-separated external CDN hosts requiring integrity=sha* SRI",
    )
    parser.add_argument(
        "--allowed-iframe-hosts",
        default="",
        help="Comma-separated external hostnames permitted in <iframe src>",
    )
    parser.add_argument("--check-ct", action="store_true", help="Include best-effort crt.sh Certificate Transparency check")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="HTTP/TLS timeout in seconds")
    parser.add_argument("--json", dest="json_output", action="store_true", help="Emit JSON output to stdout")
    parser.add_argument("--summary-file", default="", help="Optional path to append Markdown summary (e.g. $GITHUB_STEP_SUMMARY)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    base_url = args.url.rstrip("/")
    parsed = urllib.parse.urlparse(base_url)
    hostname = parsed.hostname
    if not hostname:
        print(f"ERROR: Invalid URL '{args.url}'", file=sys.stderr)
        return 2

    paths = [p.strip() for p in args.paths.split(",") if p.strip()]
    allowed_scripts = {h.strip().lower() for h in args.allowed_script_hosts.split(",") if h.strip()}
    sri_hosts = {h.strip().lower() for h in args.sri_required_hosts.split(",") if h.strip()}
    allowed_iframes = {h.strip().lower() for h in args.allowed_iframe_hosts.split(",") if h.strip()}

    results: List[CheckResult] = []

    core_results, home_headers, home_html = check_core_endpoints(base_url, args.expected_marker, args.timeout)
    results.extend(core_results)
    results.extend(check_security_headers(home_headers))
    results.extend(
        check_scripts_and_iframes(
            base_url=base_url,
            paths=paths,
            allowed_script_hosts=allowed_scripts,
            sri_required_hosts=sri_hosts,
            allowed_iframe_hosts=allowed_iframes,
            timeout=args.timeout,
            cached_home_html=home_html,
        )
    )
    results.append(check_tls_certificate(hostname, timeout=args.timeout))
    results.append(check_dns_drift(hostname, args.expected_ns or None, timeout=args.timeout))

    if args.check_ct:
        results.append(check_certificate_transparency(hostname, timeout=args.timeout))

    failures = [r for r in results if r.status == "FAIL"]
    warnings = [r for r in results if r.status == "WARN"]

    if args.summary_file:
        md = format_markdown_summary(base_url, results)
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")

    if args.json_output:
        payload = {
            "url": base_url,
            "checked_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
            "passed": len(failures) == 0,
            "fail_count": len(failures),
            "warn_count": len(warnings),
            "results": [
                {"name": r.name, "status": r.status, "detail": r.detail, "meta": r.meta}
                for r in results
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        for r in results:
            print(f"[{r.status:4s}] {r.name}: {r.detail}")
        print(f"\nSummary: {len(results) - len(failures) - len(warnings)} PASS, {len(warnings)} WARN, {len(failures)} FAIL")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
