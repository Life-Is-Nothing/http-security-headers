#!/usr/bin/env python3
"""HTTP security headers checker — authorized targets only."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from typing import Any

CHECKS = {
    "Strict-Transport-Security": "HSTS manquant — MITM downgrade possible.",
    "Content-Security-Policy": "CSP manquant — XSS plus facile à exploiter.",
    "X-Frame-Options": "Clickjacking possible (ou frame-ancestors CSP).",
    "X-Content-Type-Options": "MIME sniffing possible.",
    "Referrer-Policy": "Fuite d’URL via Referer.",
    "Permissions-Policy": "APIs navigateur non restreintes.",
    "Cross-Origin-Opener-Policy": "Isolation onglets faible (COOP).",
    "Cross-Origin-Resource-Policy": "CORP absent.",
}


def fetch_headers(url: str, timeout: float = 12.0) -> dict[str, str]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "HARMATTAN-HeadersCheck/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        # normalize case
        return {k: v for k, v in resp.headers.items()}


def analyse(headers: dict[str, str]) -> dict[str, Any]:
    lower = {k.lower(): v for k, v in headers.items()}
    findings = []
    present = {}
    for name, advice in CHECKS.items():
        val = lower.get(name.lower())
        if val:
            present[name] = val
            findings.append({"header": name, "status": "ok", "value": val})
        else:
            findings.append({"header": name, "status": "missing", "advice": advice})
    score = sum(1 for f in findings if f["status"] == "ok")
    return {
        "score": f"{score}/{len(CHECKS)}",
        "present": present,
        "findings": findings,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="HTTP security headers checker")
    ap.add_argument("url", help="URL (https://...)")
    ap.add_argument("--json", dest="json_out", help="Écrire rapport JSON")
    args = ap.parse_args()
    url = args.url
    if not url.startswith("http"):
        url = "https://" + url
    try:
        headers = fetch_headers(url)
    except Exception as e:
        print(f"[!] Erreur: {e}", file=sys.stderr)
        return 1
    report = {"url": url, **analyse(headers)}
    print(f"URL: {url}")
    print(f"Score: {report['score']}")
    for f in report["findings"]:
        if f["status"] == "ok":
            print(f"  [OK] {f['header']}: {f['value'][:80]}")
        else:
            print(f"  [!!] {f['header']} manquant — {f['advice']}")
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
        print(f"[+] JSON → {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
