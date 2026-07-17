#!/usr/bin/env python3
"""
BOLA/IDOR Tester
-----------------
Automates detection of Broken Object Level Authorization (BOLA/IDOR)
in REST APIs by testing whether one authenticated user's session/token
can access another user's object IDs.

Intended for authorized security testing only (your own labs, or
engagements you have explicit permission to test).

Usage:
    python3 bola_tester.py --config config.json

config.json format:
{
  "base_url": "https://api.example.com",
  "endpoint_template": "/api/v1/users/{id}/profile",
  "id_range": [1, 50],
  "sessions": [
    {"name": "userA", "headers": {"Authorization": "Bearer TOKEN_A"}, "owned_ids": [1, 2, 3]},
    {"name": "userB", "headers": {"Authorization": "Bearer TOKEN_B"}, "owned_ids": [4, 5, 6]}
  ],
  "method": "GET",
  "success_status_codes": [200],
  "rate_limit_delay": 0.3
}
"""

import argparse
import json
import time
import sys
from dataclasses import dataclass, field
from typing import Optional

import requests


@dataclass
class Finding:
    session_name: str
    object_id: str
    url: str
    status_code: int
    owned: bool
    response_snippet: str = ""


@dataclass
class Report:
    findings: list = field(default_factory=list)
    total_requests: int = 0

    def add(self, finding: Finding):
        self.findings.append(finding)

    def unauthorized_access(self):
        """Findings where a session accessed an object it does NOT own,
        and got a success response — i.e. likely BOLA."""
        return [f for f in self.findings if not f.owned and f.status_code in SUCCESS_CODES]

    def summary(self):
        vulns = self.unauthorized_access()
        lines = []
        lines.append("=" * 60)
        lines.append("BOLA/IDOR TEST REPORT")
        lines.append("=" * 60)
        lines.append(f"Total requests sent : {self.total_requests}")
        lines.append(f"Potential BOLA hits  : {len(vulns)}")
        lines.append("-" * 60)

        if not vulns:
            lines.append("No unauthorized object access detected with current config.")
        else:
            for v in vulns:
                lines.append(
                    f"[HIGH] Session '{v.session_name}' accessed object '{v.object_id}' "
                    f"it does not own -> {v.url} (HTTP {v.status_code})"
                )
                if v.response_snippet:
                    lines.append(f"        Response snippet: {v.response_snippet[:120]}")
        lines.append("=" * 60)
        return "\n".join(lines)

    def to_json(self):
        return json.dumps(
            {
                "total_requests": self.total_requests,
                "findings": [f.__dict__ for f in self.findings],
                "vulnerable_count": len(self.unauthorized_access()),
            },
            indent=2,
        )


SUCCESS_CODES = [200]


def load_config(path: str) -> dict:
    with open(path, "r") as f:
        return json.load(f)


def build_url(base_url: str, template: str, object_id) -> str:
    return base_url.rstrip("/") + template.format(id=object_id)


def run_tests(config: dict) -> Report:
    global SUCCESS_CODES
    SUCCESS_CODES = config.get("success_status_codes", [200])

    base_url = config["base_url"]
    template = config["endpoint_template"]
    id_start, id_end = config["id_range"]
    method = config.get("method", "GET").upper()
    delay = config.get("rate_limit_delay", 0.2)
    sessions = config["sessions"]

    report = Report()

    for session in sessions:
        owned_ids = set(str(i) for i in session.get("owned_ids", []))
        for object_id in range(id_start, id_end + 1):
            url = build_url(base_url, template, object_id)
            try:
                resp = requests.request(
                    method,
                    url,
                    headers=session.get("headers", {}),
                    timeout=10,
                )
            except requests.RequestException as e:
                print(f"[!] Request failed for {url}: {e}", file=sys.stderr)
                continue

            report.total_requests += 1
            owned = str(object_id) in owned_ids

            finding = Finding(
                session_name=session["name"],
                object_id=str(object_id),
                url=url,
                status_code=resp.status_code,
                owned=owned,
                response_snippet=resp.text if resp.status_code in SUCCESS_CODES else "",
            )
            report.add(finding)

            time.sleep(delay)

    return report


def main():
    parser = argparse.ArgumentParser(description="BOLA/IDOR Tester for REST APIs")
    parser.add_argument("--config", required=True, help="Path to config.json")
    parser.add_argument("--json-out", help="Optional path to write JSON report")
    args = parser.parse_args()

    config = load_config(args.config)
    report = run_tests(config)

    print(report.summary())

    if args.json_out:
        with open(args.json_out, "w") as f:
            f.write(report.to_json())
        print(f"\n[+] JSON report written to {args.json_out}")


if __name__ == "__main__":
    main()
