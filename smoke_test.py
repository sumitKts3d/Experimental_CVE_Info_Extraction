from __future__ import annotations

import argparse
import json
import sys

import httpx


def main() -> int:
    parser = argparse.ArgumentParser(description="Run basic smoke tests against the CVE service.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="Service base URL")
    parser.add_argument(
        "--input",
        dest="combined_input",
        default=None,
        help='Combined input in format "library version" (example: "Assimp 6.0.2")',
    )
    parser.add_argument("--library", default="log4j", help="Library/component to query")
    parser.add_argument("--version", default="2.14.1", help="Library/component version")
    parser.add_argument(
        "--ecosystem",
        default="maven",
        choices=["auto", "pypi", "npm", "maven"],
        help="Ecosystem used for latest version lookup",
    )
    args = parser.parse_args()

    health_url = f"{args.base_url.rstrip('/')}/health"
    cves_url = f"{args.base_url.rstrip('/')}/cves"

    timeout = httpx.Timeout(30.0, connect=10.0)
    with httpx.Client(timeout=timeout) as client:
        health_resp = client.get(health_url)
        health_resp.raise_for_status()
        health_data = health_resp.json()
        if health_data.get("status") != "ok":
            print("Health check failed:", json.dumps(health_data, indent=2))
            return 1

        cves_resp = client.get(
            cves_url,
            params=(
                {
                    "input": args.combined_input,
                    "ecosystem": args.ecosystem,
                }
                if args.combined_input
                else {
                    "library": args.library,
                    "version": args.version,
                    "ecosystem": args.ecosystem,
                }
            ),
        )
        cves_resp.raise_for_status()
        cves_data = cves_resp.json()

    required_keys = {"query", "count", "results"}
    missing = required_keys - set(cves_data.keys())
    if missing:
        print(f"CVE response missing keys: {sorted(missing)}")
        print(json.dumps(cves_data, indent=2))
        return 1

    if not isinstance(cves_data.get("results"), list):
        print("CVE response field 'results' is not a list")
        print(json.dumps(cves_data, indent=2))
        return 1

    print("Smoke tests passed")
    results = cves_data.get("results", [])
    print(
        json.dumps(
            {
                "query": cves_data.get("query"),
                "count": cves_data.get("count"),
                "sample_result": results[0] if results else None,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except httpx.HTTPError as exc:
        print(f"HTTP request failed: {exc}")
        raise SystemExit(1) from exc
