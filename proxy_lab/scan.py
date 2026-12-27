#!/usr/bin/env python3
"""Screen publicly listed Bangladesh proxies from a GitHub-hosted runner.

This is a reachability/performance screen from the GitHub runner's network,
not a prediction of performance from the user's ICC connection.
Only published proxy endpoints are tested; no address-range scanning.
"""
from __future__ import annotations

import concurrent.futures
import csv
import datetime as dt
import json
import statistics
import time
import urllib.request
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent
OUT_JSON = ROOT / "results.json"
OUT_CSV = ROOT / "results.csv"
COUNTRY_FEEDS = {
    "socks5": "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/countries/bd/socks5/data.json",
    "socks4": "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/countries/bd/socks4/data.json",
    "http": "https://raw.githubusercontent.com/ProxyScrape/free-proxy-list/main/proxies/countries/bd/http/data.json",
}
# Original ten plus every additional endpoint already surfaced/tested in chat.
EXCLUDED = {
    ("103.159.218.218", 1920), ("103.197.48.126", 1088),
    ("103.254.167.18", 1088), ("103.231.177.139", 9090),
    ("182.160.109.60", 9090), ("182.160.104.131", 9090),
    ("202.74.242.121", 9090), ("202.53.166.133", 9090),
    ("119.148.11.169", 9090), ("202.53.166.13", 9090),
    # Previously tried batch 1
    ("103.155.185.26", 1088), ("119.148.7.10", 22122),
    ("203.76.123.6", 1080), ("118.179.205.174", 2080),
    ("27.131.14.9", 1088), ("103.140.83.101", 4145),
    ("165.99.90.2", 1080), ("165.99.90.3", 1080),
    ("121.200.60.122", 4153), ("182.160.127.29", 12331),
    ("202.84.39.100", 8674), ("123.0.18.20", 1452),
    ("123.200.7.110", 8080),
    # Previously surfaced batch 2, kept out so this is a genuinely fresh list.
    ("103.85.159.201", 1080), ("202.5.39.14", 1080),
    ("202.44.109.138", 1080), ("61.247.178.146", 1080),
    ("163.47.37.190", 1080), ("103.189.218.76", 6969),
    ("161.248.205.73", 1080), ("202.40.190.74", 1080),
    ("43.231.22.146", 1080), ("123.200.28.149", 1080),
    ("103.245.108.182", 1080), ("202.40.179.18", 4145),
    ("203.188.245.98", 52837), ("151.158.100.106", 8080),
    ("103.245.97.228", 8889), ("103.118.152.52", 8080),
}
MAX_PER_PROTOCOL = 25
DOWNLOAD_URL = "https://speedtest3.serverius.net/files/10mb.bin"
IP_CHECK_URL = "https://api.ipify.org?format=json"
BYTES_PER_TEST = 3 * 1024 * 1024
TIMEOUT = (8, 15)


def fetch_candidates():
    found = {}
    errors = []
    for expected_protocol, url in COUNTRY_FEEDS.items():
        try:
            response = requests.get(url, timeout=20)
            response.raise_for_status()
            rows = response.json()
            count = 0
            for row in rows:
                ip = str(row.get("ip", "")).strip()
                try:
                    port = int(row.get("port"))
                except (TypeError, ValueError):
                    continue
                protocol = str(row.get("protocol", expected_protocol)).lower()
                if protocol != expected_protocol or not ip or not (1 <= port <= 65535):
                    continue
                if (ip, port) in EXCLUDED:
                    continue
                # HTTP entries must advertise TLS/CONNECT capability.
                if protocol == "http" and not row.get("ssl", False):
                    continue
                key = (protocol, ip, port)
                found[key] = {
                    "protocol": protocol, "ip": ip, "port": port,
                    "source_country": row.get("country"),
                    "source_city": row.get("city"),
                    "source_asn": row.get("asn"),
                    "source_isp": row.get("isp"),
                    "source_latency_ms": row.get("latency_ms"),
                    "source_uptime_percent": row.get("uptime_percent"),
                    "source_last_checked": row.get("last_checked"),
                    "source": "ProxyScrape public mirror",
                }
                count += 1
            print(f"Feed {expected_protocol}: {count} fresh endpoint(s)")
        except Exception as exc:
            errors.append(f"{expected_protocol}: {type(exc).__name__}: {exc}")
            print(f"Feed error {expected_protocol}: {type(exc).__name__}: {exc}")
    candidates = list(found.values())
    # Keep a balanced, bounded sample per protocol.
    balanced = []
    for protocol in ("socks5", "socks4", "http"):
        rows = [x for x in candidates if x["protocol"] == protocol]
        rows.sort(key=lambda x: (
            -(float(x.get("source_uptime_percent") or 0)),
            float(x.get("source_latency_ms") or 999999),
        ))
        balanced.extend(rows[:MAX_PER_PROTOCOL])
    return balanced, errors


def proxy_url(candidate):
    p = candidate["protocol"]
    scheme = {"socks5": "socks5h", "socks4": "socks4a", "http": "http"}[p]
    return f"{scheme}://{candidate['ip']}:{candidate['port']}"


def one_test(candidate):
    proxy = proxy_url(candidate)
    proxies = {"http": proxy, "https": proxy}
    start = time.perf_counter()
    try:
        # First verify that the proxy can carry a normal HTTPS request.
        r = requests.get(IP_CHECK_URL, proxies=proxies, timeout=TIMEOUT)
        r.raise_for_status()
        exit_ip = r.json().get("ip", "")
        if not exit_ip:
            raise RuntimeError("IP-check response did not contain an IP")
        check_seconds = time.perf_counter() - start

        # Measure a capped 3 MiB HTTPS transfer; stop reading at the cap.
        t0 = time.perf_counter()
        downloaded = 0
        with requests.get(
            DOWNLOAD_URL, proxies=proxies, stream=True,
            headers={"Range": f"bytes=0-{BYTES_PER_TEST - 1}"},
            timeout=TIMEOUT,
        ) as resp:
            resp.raise_for_status()
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                remaining = BYTES_PER_TEST - downloaded
                downloaded += len(chunk[:remaining])
                if downloaded >= BYTES_PER_TEST:
                    break
        elapsed = max(time.perf_counter() - t0, 0.001)
        if downloaded < 512 * 1024:
            raise RuntimeError(f"Only {downloaded} bytes transferred")
        mbps = downloaded * 8 / elapsed / 1_000_000
        return {
            "ok": True, "exit_ip": exit_ip,
            "check_seconds": round(check_seconds, 3),
            "download_bytes": downloaded,
            "download_seconds": round(elapsed, 3),
            "mbps": round(mbps, 3),
            "error": "",
        }
    except Exception as exc:
        return {
            "ok": False, "exit_ip": "",
            "check_seconds": None, "download_bytes": 0,
            "download_seconds": None, "mbps": 0.0,
            "error": f"{type(exc).__name__}: {str(exc)[:240]}",
        }


def test_direct():
    print("\nTesting GitHub runner direct connection baseline...")
    return one_test({"protocol": "http", "ip": "127.0.0.1", "port": 1})


def main():
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    candidates, feed_errors = fetch_candidates()
    print(f"\nUnique fresh endpoints selected: {len(candidates)}")
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        futures = {pool.submit(one_test, c): c for c in candidates}
        for future in concurrent.futures.as_completed(futures):
            c = futures[future]
            try:
                test = future.result()
            except Exception as exc:
                test = {"ok": False, "mbps": 0.0, "error": repr(exc)}
            row = {**c, **test, "tested_at_utc": now}
            results.append(row)
            status = f"{row.get('mbps', 0):.2f} Mbps" if row["ok"] else row.get("error", "failed")
            print(f"{c['protocol']:6} {c['ip']}:{c['port']} -> {status}")

    successful = [r for r in results if r.get("ok")]
    successful.sort(key=lambda r: r.get("mbps", 0), reverse=True)

    # Retest the five strongest candidates twice to reduce one-off noise.
    finalists = successful[:5]
    for row in finalists:
        repeats = []
        for _ in range(2):
            repeats.append(one_test(row))
        good = [x["mbps"] for x in repeats if x.get("ok")]
        row["repeat_mbps"] = [round(x, 3) for x in good]
        row["repeat_successes"] = len(good)
        if good:
            row["final_median_mbps"] = round(statistics.median(
                [row["mbps"], *good]
            ), 3)
        else:
            row["final_median_mbps"] = row["mbps"]

    successful.sort(
        key=lambda r: r.get("final_median_mbps", r.get("mbps", 0)),
        reverse=True,
    )
    for rank, row in enumerate(successful, 1):
        row["rank"] = rank
    failed = [r for r in results if not r.get("ok")]
    payload = {
        "generated_at_utc": now,
        "runner_note": "Measured from a GitHub-hosted runner, not Bangladesh/ICC.",
        "candidate_source": "ProxyScrape public Bangladesh country/protocol mirror",
        "excluded_known_endpoints": len(EXCLUDED),
        "candidate_count": len(candidates),
        "successful_count": len(successful),
        "failed_count": len(failed),
        "feed_errors": feed_errors,
        "ranked": successful,
        "failed": failed,
    }
    OUT_JSON.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    fields = [
        "rank", "protocol", "ip", "port", "mbps", "final_median_mbps",
        "repeat_mbps", "repeat_successes", "exit_ip", "check_seconds",
        "source_city", "source_isp", "source_latency_ms",
        "source_uptime_percent", "error",
    ]
    with OUT_CSV.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(successful + failed)

    print("\n=== FINAL RANKING (GitHub runner, not ICC) ===")
    if not successful:
        print("No fresh Bangladesh candidates passed both HTTPS and download checks.")
    for row in successful:
        print(
            f"#{row['rank']} {row['protocol']}://{row['ip']}:{row['port']} "
            f"{row.get('final_median_mbps', row['mbps']):.2f} Mbps "
            f"(screen {row['mbps']:.2f}; repeats {row.get('repeat_mbps', [])})"
        )
    print(f"\nCandidates: {len(candidates)} | passed: {len(successful)} | failed: {len(failed)}")
    print("CSV and JSON results saved in proxy_lab/.")


if __name__ == "__main__":
    main()
