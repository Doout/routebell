#!/usr/bin/env python3
"""Read Routebell's structured metrics from the local system journal."""
import argparse
import collections
import datetime
import json
import math
import subprocess
import sys


def percentile(values, percent):
    if not values:
        return "-"
    ordered = sorted(values)
    return f"{ordered[math.ceil(len(ordered) * percent) - 1] / 1000:.3f}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("view", choices=["summary", "calls", "traffic"], default="summary", nargs="?")
    parser.add_argument("--since", default="15 minutes ago", help="journalctl time expression")
    parser.add_argument("--service", help="Routebell service name")
    args = parser.parse_args()
    command = ["journalctl", "--no-pager", "--since", args.since, "-t", "routebell",
               "-t", "routebell-wire", "-o", "json", "--output-fields=MESSAGE"]
    groups = collections.defaultdict(list)
    count = 0
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as journal:
        for line in journal.stdout:
            entry = json.loads(line)
            try:
                record = json.loads(entry["MESSAGE"])
            except (KeyError, TypeError, ValueError):
                continue
            if not isinstance(record, dict):
                continue
            service = record.get("service", "host-ports")
            if args.service and args.service != service:
                continue
            event = record.get("event")
            stamp = datetime.datetime.fromtimestamp(int(entry["__REALTIME_TIMESTAMP"]) / 1e6).astimezone().isoformat(timespec="seconds")
            if event == "http_request":
                if args.view == "calls":
                    print(json.dumps({"at": stamp, **record}, separators=(",", ":")))
                    count += 1
                elif args.view == "summary":
                    groups[service, record["state"]].append(record)
                    count += 1
            elif event in ("http_traffic", "wire_traffic") and args.view == "traffic":
                duration = record["interval_us"] / 1e6
                print(f"{stamp} {service:16} {record['input_bytes']/duration:12.1f} B/s in  "
                      f"{record['output_bytes']/duration:12.1f} B/s out  {event}")
                count += 1
        if journal.wait():
            sys.exit("Could not read the system journal")
    if args.view == "summary" and count:
        print("service          state       calls  5xx incomplete  hdr-p50-ms  hdr-p95-ms  elapsed-p95-ms     in bytes    out bytes")
        for (service, state), rows in sorted(groups.items()):
            hdr = [r["headers_us"] for r in rows if r["headers_us"] is not None]
            elapsed = [r["elapsed_us"] for r in rows if r["complete"]]
            errors = sum((r["status"] or 0) >= 500 for r in rows)
            incomplete = sum(not r["complete"] for r in rows)
            print(f"{service or '-':16} {state:10} {len(rows):6} {errors:4} {incomplete:10} "
                  f"{percentile(hdr,.50):>11} {percentile(hdr,.95):>11} {percentile(elapsed,.95):>15} "
                  f"{sum(r['input_bytes'] for r in rows):12} {sum(r['output_bytes'] for r in rows):12}")
    if not count:
        print("No matching samples in this interval.")


if __name__ == "__main__":
    main()
