#!/usr/bin/env python3
"""Verify TLS identities on two addresses without depending on DNS."""

import argparse
import hashlib
import ipaddress
import math
import socket
import ssl
import time
from urllib.parse import urlsplit


def endpoint(value):
    try:
        parts = urlsplit(f"//{value}")
        address = ipaddress.ip_address(parts.hostname or "")
        port = parts.port
        if parts.username or parts.path or parts.query or parts.fragment or port is None or port == 0:
            raise ValueError
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected IPv4:port or [IPv6]:port") from error
    return str(address), port


def peer(context, address, hostname, timeout):
    with socket.create_connection(address, timeout=timeout) as conn:
        with context.wrap_socket(conn, server_hostname=hostname) as tls:
            leaf = tls.getpeercert(binary_form=True)
            expires = tls.getpeercert()["notAfter"]
            return hashlib.sha256(leaf).hexdigest(), expires, ssl.cert_time_to_seconds(expires)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=endpoint, required=True)
    parser.add_argument("--reference", type=endpoint, required=True)
    parser.add_argument("--ca-file", help="use a PEM CA bundle to verify both peers")
    parser.add_argument("--timeout", type=float, default=5, help="socket timeout in seconds")
    parser.add_argument("--min-days", type=float, default=0, help="minimum remaining leaf lifetime")
    parser.add_argument("--allow-different", action="store_true", help="report leaf changes without failing")
    parser.add_argument("hostnames", nargs="+", help="TLS hostnames to check")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be positive")
    if not math.isfinite(args.min_days) or args.min_days < 0:
        parser.error("--min-days must be nonnegative")
    try:
        context = ssl.create_default_context(cafile=args.ca_file)
    except (OSError, ValueError) as error:
        parser.error(str(error))

    failed = False
    for hostname in args.hostnames:
        fingerprints = []
        for label, address in [("reference", args.reference), ("candidate", args.candidate)]:
            try:
                digest, expires, timestamp = peer(context, address, hostname, args.timeout)
            except (OSError, ValueError) as error:
                print(f"{hostname} {label} FAILED {error}")
                failed = True
                continue
            print(f"{hostname} {label} sha256={digest} expires={expires}")
            fingerprints.append(digest)
            if timestamp - time.time() < args.min_days * 86400:
                print(f"{hostname} {label} has less than {args.min_days:g} days remaining")
                failed = True
        if len(fingerprints) == 2 and fingerprints[0] != fingerprints[1]:
            print(f"{hostname} leaf fingerprints differ")
            failed |= not args.allow_different
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
