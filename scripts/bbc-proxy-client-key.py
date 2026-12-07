#!/usr/bin/env python3
"""Canonical per-client key for a reverse proxy in front of bbc-node.

IPv4 is keyed as the address. IPv6 is masked to a /64 and printed as four
zero-padded lowercase hextets (one canonical encoding, no `::` compression),
so `2001:db8::1` and `2001:db8:0:0:1::2` share a key. IPv4-mapped IPv6 is
keyed as IPv4.

This is the reference implementation for the nginx/njs helper
(`scripts/bbc-proxy-client-key.njs`). A four-group regex on nginx's
`$remote_addr` misses compressed forms (`2001:db8::1`, `2001:db8:1::2`, …)
because `ngx_inet6_ntop` emits `::` for the longest zero run (HoS E5-a).

Usage:
  scripts/bbc-proxy-client-key.py ADDRESS [ADDRESS ...]
  printf '%s\\n' ADDRESS ... | scripts/bbc-proxy-client-key.py
  scripts/bbc-proxy-client-key.py --self-test
"""

from __future__ import annotations

import ipaddress
import sys


def client_key(addr: str) -> str:
    s = addr.strip().strip("[]")
    if "%" in s:
        s = s.split("%", 1)[0]
    ip = ipaddress.ip_address(s)
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ip)
    mapped = ip.ipv4_mapped
    if mapped is not None:
        return str(mapped)
    packed = int(ipaddress.IPv6Network((ip, 64), strict=False).network_address)
    hextets = [(packed >> (16 * (7 - i))) & 0xFFFF for i in range(4)]
    return ":".join(f"{h:04x}" for h in hextets)


def _self_test() -> int:
    cases = {
        "192.0.2.1": "192.0.2.1",
        "10.0.0.1": "10.0.0.1",
        "2001:db8::1": "2001:0db8:0000:0000",
        "2001:db8:0:0:1::2": "2001:0db8:0000:0000",
        "2001:db8:1::2": "2001:0db8:0001:0000",
        "2001:db8:1:2:3:4:5:6": "2001:0db8:0001:0002",
        "2001:db8:1:2::3": "2001:0db8:0001:0002",
        "2001::1:2:3:4:5": "2001:0000:0000:0001",
        "2600:1f18::1": "2600:1f18:0000:0000",
        "2a00:1450::1": "2a00:1450:0000:0000",
        "::1": "0000:0000:0000:0000",
        "fe80::1": "fe80:0000:0000:0000",
        "::ffff:192.0.2.1": "192.0.2.1",
        "2600:1700:1c0:abc0::1": "2600:1700:01c0:abc0",
    }
    failed = 0
    for addr, expect in cases.items():
        got = client_key(addr)
        if got != expect:
            print(f"FAIL {addr}: got {got}, want {expect}", file=sys.stderr)
            failed += 1
    if failed:
        return 1
    print(f"ok ({len(cases)} cases)")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--self-test"]:
        return _self_test()
    addrs = list(argv)
    if not addrs:
        addrs = [line.strip() for line in sys.stdin if line.strip()]
    if not addrs:
        print(__doc__, file=sys.stderr)
        return 2
    for a in addrs:
        print(client_key(a))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
