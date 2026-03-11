#!/usr/bin/env python3
"""ipinfo - IP address information and subnet utilities.

Single-file, zero-dependency CLI.
"""

import sys
import argparse
import ipaddress
import socket
import json
from urllib.request import urlopen


def cmd_info(args):
    """Get info about an IP or current public IP."""
    ip = args.ip
    if not ip:
        try:
            data = json.loads(urlopen("https://ipinfo.io/json", timeout=5).read())
            ip = data.get("ip", "unknown")
            print(f"  Public IP: {ip}")
            for k in ["city", "region", "country", "org", "timezone"]:
                if k in data:
                    print(f"  {k.title():10s} {data[k]}")
            return
        except Exception as e:
            print(f"  Error: {e}")
            return 1

    try:
        addr = ipaddress.ip_address(ip)
        print(f"  Address:   {addr}")
        print(f"  Version:   IPv{addr.version}")
        print(f"  Private:   {addr.is_private}")
        print(f"  Loopback:  {addr.is_loopback}")
        print(f"  Link-local:{addr.is_link_local}")
        print(f"  Multicast: {addr.is_multicast}")
        print(f"  Reserved:  {addr.is_reserved}")
        if addr.version == 6:
            print(f"  Compressed:{addr.compressed}")
            print(f"  Exploded:  {addr.exploded}")
    except ValueError as e:
        # Maybe hostname
        try:
            resolved = socket.gethostbyname(ip)
            print(f"  {ip} → {resolved}")
        except socket.gaierror:
            print(f"  Invalid: {e}")
            return 1


def cmd_subnet(args):
    """Subnet calculator."""
    try:
        net = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as e:
        print(f"  Error: {e}")
        return 1
    print(f"  Network:   {net.network_address}")
    print(f"  Broadcast: {net.broadcast_address}")
    print(f"  Netmask:   {net.netmask}")
    print(f"  Hostmask:  {net.hostmask}")
    print(f"  Prefix:    /{net.prefixlen}")
    print(f"  Hosts:     {net.num_addresses - 2 if net.num_addresses > 2 else net.num_addresses}")
    print(f"  Total IPs: {net.num_addresses}")
    if args.list and net.num_addresses <= 256:
        print(f"\n  Hosts:")
        for h in net.hosts():
            print(f"    {h}")


def cmd_resolve(args):
    """DNS resolve hostname."""
    for host in args.hosts:
        try:
            results = socket.getaddrinfo(host, None)
            ips = sorted(set(r[4][0] for r in results))
            for ip in ips:
                print(f"  {host:30s} → {ip}")
        except socket.gaierror as e:
            print(f"  {host:30s} ✗ {e}")


def cmd_contains(args):
    """Check if IP is in subnet."""
    try:
        net = ipaddress.ip_network(args.cidr, strict=False)
        addr = ipaddress.ip_address(args.ip)
        if addr in net:
            print(f"  ✅ {addr} is in {net}")
        else:
            print(f"  ✗ {addr} is NOT in {net}")
    except ValueError as e:
        print(f"  Error: {e}")
        return 1


def main():
    p = argparse.ArgumentParser(prog="ipinfo", description="IP address info and subnet utilities")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("info", help="IP info (or public IP if none given)")
    s.add_argument("ip", nargs="?")
    s = sub.add_parser("subnet", help="Subnet calculator")
    s.add_argument("cidr")
    s.add_argument("-l", "--list", action="store_true", help="List all hosts")
    s = sub.add_parser("resolve", aliases=["dns"], help="Resolve hostnames")
    s.add_argument("hosts", nargs="+")
    s = sub.add_parser("contains", help="Check if IP in subnet")
    s.add_argument("ip"); s.add_argument("cidr")
    args = p.parse_args()
    if not args.cmd: p.print_help(); return 1
    cmds = {"info": cmd_info, "subnet": cmd_subnet, "resolve": cmd_resolve, "dns": cmd_resolve, "contains": cmd_contains}
    return cmds[args.cmd](args) or 0


if __name__ == "__main__":
    sys.exit(main())
