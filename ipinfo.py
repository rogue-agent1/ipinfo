#!/usr/bin/env python3
"""ipinfo - IP address analyzer (geo, WHOIS, reverse DNS, subnet, public IP)."""

import argparse, socket, struct, sys, json, urllib.request, ipaddress, re

def fetch_json(url, timeout=5):
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
        return json.loads(r.read())
    except Exception as e:
        return {"error": str(e)}

def cmd_lookup(args):
    ip = args.ip
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        # Maybe hostname — resolve first
        try:
            ip = socket.gethostbyname(ip)
            print(f"  Resolved to: {ip}\n")
        except socket.gaierror:
            print(f"Invalid IP/hostname: {args.ip}")
            sys.exit(1)

    data = fetch_json(f"http://ip-api.com/json/{ip}?fields=66846719")
    if "error" in data:
        print(f"  Lookup failed: {data['error']}")
        return

    # Reverse DNS
    try:
        rdns = socket.gethostbyaddr(ip)[0]
    except Exception:
        rdns = "—"

    obj = ipaddress.ip_address(ip)
    print(f"  IP Address:    {ip}")
    print(f"  Version:       IPv{obj.version}")
    print(f"  Reverse DNS:   {rdns}")
    print(f"  Type:          {'Private' if obj.is_private else 'Public'}")
    if obj.is_loopback:
        print(f"  Note:          Loopback address")
    if obj.is_multicast:
        print(f"  Note:          Multicast address")
    print()

    if not obj.is_private and not obj.is_loopback:
        print(f"  Country:       {data.get('country', '?')} ({data.get('countryCode', '?')})")
        print(f"  Region:        {data.get('regionName', '?')} ({data.get('region', '?')})")
        print(f"  City:          {data.get('city', '?')}")
        print(f"  ZIP:           {data.get('zip', '?')}")
        print(f"  Coordinates:   {data.get('lat', '?')}, {data.get('lon', '?')}")
        print(f"  Timezone:      {data.get('timezone', '?')}")
        print(f"  ISP:           {data.get('isp', '?')}")
        print(f"  Org:           {data.get('org', '?')}")
        print(f"  AS:            {data.get('as', '?')}")
        if data.get('mobile'):
            print(f"  Mobile:        Yes")
        if data.get('proxy'):
            print(f"  Proxy/VPN:     Yes")
        if data.get('hosting'):
            print(f"  Hosting:       Yes")
    print()

def cmd_myip(args):
    print("  Fetching public IP...\n")
    data = fetch_json("http://ip-api.com/json/?fields=66846719")
    if "error" in data:
        print(f"  Error: {data['error']}")
        return
    ip = data.get("query", "?")
    print(f"  Public IP:     {ip}")
    print(f"  Location:      {data.get('city', '?')}, {data.get('regionName', '?')}, {data.get('country', '?')}")
    print(f"  Coordinates:   {data.get('lat', '?')}, {data.get('lon', '?')}")
    print(f"  ISP:           {data.get('isp', '?')}")
    print(f"  Org:           {data.get('org', '?')}")
    print(f"  AS:            {data.get('as', '?')}")
    print(f"  Timezone:      {data.get('timezone', '?')}")
    flags = []
    if data.get("mobile"): flags.append("Mobile")
    if data.get("proxy"): flags.append("Proxy/VPN")
    if data.get("hosting"): flags.append("Hosting")
    if flags:
        print(f"  Flags:         {', '.join(flags)}")
    print()

def cmd_subnet(args):
    try:
        net = ipaddress.ip_network(args.cidr, strict=False)
    except ValueError as e:
        print(f"  Invalid CIDR: {e}")
        sys.exit(1)

    print(f"  Network:       {net.network_address}")
    print(f"  Broadcast:     {net.broadcast_address}")
    print(f"  Netmask:       {net.netmask}")
    if hasattr(net, 'hostmask'):
        print(f"  Wildcard:      {net.hostmask}")
    print(f"  Prefix:        /{net.prefixlen}")
    print(f"  Total addrs:   {net.num_addresses}")
    hosts = list(net.hosts())
    print(f"  Usable hosts:  {len(hosts)}")
    if hosts:
        print(f"  First host:    {hosts[0]}")
        print(f"  Last host:     {hosts[-1]}")
    print(f"  Private:       {net.is_private}")
    print()

def cmd_bulk(args):
    ips = []
    if args.file:
        with open(args.file) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    # Extract IP-like patterns
                    found = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', line)
                    ips.extend(found)
    else:
        ips = [a.strip() for a in args.ips]

    if not ips:
        print("No IPs provided")
        return

    # ip-api supports batch of 100
    batch = ips[:100]
    print(f"  Looking up {len(batch)} IPs...\n")
    try:
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=query,country,city,isp,org,proxy,hosting",
            data=json.dumps(batch).encode(),
            headers={"Content-Type": "application/json"}
        )
        r = urllib.request.urlopen(req, timeout=10)
        results = json.loads(r.read())
    except Exception as e:
        print(f"  Error: {e}")
        return

    print(f"  {'IP':<16} {'COUNTRY':<8} {'CITY':<16} {'ISP':<25} {'FLAGS'}")
    print("  " + "─" * 75)
    for d in results:
        flags = []
        if d.get("proxy"): flags.append("VPN")
        if d.get("hosting"): flags.append("Host")
        flag_str = ",".join(flags) if flags else ""
        print(f"  {d.get('query','?'):<16} {d.get('country','?')[:7]:<8} {d.get('city','?')[:15]:<16} {d.get('isp','?')[:24]:<25} {flag_str}")
    print()

def cmd_rdns(args):
    ip = args.ip
    print(f"  Reverse DNS for {ip}:\n")
    try:
        host, aliases, addrs = socket.gethostbyaddr(ip)
        print(f"  Hostname:  {host}")
        if aliases:
            print(f"  Aliases:   {', '.join(aliases)}")
        print(f"  Addresses: {', '.join(addrs)}")
    except socket.herror as e:
        print(f"  Not found: {e}")
    print()

def main():
    p = argparse.ArgumentParser(description="IP address analyzer")
    sp = p.add_subparsers(dest="cmd")

    l = sp.add_parser("lookup", help="Lookup IP geolocation")
    l.add_argument("ip", help="IP address or hostname")
    l.set_defaults(func=cmd_lookup)

    m = sp.add_parser("myip", help="Show your public IP")
    m.set_defaults(func=cmd_myip)

    s = sp.add_parser("subnet", help="Analyze CIDR subnet")
    s.add_argument("cidr", help="CIDR notation (e.g. 192.168.1.0/24)")
    s.set_defaults(func=cmd_subnet)

    b = sp.add_parser("bulk", help="Bulk IP lookup")
    b.add_argument("ips", nargs="*", help="IP addresses")
    b.add_argument("-f", "--file", help="File with IPs (one per line)")
    b.set_defaults(func=cmd_bulk)

    r = sp.add_parser("rdns", help="Reverse DNS lookup")
    r.add_argument("ip")
    r.set_defaults(func=cmd_rdns)

    args = p.parse_args()
    if not args.cmd:
        p.print_help()
        sys.exit(1)
    args.func(args)

if __name__ == "__main__":
    main()
