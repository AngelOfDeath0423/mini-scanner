#!/usr/bin/env python3
import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import List, Tuple, Optional, Dict, Any


# --- Port parsing -----------------------------------------

def parse_ports(port_spec: str) -> List[int]:
    ports = set()
    parts = [p.strip() for p in port_spec.split(",") if p.strip()]

    for part in parts:
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                start, end = end, start
            for p in range(start, end + 1):
                if 1 <= p <= 65535:
                    ports.add(p)
        else:
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)

    return sorted(ports)


# --- Networking -----------------------------------------

def scan_port(target: str, port: int, timeout: float) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((target, port)) == 0
    finally:
        s.close()


def grab_banner(target: str, port: int, timeout: float) -> Optional[str]:
    """
    - HTTP-ish ports: send HEAD first.
    - Others: try to recv a banner if the service speaks first.
    """
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((target, port))

        if port in (80, 8000, 8080, 8888):
            req = f"HEAD / HTTP/1.1\r\nHost: {target}\r\nConnection: close\r\n\r\n"
            s.sendall(req.encode())

        data = s.recv(4096)
        s.close()

        text = data.decode(errors="ignore").strip()
        return text if text else None
    except Exception:
        return None


def extract_http_bits(banner: str) -> Tuple[Optional[str], Optional[str]]:
    status = None
    server = None
    lines = banner.split("\n")
    if lines:
        status = lines[0].strip()
    for line in lines:
        if line.lower().startswith("server:"):
            server = line.strip()
            break
    return status, server


# --- Simple service guessing + risk flags -----------------------------------

def service_guess(port: int, banner: Optional[str]) -> str:
    # Port-based guess first (simple and effective)
    common = {
        21: "ftp",
        22: "ssh",
        23: "telnet",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        139: "netbios-ssn",
        143: "imap",
        443: "https",
        445: "smb",
        3306: "mysql",
        3389: "rdp",
        8000: "http-alt",
        8080: "http-alt",
    }
    svc = common.get(port, "unknown")

    # If banner looks like HTTP, override to http
    if banner and banner.startswith("HTTP/"):
        svc = "http"

    return svc


def risk_flags(port: int, svc: str, banner: Optional[str], http_server: Optional[str]) -> List[Dict[str, str]]:
    """
    Returns a list of findings: {severity, title, detail, recommendation}
    Beginner-friendly heuristic checks (non-exploitative).
    """
    findings: List[Dict[str, str]] = []

    def add(sev: str, title: str, detail: str, rec: str):
        findings.append({
            "severity": sev,
            "title": title,
            "detail": detail,
            "recommendation": rec
        })

    # Protocol exposure (port-based)
    if port == 23:
        add(
            "high",
            "Telnet exposed",
            "Telnet transmits credentials and data in plaintext.",
            "Disable Telnet and use SSH instead."
        )
    if port == 21:
        add(
            "medium",
            "FTP exposed",
            "FTP is often plaintext and commonly misconfigured.",
            "Disable if unused; otherwise prefer SFTP/FTPS and restrict access."
        )
    if port == 445:
        add(
            "medium",
            "SMB exposed",
            "SMB exposure can increase attack surface (lateral movement, misconfigurations).",
            "Restrict SMB to internal networks and ensure strong authentication + patching."
        )
    if port == 3389:
        add(
            "medium",
            "RDP exposed",
            "RDP exposure can be targeted for brute force and credential attacks.",
            "Restrict by VPN/IP allowlist, enable MFA, and monitor login attempts."
        )
    if port == 3306:
        add(
            "medium",
            "Database port exposed (MySQL)",
            "Databases should rarely be directly reachable from untrusted networks.",
            "Bind to localhost/internal network and enforce strong creds + least privilege."
        )

    # HTTP info disclosure
    if banner and banner.startswith("HTTP/"):
        if http_server:
            add(
                "low",
                "Server header disclosure",
                f"The service reveals server info: {http_server}",
                "Consider minimizing version disclosure (server tokens) or using a reverse proxy."
            )
        else:
            # Even without Server: header, HTTP presence is still a finding
            add(
                "info",
                "HTTP service detected",
                "HTTP responds to requests on this port.",
                "Ensure HTTPS where appropriate and keep the web stack updated."
            )

    # Very basic “dev server” hint
    if http_server and "SimpleHTTP" in http_server:
        add(
            "low",
            "Development HTTP server detected",
            "Python SimpleHTTP server is intended for development/testing, not hardened production.",
            "Avoid exposing dev servers; use a production-grade web server and restrict access."
        )

    return findings


# --- Scan worker ---------------------------------------

def scan_one(target: str, port: int, timeout: float) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "port": port,
        "open": False,
        "service": None,
        "banner_first_line": None,
        "http_status": None,
        "http_server": None,
        "findings": [],
    }

    if not scan_port(target, port, timeout):
        result["service"] = service_guess(port, None)
        return result

    result["open"] = True
    banner = grab_banner(target, port, timeout)

    http_status = None
    http_server = None
    first_line = None

    if banner:
        first_line = banner.split("\n", 1)[0].strip()
        if banner.startswith("HTTP/"):
            http_status, http_server = extract_http_bits(banner)

    svc = service_guess(port, banner)
    result["service"] = svc
    result["banner_first_line"] = first_line
    result["http_status"] = http_status
    result["http_server"] = http_server

    result["findings"] = risk_flags(port, svc, banner, http_server)

    return result


# --- Main -------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="MiniScanner: port scan + banner grab + basic risk flags (beginner-friendly)"
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP/hostname (e.g. 127.0.0.1)")
    parser.add_argument(
        "-p",
        "--ports",
        default="21,22,23,25,53,80,110,139,143,443,445,3306,3389,8000",
        help='Ports to scan. Examples: "80", "22,80,443", "1-1024", "1-1024,8080"',
    )
    parser.add_argument("--txt", help="Write a human-readable report to a TXT file (e.g. report.txt)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--workers", type=int, default=50, help="Number of threads (default: 50)")
    parser.add_argument("--out", help="Write results to JSON file (e.g. report.json)")

    args = parser.parse_args()
    ports = parse_ports(args.ports)

    print(f"\nScanning {args.target} ({len(ports)} ports) ...\n")

    started = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = [ex.submit(scan_one, args.target, p, args.timeout) for p in ports]
        for f in as_completed(futures):
            results.append(f.result())

    results.sort(key=lambda x: x["port"])

    # Terminal output (open ports + findings)
    open_count = 0
    finding_count = 0

    for r in results:
        port = r["port"]
        if not r["open"]:
            print(f"[-] {port}/tcp closed ({r['service']})")
            continue

        open_count += 1
        print(f"[+] {port}/tcp OPEN ({r['service']})")

        if r["http_status"]:
            print(f"    Banner: {r['http_status']}")
            if r["http_server"]:
                print(f"    {r['http_server']}")
        elif r["banner_first_line"]:
            print(f"    Banner: {r['banner_first_line']}")

        # Print findings (if any)
        for fnd in r["findings"]:
            finding_count += 1
            print(f"    [{fnd['severity'].upper()}] {fnd['title']}")
            print(f"      - {fnd['detail']}")
            print(f"      - Fix: {fnd['recommendation']}")

    ended = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    print(f"\nDone. Open ports: {open_count}/{len(ports)} | Findings: {finding_count}\n")

    if args.out:
        report = {
            "target": args.target,
            "started_utc": started,
            "ended_utc": ended,
            "ports_scanned": len(ports),
            "open_ports": open_count,
            "findings_total": finding_count,
            "results": results,
        }
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[+] Report saved to: {args.out}")


       # Save TXT report if requested
    if args.txt:
        # Collect open ports + findings summary
        open_ports = [r for r in results if r["open"]]

        sev_order = {"high": 3, "medium": 2, "low": 1, "info": 0}
        all_findings = []
        for r in results:
            for fnd in r.get("findings", []):
                all_findings.append({
                    "port": r["port"],
                    "service": r.get("service"),
                    **fnd
                })

        # Count severities
        sev_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for fnd in all_findings:
            s = fnd.get("severity", "info").lower()
            if s in sev_counts:
                sev_counts[s] += 1

        # Sort findings by severity then port
        all_findings.sort(key=lambda x: (-sev_order.get(x["severity"], 0), x["port"]))

        with open(args.txt, "w", encoding="utf-8") as f:
            f.write("MiniScanner Report\n")
            f.write("=" * 60 + "\n\n")
            f.write(f"Target: {args.target}\n")
            f.write(f"Scan started (UTC): {started}\n")
            f.write(f"Scan ended   (UTC): {ended}\n")
            f.write(f"Ports scanned: {len(ports)}\n")
            f.write(f"Open ports: {len(open_ports)}\n")
            f.write(
                "Findings (H/M/L/Info): "
                f"{sev_counts['high']}/{sev_counts['medium']}/{sev_counts['low']}/{sev_counts['info']}\n"
            )
            f.write("\n")

            f.write("Open Ports\n")
            f.write("-" * 60 + "\n")
            if not open_ports:
                f.write("None\n\n")
            else:
                for r in open_ports:
                    line = f"{r['port']}/tcp ({r.get('service','unknown')})"
                    if r.get("http_status"):
                        line += f"  |  {r['http_status']}"
                    elif r.get("banner_first_line"):
                        line += f"  |  {r['banner_first_line']}"
                    f.write(line + "\n")
                f.write("\n")

            f.write("Findings\n")
            f.write("-" * 60 + "\n")
            if not all_findings:
                f.write("No findings.\n")
            else:
                for fnd in all_findings:
                    sev = fnd.get("severity", "info").upper()
                    title = fnd.get("title", "Finding")
                    detail = fnd.get("detail", "")
                    rec = fnd.get("recommendation", "")
                    f.write(f"[{sev}] {title}\n")
                    f.write(f"Port: {fnd['port']}/tcp ({fnd.get('service','unknown')})\n")
                    if detail:
                        f.write(f"Detail: {detail}\n")
                    if rec:
                        f.write(f"Fix: {rec}\n")
                    f.write("\n")

        print(f"[+] TXT report saved to: {args.txt}")

if __name__ == "__main__":
    main()
