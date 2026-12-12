#!/usr/bin/env python3
"""
The-WiFi-Master - Defensive WiFi, LAN & Router Security Analyzer
Author  : V4MPIR3 (https://github.com/muhammadshourov404)
Version : 1.0.0
License : MIT (Open Source)
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime

# ANSI Colors
RED = "\033[1;31m"
GREEN = "\033[1;32m"
CYAN = "\033[1;36m"
YELLOW = "\033[1;33m"
GRAY = "\033[0;90m"
WHITE = "\033[1;37m"
RESET = "\033[0m"

VERSION = "1.0.0"
AUTHOR = "V4MPIR3"
GITHUB = "https://github.com/muhammadshourov404"

ROUTER_PORTS = {
    21: ("FTP", "HIGH", "Unencrypted file transfer exposed. Disable if unused."),
    22: ("SSH", "INFO", "Encrypted remote shell. Ensure strong password/key auth."),
    23: ("Telnet", "CRITICAL", "Plaintext admin protocol! Disable immediately & use SSH/HTTPS."),
    53: ("DNS", "INFO", "Local DNS resolver running on router."),
    80: ("HTTP", "MEDIUM", "Unencrypted Web Admin! Login credentials travel in plaintext over WiFi."),
    443: ("HTTPS", "GOOD", "Encrypted Web Admin interface."),
    445: ("SMB", "MEDIUM", "Router file-sharing exposed on LAN. Restrict access & disable SMBv1."),
    1900: ("UPnP", "MEDIUM", "UPnP allows devices to open firewall ports automatically. Disable if not needed."),
    7547: ("TR-069", "HIGH", "ISP remote management port open. Known target for router exploits."),
    8080: ("HTTP-Alt", "MEDIUM", "Alternate unencrypted Web Admin/Proxy port."),
    8443: ("HTTPS-Alt", "GOOD", "Alternate encrypted Web Admin port."),
}


def show_banner():
    banner = rf"""{CYAN}
 __        ___ _____ _   __  __           _            
 \ \      / (_)  ___(_) |  \/  | __ _ ___| |_ ___ _ __ 
  \ \ /\ / /| | |_  | | | |\/| |/ _` / __| __/ _ \ '__|
   \ V  V / | |  _| | | | |  | | (_| \__ \ ||  __/ |   
    \_/\_/  |_|_|   |_| |_|  |_|\__,_|___/\__\___|_|   {RESET}{RED}v{VERSION}{RESET}
{GRAY}──────────────────────────────────────────────────────────{RESET}
 {GREEN}[+] Author  :{RESET} {RED}{AUTHOR}{RESET} ({CYAN}{GITHUB}{RESET})
 {GREEN}[+] Purpose :{RESET} {WHITE}Defensive WiFi, LAN & Router Security Auditor{RESET}
 {YELLOW}[!] Notice  :{RESET} {WHITE}100% Real Diagnostics • Authorized Networks Only{RESET}
{GRAY}──────────────────────────────────────────────────────────{RESET}"""
    print(banner)


def run_cmd(cmd: list[str], timeout: float = 4.0) -> tuple[bool, str]:
    if not shutil.which(cmd[0]):
        return False, "command_not_found"
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if res.returncode == 0:
            return True, res.stdout.strip()
        return False, res.stderr.strip()
    except subprocess.TimeoutExpired:
        return False, "timeout"
    except Exception as e:
        return False, str(e)


def get_local_network_info() -> dict:
    info = {
        "local_ip": "N/A",
        "gateway": "N/A",
        "interface": "N/A",
        "dns": [],
        "public_ip": "N/A",
        "isp": "N/A",
        "location": "N/A",
    }

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            info["local_ip"] = s.getsockname()[0]
    except Exception:
        pass

    ok, out = run_cmd(["ip", "route", "show", "default"], timeout=3.0)
    if ok and out:
        m_gw = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        m_dev = re.search(r"dev (\S+)", out)
        if m_gw:
            info["gateway"] = m_gw.group(1)
        if m_dev:
            info["interface"] = m_dev.group(1)

    if info["gateway"] == "N/A" and info["local_ip"] != "N/A":
        parts = info["local_ip"].split(".")
        if len(parts) == 4:
            info["gateway"] = f"{parts[0]}.{parts[1]}.{parts[2]}.1"

    for prop in ("net.dns1", "net.dns2"):
        ok, dns_val = run_cmd(["getprop", prop], timeout=2.0)
        if ok and dns_val and dns_val not in info["dns"]:
            info["dns"].append(dns_val)
    if not info["dns"] and os.path.exists("/etc/resolv.conf"):
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8") as f:
                for line in f:
                    if line.strip().startswith("nameserver"):
                        ip = line.split()[1].strip()
                        if ip not in info["dns"]:
                            info["dns"].append(ip)
        except Exception:
            pass

    try:
        req = urllib.request.Request("https://ipinfo.io/json", headers={"User-Agent": f"The-WiFi-Master/{VERSION}"})
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            info["public_ip"] = data.get("ip", "N/A")
            info["isp"] = data.get("org", "N/A")
            city = data.get("city", "")
            country = data.get("country", "")
            info["location"] = f"{city}, {country}".strip(", ") or "N/A"
    except Exception:
        pass

    return info


def freq_to_band_channel(freq_mhz: int) -> str:
    if 2412 <= freq_mhz <= 2484:
        ch = 14 if freq_mhz == 2484 else (freq_mhz - 2407) // 5
        return f"2.4 GHz (Ch {ch})"
    elif 5180 <= freq_mhz <= 5885:
        ch = (freq_mhz - 5000) // 5
        return f"5 GHz (Ch {ch})"
    return f"{freq_mhz} MHz"


def rssi_quality(rssi: int) -> tuple[str, str]:
    pct = max(0, min(100, 2 * (rssi + 100)))
    if rssi >= -55:
        return f"{pct}% (Excellent)", GREEN
    elif rssi >= -70:
        return f"{pct}% (Good)", CYAN
    elif rssi >= -80:
        return f"{pct}% (Fair)", YELLOW
    return f"{pct}% (Weak)", RED


def get_termux_wifi_info() -> tuple[bool, dict | str]:
    ok, out = run_cmd(["termux-wifi-connectioninfo"], timeout=4.0)
    if not ok:
        return False, out
    try:
        return True, json.loads(out)
    except Exception:
        return False, "invalid_json"


def get_neighbor_macs() -> dict[str, str]:
    macs = {}
    ok, out = run_cmd(["ip", "neigh"], timeout=3.0)
    if ok and out:
        for line in out.splitlines():
            m = re.match(r"(\d+\.\d+\.\d+\.\d+).*lladdr\s+([0-9a-fA-F:]{17})", line)
            if m:
                macs[m.group(1)] = m.group(2).upper()
    return macs


def probe_host(ip: str, timeout: float = 0.6) -> tuple[str, str] | None:
    alive = False
    try:
        res = subprocess.run(["ping", "-c", "1", "-W", "1", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
        if res.returncode == 0:
            alive = True
    except Exception:
        pass

    if not alive:
        for port in (80, 443, 22, 445, 8080, 62078):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(timeout)
                    if s.connect_ex((ip, port)) == 0:
                        alive = True
                        break
            except Exception:
                pass

    if not alive:
        return None

    hostname = "Unknown"
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    return ip, hostname


def scan_lan_devices(local_ip: str, gateway: str) -> list[dict]:
    base_ip = local_ip if local_ip != "N/A" else gateway
    if base_ip == "N/A":
        return []

    net = ipaddress.IPv4Network(f"{base_ip}/24", strict=False)
    hosts = [str(h) for h in net.hosts()]
    discovered = []
    lock = threading.Lock()

    def worker(ip: str):
        res = probe_host(ip)
        if res:
            with lock:
                discovered.append(res)

    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        ex.map(worker, hosts)

    macs = get_neighbor_macs()
    devices = []
    for ip, hostname in sorted(discovered, key=lambda x: ipaddress.IPv4Address(x[0])):
        role = "Device"
        if ip == gateway:
            role = "Router / Gateway"
        elif ip == local_ip:
            role = "This Phone (You)"
        devices.append({
            "ip": ip,
            "hostname": hostname,
            "mac": macs.get(ip, "Restricted (Android)"),
            "role": role,
        })
    return devices


def audit_router(gateway: str) -> tuple[list[dict], str]:
    if gateway == "N/A":
        return [], ""

    findings = []
    lock = threading.Lock()

    def check_port(port: int):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(1.2)
                if s.connect_ex((gateway, port)) == 0:
                    svc, sev, advice = ROUTER_PORTS[port]
                    with lock:
                        findings.append({
                            "port": port,
                            "service": svc,
                            "severity": sev,
                            "advice": advice,
                        })
        except Exception:
            pass

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        ex.map(check_port, ROUTER_PORTS.keys())

    router_server = ""
    if any(f["port"] == 80 for f in findings):
        try:
            req = urllib.request.Request(f"http://{gateway}", method="HEAD")
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                router_server = resp.headers.get("Server", "")
        except Exception:
            pass

    findings.sort(key=lambda x: x["port"])
    return findings, router_server


def classify_wifi_security(caps: str) -> tuple[str, str, str, str]:
    c = caps.upper()
    has_wps = "WPS" in c
    wps_note = " + WPS Enabled (Disable WPS!)" if has_wps else ""

    if "WEP" in c:
        return "WEP", "CRITICAL RISK", RED, f"Broken encryption! Upgrade to WPA2/WPA3 immediately.{wps_note}"
    elif "WPA3" in c or "SAE" in c:
        return "WPA3", "EXCELLENT", GREEN, f"Strongest modern WiFi security.{wps_note}"
    elif "WPA2" in c:
        return "WPA2", "GOOD", CYAN, f"Secure if using a strong passphrase.{wps_note}"
    elif "WPA" in c:
        return "WPA (Legacy)", "HIGH RISK", YELLOW, f"Outdated TKIP encryption. Upgrade to WPA2/WPA3.{wps_note}"
    else:
        return "OPEN (None)", "CRITICAL RISK", RED, "No encryption! All traffic is visible in plaintext."


def scan_nearby_wifi() -> tuple[bool, list[dict] | str]:
    ok, out = run_cmd(["termux-wifi-scaninfo"], timeout=6.0)
    if not ok:
        return False, out
    try:
        nets = json.loads(out)
        parsed = []
        for n in nets:
            ssid = n.get("ssid") or "<Hidden SSID>"
            bssid = n.get("bssid", "N/A")
            rssi = n.get("rssi", -100)
            freq = n.get("frequency_mhz", 0)
            caps = n.get("capabilities", "")
            sec_type, risk, color, advice = classify_wifi_security(caps)
            parsed.append({
                "ssid": ssid,
                "bssid": bssid,
                "rssi": rssi,
                "band": freq_to_band_channel(freq) if freq else "N/A",
                "security": sec_type,
                "risk": risk,
                "color": color,
                "advice": advice,
            })
        parsed.sort(key=lambda x: x["rssi"], reverse=True)
        return True, parsed
    except Exception:
        return False, "invalid_json"


def generate_wifi_qr():
    print(f"\n{WHITE}[*] SAFE WiFi QR CODE GENERATOR{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    try:
        import qrcode
    except ImportError:
        print(f" {YELLOW}[!] 'qrcode' library not installed.{RESET}")
        print(f" {CYAN}[*]{RESET} Run: {WHITE}pip install qrcode{RESET} and try again.")
        return

    ssid = input(f" {CYAN}Enter your WiFi Name (SSID): {RESET}").strip()
    if not ssid:
        print(f" {RED}[✘] SSID cannot be empty.{RESET}")
        return
    sec = input(f" {CYAN}Security Type (WPA / WEP / nopass) [WPA]: {RESET}").strip().upper() or "WPA"
    if sec not in ("WPA", "WEP", "NOPASS"):
        sec = "WPA"
    password = ""
    if sec != "NOPASS":
        password = input(f" {CYAN}Enter WiFi Password: {RESET}")

    payload = f"WIFI:T:{'nopass' if sec == 'NOPASS' else sec};S:{ssid};P:{password};;"
    qr = qrcode.QRCode(border=2)
    qr.add_data(payload)
    qr.make(fit=True)
    print(f"\n{GREEN}[✔] Scan this QR Code to connect to '{ssid}':{RESET}\n")
    qr.print_ascii(invert=True)


def main():
    parser = argparse.ArgumentParser(
        prog="wifi-master",
        description=f"The-WiFi-Master v{VERSION} - Defensive WiFi, LAN & Router Auditor by {AUTHOR}",
    )
    parser.add_argument("--qr", action="store_true", help="Generate a WiFi QR code from your SSID & password")
    parser.add_argument("--no-lan", action="store_true", help="Skip LAN connected devices scan")
    parser.add_argument("--no-nearby", action="store_true", help="Skip nearby WiFi security audit")
    parser.add_argument("-o", "--output", help="Save full diagnostic report to JSON file")
    parser.add_argument("-v", "--version", action="version", version=f"The-WiFi-Master {VERSION} by {AUTHOR}")

    args = parser.parse_args()
    show_banner()

    if args.qr:
        generate_wifi_qr()
        return

    report = {"tool": f"The-WiFi-Master v{VERSION}", "author": AUTHOR, "timestamp": datetime.now().isoformat()}

    # 1. Network & IP Diagnostics
    print(f"\n{WHITE}[1] CONNECTED NETWORK & IP DIAGNOSTICS{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    net = get_local_network_info()
    report["network"] = net
    print(f" {CYAN}•{RESET} Local IP       : {GREEN}{net['local_ip']}{RESET} (Interface: {WHITE}{net['interface']}{RESET})")
    print(f" {CYAN}•{RESET} Router Gateway : {YELLOW}{net['gateway']}{RESET}")
    print(f" {CYAN}•{RESET} DNS Servers    : {WHITE}{', '.join(net['dns']) if net['dns'] else 'N/A'}{RESET}")
    print(f" {CYAN}•{RESET} Public IP      : {CYAN}{net['public_ip']}{RESET}")
    print(f" {CYAN}•{RESET} ISP / Org      : {WHITE}{net['isp']}{RESET} ({GRAY}{net['location']}{RESET})")

    # 2. Connected WiFi Radio Info (Termux:API)
    print(f"\n{WHITE}[2] CONNECTED WiFi RADIO & SIGNAL DETAILS{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    ok_wifi, wifi_info = get_termux_wifi_info()
    report["wifi_radio"] = wifi_info if ok_wifi else None
    if ok_wifi and isinstance(wifi_info, dict):
        ssid = wifi_info.get("ssid", "N/A")
        bssid = wifi_info.get("bssid", "N/A")
        rssi = wifi_info.get("rssi", -100)
        freq = wifi_info.get("frequency_mhz", 0)
        speed = wifi_info.get("link_speed_mbps", "N/A")
        qual_str, qual_col = rssi_quality(rssi)
        print(f" {CYAN}•{RESET} WiFi SSID      : {GREEN}{ssid}{RESET}")
        print(f" {CYAN}•{RESET} Router BSSID   : {WHITE}{bssid}{RESET}")
        print(f" {CYAN}•{RESET} Signal / Range : {qual_col}{rssi} dBm — {qual_str}{RESET}")
        print(f" {CYAN}•{RESET} Band / Channel : {WHITE}{freq_to_band_channel(freq) if freq else 'N/A'}{RESET}")
        print(f" {CYAN}•{RESET} Link Speed     : {CYAN}{speed} Mbps{RESET}")
    else:
        print(f" {YELLOW}[i] Live radio metrics unavailable ({wifi_info}).{RESET}")
        print(f" {GRAY}    Tip: Install 'Termux:API' app (F-Droid) & grant Location permission for SSID/RSSI.{RESET}")

    # 3. LAN Connected Devices Discovery
    if not args.no_lan:
        print(f"\n{WHITE}[3] LAN CONNECTED DEVICES DISCOVERY (/24 Subnet){RESET}")
        print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
        print(f" {CYAN}[*]{RESET} Probing local subnet for active devices...")
        devices = scan_lan_devices(net["local_ip"], net["gateway"])
        report["lan_devices"] = devices
        print(f" {GREEN}[✔]{RESET} Found {CYAN}{len(devices)}{RESET} active device(s) on your network:\n")
        print(f" {WHITE}{'IP ADDRESS':<16} {'ROLE':<19} {'MAC / HOSTNAME'}{RESET}")
        print(f" {GRAY}{'─'*55}{RESET}")
        for d in devices:
            role_col = YELLOW if "Router" in d["role"] else (GREEN if "You" in d["role"] else WHITE)
            extra = d["hostname"] if d["hostname"] != "Unknown" else d["mac"]
            print(f" {CYAN}{d['ip']:<16}{RESET} {role_col}{d['role']:<19}{RESET} {GRAY}{extra}{RESET}")

    # 4. Router Security Posture Audit
    print(f"\n{WHITE}[4] ROUTER / GATEWAY SECURITY POSTURE AUDIT{RESET}")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
    findings, router_srv = audit_router(net["gateway"])
    report["router_audit"] = findings
    if router_srv:
        print(f" {CYAN}•{RESET} Router Web Server : {YELLOW}{router_srv}{RESET}")
    if not findings:
        print(f" {GREEN}[✔] No risky management ports exposed on Gateway ({net['gateway']}).{RESET}")
    else:
        for f_item in findings:
            sev = f_item["severity"]
            col = RED if sev in ("CRITICAL", "HIGH") else (YELLOW if sev == "MEDIUM" else GREEN)
            print(f" {col}[{sev:<8}]{RESET} Port {WHITE}{f_item['port']}/{f_item['service']:<9}{RESET} -> {GRAY}{f_item['advice']}{RESET}")

    # 5. Nearby WiFi Security Posture (Passive Read-Only)
    if not args.no_nearby:
        print(f"\n{WHITE}[5] NEARBY WiFi SECURITY CLASSIFIER (Passive Audit){RESET}")
        print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}")
        ok_scan, nearby = scan_nearby_wifi()
        if ok_scan and isinstance(nearby, list):
            report["nearby_wifi"] = nearby
            print(f" {GREEN}[✔]{RESET} Detected {CYAN}{len(nearby)}{RESET} nearby WiFi network(s):\n")
            for n in nearby[:15]:
                print(f" {n['color']}[{n['risk']:<13}]{RESET} {WHITE}{n['ssid']:<20}{RESET} {CYAN}{n['security']:<12}{RESET} {GRAY}({n['rssi']} dBm | {n['band']}){RESET}")
                if n["risk"] != "EXCELLENT":
                    print(f"                  {GRAY}↳ {n['advice']}{RESET}")
        else:
            print(f" {YELLOW}[i] Nearby WiFi scan unavailable ({nearby}).{RESET}")
            print(f" {GRAY}    Tip: Enable GPS/Location & install 'Termux:API' app to classify nearby WiFi security.{RESET}")

    print(f"\n{GRAY}──────────────────────────────────────────────────────────{RESET}")
    print(f" {GREEN}[✔] Audit Complete!{RESET} Tip: Run {CYAN}wifi-master --qr{RESET} to generate a WiFi QR code.")
    print(f"{GRAY}──────────────────────────────────────────────────────────{RESET}\n")

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4)
            print(f" {GREEN}[✔] Full JSON report saved to:{RESET} {WHITE}{args.output}{RESET}\n")
        except OSError as e:
            print(f" {RED}[✘] Could not save report: {e}{RESET}\n")


if __name__ == "__main__":
    main()
