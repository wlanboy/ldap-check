"""Routing and TCP reachability with a diagnosis of each failure mode."""

import errno
import shutil
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

from .report import Reporter, Status

# Ports tried after a timeout to tell "host unreachable" from "port filtered".
PROBE_PORTS = (389, 636, 3268, 22, 443, 80)


def family_of(ip: str) -> int:
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def _ip_route_get(ip: str) -> str | None:
    ip_cmd = shutil.which("ip")
    if not ip_cmd:
        return None
    try:
        out = subprocess.run(
            [ip_cmd, "route", "get", ip], capture_output=True, text=True, timeout=3, check=False
        )
    except OSError, subprocess.SubprocessError:
        return None
    return out.stdout.splitlines()[0].strip() if out.returncode == 0 and out.stdout else None


def check_route(rep: Reporter, ip: str, port: int) -> bool:
    """A UDP connect sends nothing but asks the kernel for a route and source address."""
    with socket.socket(family_of(ip), socket.SOCK_DGRAM) as s:
        try:
            s.connect((ip, port))
            source = s.getsockname()[0]
        except OSError as exc:
            if exc.errno == errno.ENETUNREACH:
                rep.add(
                    Status.FAIL,
                    f"Keine Route zu {ip}",
                    "Lokale Routing-Tabelle kennt das Zielnetz nicht. Fehlt das VPN, ein\n"
                    "Default-Gateway oder (bei IPv6) eine globale IPv6-Adresse?",
                    [f"connect(): {exc}"],
                )
            else:
                rep.add(Status.FAIL, f"Routing zu {ip} fehlgeschlagen: {exc}")
            return False
    route = _ip_route_get(ip)
    rep.add(Status.OK, f"Route vorhanden, Quelladresse {source}", details=[route] if route else None)
    return True


def _quick_probe(ip: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "offen"
    except ConnectionRefusedError:
        return "abgelehnt"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return exc.strerror or str(exc)


def _diagnose_timeout(rep: Reporter, ip: str, port: int, timeout: float) -> None:
    probe_timeout = min(2.0, timeout)
    ports = [p for p in PROBE_PORTS if p != port]
    with ThreadPoolExecutor(max_workers=len(ports)) as pool:
        found = pool.map(lambda p: _quick_probe(ip, p, probe_timeout), ports)
    results = dict(zip(ports, found, strict=True))
    answering = {p: r for p, r in results.items() if r in ("offen", "abgelehnt")}
    details = [f"Port {p}: {r}" for p, r in results.items()]
    if answering:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Timeout, der Host antwortet aber auf anderen Ports",
            "Der Host ist erreichbar, nur dieser Port wird verworfen (Firewall DROP,\n"
            "Security Group, Host-Firewall auf dem LDAP-Server oder Dienst lauscht nur lokal\n"
            "hinter einem Paketfilter).",
            details,
        )
    else:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Timeout, keine Antwort (SYN unbeantwortet)",
            "Pakete gehen verloren: Host aus, Firewall DROP auf dem Weg, falsches Routing\n"
            "(z. B. Rückweg asymmetrisch) oder die IP gehört zu keinem aktiven System.",
            details,
        )


def tcp_connect(rep: Reporter, ip: str, port: int, timeout: float) -> socket.socket | None:
    """Open a TCP connection, report the outcome and return the socket."""
    start = time.monotonic()
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except ConnectionRefusedError:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Verbindung abgelehnt (RST)",
            "Host erreichbar, aber auf dem Port lauscht nichts. LDAP-Dienst gestoppt,\n"
            "falscher Port (389 vs. 636) oder eine Firewall antwortet mit REJECT/tcp-reset.",
        )
        return None
    except TimeoutError:
        _diagnose_timeout(rep, ip, port, timeout)
        return None
    except OSError as exc:
        _report_os_error(rep, ip, port, exc)
        return None
    elapsed = time.monotonic() - start
    rep.add(Status.OK, f"TCP-Verbindung zu {ip}:{port} steht ({elapsed * 1000:.0f} ms)")
    return sock


def _report_os_error(rep: Reporter, ip: str, port: int, exc: OSError) -> None:
    code = exc.errno
    if code == errno.EHOSTUNREACH:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Host nicht erreichbar (EHOSTUNREACH)",
            "Im lokalen Netz antwortet niemand auf ARP/NDP, oder ein Router bzw. eine\n"
            "Firewall schickt ICMP 'host unreachable'/'administratively prohibited'.",
            [str(exc)],
        )
    elif code == errno.ENETUNREACH:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Netz nicht erreichbar (ENETUNREACH)",
            "Keine Route ins Zielnetz oder ein Router meldet 'network unreachable'.",
            [str(exc)],
        )
    elif code in (errno.EACCES, errno.EPERM):
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Lokal verboten ({errno.errorcode.get(code or 0, code)})",
            "Die lokale Firewall (iptables/nftables OUTPUT), SELinux/AppArmor oder eine\n"
            "Endpoint-Security-Software blockiert ausgehende Verbindungen.",
            [str(exc)],
        )
    elif code == errno.EADDRNOTAVAIL:
        rep.add(
            Status.FAIL,
            f"TCP {ip}:{port}: Keine passende lokale Adresse (EADDRNOTAVAIL)",
            "Typisch für IPv6 ohne globale Adresse oder erschöpfte lokale Ports.",
            [str(exc)],
        )
    else:
        rep.add(Status.FAIL, f"TCP {ip}:{port}: {exc.strerror or exc}", details=[repr(exc)])
