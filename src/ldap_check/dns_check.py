"""Name resolution: forward lookup, reverse lookup and resolver hints."""

import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path

from .report import Reporter, Status

SLOW_DNS_SECONDS = 1.0

_GAI_HINTS: dict[int, tuple[str, str]] = {
    socket.EAI_NONAME: (
        "Name nicht auflösbar (NXDOMAIN oder unbekannter Host)",
        (
            "Tippfehler im Hostnamen? Kurzname ohne Domain und fehlende Suchdomain?\n"
            "Split-DNS: Ist der Name nur intern oder nur über VPN auflösbar?"
        ),
    ),
    socket.EAI_AGAIN: (
        "Temporärer DNS-Fehler (Timeout oder SERVFAIL)",
        (
            "DNS-Server nicht erreichbar oder antwortet nicht. Netzwerk/VPN prüfen,\n"
            "Nameserver in /etc/resolv.conf bzw. 'resolvectl status' kontrollieren."
        ),
    ),
    socket.EAI_FAIL: (
        "Nicht behebbarer DNS-Fehler",
        "Der Nameserver hat die Anfrage endgültig abgelehnt (z. B. REFUSED, DNSSEC-Fehler).",
    ),
}
if hasattr(socket, "EAI_NODATA"):
    _GAI_HINTS[socket.EAI_NODATA] = (
        "Name existiert, hat aber keine A/AAAA-Einträge",
        "Eventuell gibt es nur einen CNAME ins Leere oder nur andere Record-Typen.",
    )
if hasattr(socket, "EAI_ADDRFAMILY"):
    _GAI_HINTS[socket.EAI_ADDRFAMILY] = (
        "Keine Adresse in der gewünschten Adressfamilie",
        "Mit -4/-6 wurde eine Familie erzwungen, für die es keinen Eintrag gibt.",
    )


def _nameservers() -> list[str]:
    try:
        lines = Path("/etc/resolv.conf").read_text().splitlines()
    except OSError:
        return []
    return [line.split()[1] for line in lines if line.startswith("nameserver") and len(line.split()) > 1]


def _getaddrinfo(host: str, port: int, family: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


def _reverse(ip: str) -> str | None:
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def resolve(rep: Reporter, host: str, port: int, family: int, timeout: float) -> list[str]:
    """Resolve host and report on it. Returns the addresses to test, empty on failure."""
    rep.section("DNS")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None

    if literal is not None:
        rep.add(Status.INFO, f"{host} ist eine IP-Adresse, keine DNS-Auflösung nötig")
        if (
            literal.version == 4
            and family == socket.AF_INET6
            or literal.version == 6
            and family == socket.AF_INET
        ):
            rep.add(Status.FAIL, "IP-Adresse passt nicht zur erzwungenen Adressfamilie (-4/-6)")
            return []
        name = _reverse(host)
        if name:
            rep.add(Status.INFO, f"PTR {host} → {name}")
        return [str(literal)]

    if "." not in host and host != "localhost":
        rep.add(
            Status.INFO,
            f"'{host}' ist ein Kurzname, die Auflösung hängt von der Suchdomain ab",
        )

    start = time.monotonic()
    pool = ThreadPoolExecutor(max_workers=1)
    future = pool.submit(_getaddrinfo, host, port, family)
    try:
        addresses = future.result(timeout=max(timeout, 10.0))
    except FutureTimeout:
        pool.shutdown(wait=False)
        rep.add(
            Status.FAIL,
            "DNS-Auflösung hängt (keine Antwort vom Resolver)",
            "DNS-Server nicht erreichbar, Firewall blockiert Port 53?",
            [f"Nameserver laut /etc/resolv.conf: {', '.join(_nameservers()) or 'keine'}"],
        )
        return []
    except socket.gaierror as exc:
        pool.shutdown(wait=False)
        text, hint = _GAI_HINTS.get(exc.errno or 0, (f"DNS-Fehler: {exc.strerror}", None))
        rep.add(
            Status.FAIL,
            f"{host}: {text}",
            hint,
            [
                f"getaddrinfo: {exc}",
                f"Nameserver laut /etc/resolv.conf: {', '.join(_nameservers()) or 'keine'}",
            ],
        )
        return []
    except UnicodeError as exc:
        pool.shutdown(wait=False)
        rep.add(Status.FAIL, f"Ungültiger Hostname '{host}': {exc}")
        return []
    pool.shutdown(wait=False)
    elapsed = time.monotonic() - start

    rep.add(Status.OK, f"{host} → {', '.join(addresses)} ({elapsed * 1000:.0f} ms)")
    if elapsed > SLOW_DNS_SECONDS:
        rep.add(
            Status.WARN,
            f"DNS-Auflösung langsam ({elapsed:.1f} s)",
            "Erster Nameserver antwortet evtl. nicht und der Resolver fällt auf den nächsten zurück.",
        )

    for ip in addresses:
        name = _reverse(ip)
        if name:
            rep.add(Status.INFO, f"PTR {ip} → {name}")
        else:
            rep.add(Status.INFO, f"Kein PTR-Eintrag für {ip} (für LDAP egal, für Kerberos/GSSAPI nicht)")
    return addresses
