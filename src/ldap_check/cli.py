"""Command line entry point: runs all checks for every resolved address."""

import argparse
import ipaddress
import socket
import ssl
import sys

from . import crosscheck, ldap_ops, network, tls_check
from .dns_check import resolve
from .report import Reporter, Status
from .target import Target, TargetError, parse_target


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ldap-check",
        description="Prüft die Erreichbarkeit eines LDAP-Servers ohne Login: DNS, Routing, "
        "Firewall, TLS und LDAP-Protokoll.",
        epilog="Beispiele:\n"
        "  uv run main.py ldaps://dc01.example.com\n"
        "  uv run main.py ldap://ldap.example.com --starttls --ca-file intern-ca.pem\n"
        "  uv run main.py 10.0.0.5:389 -4\n"
        "  uv run main.py ldaps://ldap.example.com --ip 10.0.0.7",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", help="ldap://host[:port], ldaps://host[:port] oder host[:port]")
    parser.add_argument("--starttls", action="store_true", help="nach dem Verbinden auf TLS umschalten")
    parser.add_argument("--ca-file", help="CA-Zertifikat(e) im PEM-Format statt System-Truststore")
    parser.add_argument("-t", "--timeout", type=float, default=5.0, help="Timeout pro Schritt in Sekunden")
    family = parser.add_mutually_exclusive_group()
    family.add_argument("-4", dest="family", action="store_const", const=socket.AF_INET, help="nur IPv4")
    family.add_argument("-6", dest="family", action="store_const", const=socket.AF_INET6, help="nur IPv6")
    parser.add_argument(
        "--ip",
        action="append",
        metavar="ADRESSE",
        help="diese IP statt DNS verwenden (mehrfach möglich), Hostname gilt weiter für TLS",
    )
    parser.add_argument("--first-only", action="store_true", help="nur die erste aufgelöste Adresse prüfen")
    parser.add_argument("--no-color", action="store_true", help="keine Farben ausgeben")
    parser.set_defaults(family=socket.AF_UNSPEC)
    return parser


def check_address(rep: Reporter, target: Target, ip: str, ctx: ssl.SSLContext | None, timeout: float) -> bool:
    """Run route, TCP, TLS and LDAP checks against one IP. Returns True if LDAP answered."""
    rep.section(ip)
    if not network.check_route(rep, ip, target.port):
        return False
    sock = network.tcp_connect(rep, ip, target.port, timeout)
    if sock is None:
        return False

    conn: socket.socket | ssl.SSLSocket = sock
    encrypted = False
    verified = True
    try:
        if target.starttls and not ldap_ops.starttls(rep, sock, timeout):
            return False
        if ctx is not None:
            tls, cert_error = tls_check.handshake(rep, sock, target, ctx, timeout)
            if tls is None and cert_error:
                verified = False
                tls = _retry_unverified(rep, target, ip, timeout)
            if tls is None:
                if not cert_error and not target.starttls:
                    _explain_plain_port(rep, target, ip, timeout)
                return False
            conn = tls
            encrypted = True

        if not ldap_ops.anonymous_bind(rep, conn, timeout, encrypted):
            if not encrypted:
                _explain_tls_port(rep, target, ip, timeout)
            return False
        entry = ldap_ops.read_rootdse(rep, conn, timeout, encrypted)
        if entry is not None:
            ldap_ops.assess_rootdse(rep, entry, encrypted)
        ldap_ops.unbind(conn)
        if not verified:
            rep.add(
                Status.INFO,
                "LDAP-Prüfung lief über eine ungeprüfte TLS-Verbindung",
                "Clients mit Zertifikatsprüfung scheitern weiterhin am TLS-Fehler oben.",
            )
        return verified
    finally:
        conn.close()
        sock.close()


def _explain_plain_port(rep: Reporter, target: Target, ip: str, timeout: float) -> None:
    if crosscheck.speaks_plain_ldap(ip, target.port, timeout):
        rep.add(
            Status.FAIL,
            f"Port {target.port} spricht Klartext-LDAP, kein LDAPS",
            f"ldap://{target.host}:{target.port} (ggf. mit --starttls) verwenden oder den LDAPS-Port (meist 636).",
        )


def _explain_tls_port(rep: Reporter, target: Target, ip: str, timeout: float) -> None:
    if version := crosscheck.speaks_tls(ip, target.port, target.host, timeout):
        rep.add(
            Status.FAIL,
            f"Port {target.port} erwartet TLS ({version}), kein Klartext-LDAP",
            f"ldaps://{target.host}:{target.port} verwenden.",
        )


def _retry_unverified(rep: Reporter, target: Target, ip: str, timeout: float) -> ssl.SSLSocket | None:
    """Reconnect quietly and handshake without verification to inspect the server."""
    try:
        sock = socket.create_connection((ip, target.port), timeout=timeout)
    except OSError as exc:
        rep.add(Status.INFO, f"Zweiter Verbindungsaufbau für die Zertifikatsanalyse gescheitert: {exc}")
        return None
    if target.starttls:
        quiet = Reporter(color=False, stream=_NullStream())
        if not ldap_ops.starttls(quiet, sock, timeout):
            sock.close()
            return None
    tls = tls_check.unverified_handshake(rep, sock, target, timeout)
    if tls is None:
        sock.close()
    return tls


class _NullStream:
    def write(self, _: str) -> int:
        return 0

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        target = parse_target(args.url, args.starttls)
    except TargetError as exc:
        print(f"Fehler: {exc}", file=sys.stderr)
        return 2

    ctx: ssl.SSLContext | None = None
    if target.uses_tls:
        try:
            ctx = tls_check.make_context(args.ca_file)
        except (OSError, ssl.SSLError) as exc:
            print(f"Fehler: CA-Datei '{args.ca_file}' nicht lesbar: {exc}", file=sys.stderr)
            return 2

    rep = Reporter(color=False if args.no_color else None)
    rep.header(f"LDAP-Check {target.url()}  (TLS: {target.tls_mode}, Timeout {args.timeout:g} s)")

    if args.ip:
        try:
            addresses = [str(ipaddress.ip_address(a)) for a in args.ip]
        except ValueError as exc:
            print(f"Fehler: {exc}", file=sys.stderr)
            return 2
        rep.section("DNS")
        rep.add(Status.SKIP, f"Übersprungen, feste Adressen per --ip: {', '.join(addresses)}")
    else:
        addresses = resolve(rep, target.host, target.port, args.family, args.timeout)
    if args.first_only:
        addresses = addresses[:1]

    results = {ip: check_address(rep, target, ip, ctx, args.timeout) for ip in addresses}

    if len(results) > 1:
        rep.section("Gesamt")
        good = [ip for ip, ok in results.items() if ok]
        if len(good) == len(results):
            rep.add(Status.OK, f"Alle {len(results)} Adressen funktionieren")
        elif good:
            bad = [ip for ip, ok in results.items() if not ok]
            hint = "Clients, die eine fehlerhafte Adresse erwischen, laufen in Fehler oder Timeouts."
            if all(":" in ip for ip in bad) and not any(":" in ip for ip in good):
                hint = (
                    "Nur IPv6 ist betroffen. Clients mit IPv6-Präferenz warten erst auf den Timeout.\n"
                    "AAAA-Eintrag entfernen oder IPv6-Pfad/Firewall reparieren."
                )
            rep.add(Status.WARN, f"Nur {len(good)} von {len(results)} Adressen funktionieren", hint)

    return rep.summary()


if __name__ == "__main__":
    sys.exit(main())
