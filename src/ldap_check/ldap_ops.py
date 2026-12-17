"""LDAP-level checks: StartTLS, anonymous bind and the RootDSE."""

import socket
import ssl
import time

from . import ldap_proto as lp
from .report import Reporter, Status

ROOTDSE_ATTRIBUTES = [
    "namingContexts",
    "defaultNamingContext",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
    "supportedExtension",
    "supportedControl",
    "vendorName",
    "vendorVersion",
    "dnsHostName",
    "serverName",
    "domainFunctionality",
    "isGlobalCatalogReady",
    "isSynchronized",
    "currentTime",
    "subschemaSubentry",
    "+",
]

Sock = socket.socket | ssl.SSLSocket


def _send_and_read(sock: Sock, data: bytes, expect_id: int) -> lp.Response:
    sock.sendall(data)
    while True:
        resp = lp.read_message(sock)
        if resp.message_id == 0 and resp.op_tag == lp.EXTENDED_RESPONSE:
            return resp  # Notice of Disconnection, handled by the caller
        if resp.message_id == expect_id:
            return resp


def _report_io_error(rep: Reporter, step: str, exc: Exception, encrypted: bool) -> None:
    """Translate the ways an LDAP exchange can die into findings."""
    if isinstance(exc, TimeoutError):
        rep.add(
            Status.FAIL,
            f"{step}: keine Antwort (Timeout)",
            "TCP steht, aber es kommt keine LDAP-Antwort. Ursachen: der Port erwartet TLS\n"
            "(ldaps:// verwenden), ein anderer Dienst lauscht auf dem Port, ein Proxy/Load Balancer\n"
            "ohne Backend, oder ein überlasteter Server.",
        )
    elif isinstance(exc, lp.ConnectionClosed):
        raw = exc.args[0] if exc.args else b""
        hint = (
            "Der Server schließt Verbindungen ohne Antwort. Mögliche Ursachen: Port erwartet TLS\n"
            "(ldaps://), IP-basierte Zugriffsbeschränkung (tcp_wrappers, olcSecurity, AD-Policy),\n"
            "oder ein Load Balancer ohne gesundes Backend."
        )
        if encrypted:
            hint = (
                "Der Server schließt die TLS-Verbindung ohne Antwort. Möglich: Zugriffsbeschränkung\n"
                "oder der Server lehnt die Client-IP ab."
            )
        rep.add(
            Status.FAIL,
            f"{step}: Server hat die Verbindung ohne Antwort geschlossen",
            hint,
            [f"Empfangen: {lp.hexdump(raw)}"] if raw else None,
        )
    elif isinstance(exc, lp.ProtocolError):
        rep.add(
            Status.FAIL,
            f"{step}: {exc}",
            lp.describe_foreign_bytes(exc.raw),
            [f"Empfangen: {lp.hexdump(exc.raw)}"] if exc.raw else None,
        )
    elif isinstance(exc, ConnectionResetError):
        rep.add(
            Status.FAIL,
            f"{step}: Verbindung vom Server zurückgesetzt (RST)",
            "Der Dienst lehnt die Anfrage hart ab. Oft: Port erwartet TLS, oder Firewall/IPS\n"
            "beendet die Verbindung nach dem ersten Datenpaket.",
        )
    else:
        rep.add(Status.FAIL, f"{step}: {exc}", details=[repr(exc)])


def _report_disconnect_notice(rep: Reporter, step: str, resp: lp.Response) -> bool:
    if resp.message_id == 0 and resp.result is not None:
        rep.add(
            Status.FAIL,
            f"{step}: Server hat die Verbindung beendet (Notice of Disconnection)",
            f"Ergebnis {lp.result_name(resp.result.code)}: {resp.result.diagnostic or '-'}",
        )
        return True
    return False


def starttls(rep: Reporter, sock: socket.socket, timeout: float) -> bool:
    sock.settimeout(timeout)
    try:
        resp = _send_and_read(sock, lp.starttls_request(1), 1)
    except (OSError, lp.ProtocolError, lp.ConnectionClosed) as exc:
        _report_io_error(rep, "StartTLS", exc, encrypted=False)
        return False
    if _report_disconnect_notice(rep, "StartTLS", resp):
        return False
    result = resp.result
    if result is None:
        rep.add(Status.FAIL, "StartTLS: unerwartete Antwort vom Server")
        return False
    if result.code == 0:
        rep.add(Status.OK, "StartTLS vom Server angenommen")
        return True
    hints = {
        2: "Der Server kennt die StartTLS-Erweiterung nicht.",
        1: "Die Verbindung ist bereits verschlüsselt oder der Zustand passt nicht.",
        52: "StartTLS ist vorgesehen, aber auf dem Server ist kein Zertifikat konfiguriert.",
        53: "Der Server verweigert StartTLS (z. B. nicht konfiguriert).",
    }
    rep.add(
        Status.FAIL,
        f"StartTLS abgelehnt: {lp.result_name(result.code)}",
        hints.get(result.code),
        [f"Diagnose: {result.diagnostic}"] if result.diagnostic else None,
    )
    return False


def anonymous_bind(rep: Reporter, sock: Sock, timeout: float, encrypted: bool) -> bool:
    """Returns False when the connection is no longer usable."""
    sock.settimeout(timeout)
    start = time.monotonic()
    try:
        resp = _send_and_read(sock, lp.bind_request(2), 2)
    except (OSError, lp.ProtocolError, lp.ConnectionClosed) as exc:
        _report_io_error(rep, "Anonymer Bind", exc, encrypted)
        return False
    elapsed = time.monotonic() - start
    if _report_disconnect_notice(rep, "Anonymer Bind", resp):
        return False
    result = resp.result
    if resp.op_tag != lp.BIND_RESPONSE or result is None:
        rep.add(Status.FAIL, "Anonymer Bind: Antwort ist keine BindResponse")
        return False
    diag = [f"Diagnose: {result.diagnostic}"] if result.diagnostic else None
    if result.code == 0:
        rep.add(Status.OK, f"LDAP antwortet, anonymer Bind erlaubt ({elapsed * 1000:.0f} ms)", details=diag)
    elif result.code == 13:
        rep.add(
            Status.WARN,
            "LDAP antwortet, verlangt aber Verschlüsselung (confidentialityRequired)",
            "ldaps:// oder --starttls verwenden.",
            diag,
        )
    elif result.code == 2:
        rep.add(
            Status.FAIL,
            "LDAP antwortet mit protocolError auf einen LDAPv3-Bind",
            "Server spricht nur LDAPv2 oder ist kein vollwertiger LDAP-Server.",
            diag,
        )
    else:
        rep.add(
            Status.INFO,
            f"LDAP antwortet, anonymer Bind nicht erlaubt: {lp.result_name(result.code)}",
            "Für die Erreichbarkeit unkritisch, echte Abfragen brauchen ein Login.",
            diag,
        )
    return True


def read_rootdse(rep: Reporter, sock: Sock, timeout: float, encrypted: bool) -> dict[str, list[str]] | None:
    sock.settimeout(timeout)
    start = time.monotonic()
    entry: dict[str, list[str]] = {}
    try:
        sock.sendall(lp.search_rootdse_request(3, ROOTDSE_ATTRIBUTES, int(timeout)))
        while True:
            resp = lp.read_message(sock)
            if _report_disconnect_notice(rep, "RootDSE", resp):
                return None
            if resp.message_id != 3:
                continue
            if resp.op_tag == lp.SEARCH_RESULT_ENTRY:
                entry.update(resp.attributes)
            elif resp.op_tag == lp.SEARCH_RESULT_DONE:
                break
    except (OSError, lp.ProtocolError, lp.ConnectionClosed) as exc:
        _report_io_error(rep, "RootDSE", exc, encrypted)
        return None
    elapsed = time.monotonic() - start
    result = resp.result
    code = result.code if result else -1
    diag = [f"Diagnose: {result.diagnostic}"] if result and result.diagnostic else None
    if code != 0:
        hint = {
            13: "Server verlangt Verschlüsselung: ldaps:// oder --starttls verwenden.",
            1: "Anonyme Suche nicht erlaubt (bei AD üblich außer für die RootDSE).",
            50: "ACL verbietet anonymes Lesen der RootDSE.",
            53: "Server verweigert anonyme Operationen.",
        }.get(code)
        status = Status.WARN if code in (1, 13, 50, 53) else Status.FAIL
        rep.add(status, f"RootDSE nicht lesbar: {lp.result_name(code)}", hint, diag)
        return None
    if not entry:
        rep.add(
            Status.WARN,
            f"RootDSE leer ({elapsed * 1000:.0f} ms)",
            "Der Server antwortet, gibt anonym aber keine Attribute heraus (ACL).",
        )
        return entry
    rep.add(Status.OK, f"RootDSE gelesen ({elapsed * 1000:.0f} ms)", details=_rootdse_details(entry))
    return entry


def _first(entry: dict[str, list[str]], key: str) -> str | None:
    for k, v in entry.items():
        if k.lower() == key.lower() and v:
            return v[0]
    return None


def _all(entry: dict[str, list[str]], key: str) -> list[str]:
    for k, v in entry.items():
        if k.lower() == key.lower():
            return v
    return []


def _rootdse_details(entry: dict[str, list[str]]) -> list[str]:
    lines: list[str] = []
    vendor = " ".join(filter(None, [_first(entry, "vendorName"), _first(entry, "vendorVersion")]))
    if _first(entry, "defaultNamingContext") or _first(entry, "dnsHostName"):
        vendor = vendor or "Microsoft Active Directory"
    if vendor:
        lines.append(f"Server:          {vendor}")
    if host := _first(entry, "dnsHostName"):
        lines.append(f"dnsHostName:     {host}")
    if versions := _all(entry, "supportedLDAPVersion"):
        lines.append(f"LDAP-Versionen:  {', '.join(versions)}")
    for ctx in _all(entry, "namingContexts"):
        lines.append(f"namingContext:   {ctx}")
    if default := _first(entry, "defaultNamingContext"):
        lines.append(f"defaultNC:       {default}")
    if mechs := _all(entry, "supportedSASLMechanisms"):
        lines.append(f"SASL:            {', '.join(mechs)}")
    if gc := _first(entry, "isGlobalCatalogReady"):
        lines.append(f"Global Catalog:  {gc}")
    if sync := _first(entry, "isSynchronized"):
        lines.append(f"isSynchronized:  {sync}")
    return lines


def assess_rootdse(rep: Reporter, entry: dict[str, list[str]], encrypted: bool) -> None:
    extensions = _all(entry, "supportedExtension")
    if not encrypted:
        if lp.STARTTLS_OID in extensions:
            rep.add(
                Status.WARN,
                "Verbindung ist unverschlüsselt, der Server kann aber StartTLS",
                "Mit --starttls prüfen, ob der TLS-Teil funktioniert.",
            )
        else:
            rep.add(Status.WARN, "Verbindung ist unverschlüsselt (Klartext-LDAP)")
    if (sync := _first(entry, "isSynchronized")) and sync.upper() == "FALSE":
        rep.add(
            Status.WARN,
            "Domain Controller meldet isSynchronized=FALSE",
            "Der DC hat die Replikation noch nicht abgeschlossen.",
        )


def unbind(sock: Sock) -> None:
    try:
        sock.settimeout(1)
        sock.sendall(lp.unbind_request(4))
    except OSError:
        pass
