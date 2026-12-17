"""TLS handshake, failure diagnosis and certificate inspection."""

import datetime as dt
import ipaddress
import socket
import ssl
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa
from cryptography.x509.oid import NameOID

from .report import Reporter, Status
from .target import Target

EXPIRY_WARN_DAYS = 30
OLD_VERSIONS = ("SSLv3", "TLSv1", "TLSv1.1")
_STRICT_MARKERS = ("key usage", "key identifier", "basic constraints", "critical", "empty subject")

_VERIFY_HINTS: dict[int, tuple[str, str]] = {
    9: (
        "Zertifikat ist noch nicht gültig",
        "Systemzeit auf Client oder Server prüfen (NTP), oder das Zertifikat wurde zu früh ausgerollt.",
    ),
    10: (
        "Zertifikat ist abgelaufen",
        "Zertifikat auf dem LDAP-Server erneuern. Systemzeit des Clients ebenfalls prüfen.",
    ),
    18: (
        "Selbstsigniertes Zertifikat",
        "Das Zertifikat mit --ca-file als vertrauenswürdig angeben oder ein CA-signiertes ausrollen.",
    ),
    19: (
        "Selbstsignierte CA in der Kette ist nicht vertrauenswürdig",
        "Die interne Root-CA mit --ca-file angeben oder in den System-Truststore aufnehmen.",
    ),
    20: (
        "Aussteller-Zertifikat lokal nicht gefunden",
        (
            "Interne CA fehlt im Truststore (--ca-file), oder der Server liefert die\n"
            "Zwischenzertifikate nicht mit."
        ),
    ),
    21: (
        "Erstes Zertifikat lässt sich nicht verifizieren",
        "Der Server liefert vermutlich das Zwischenzertifikat nicht mit (unvollständige Kette).",
    ),
    23: ("Zertifikat wurde widerrufen", "Neues Zertifikat auf dem Server einspielen."),
    26: (
        "Zertifikat ist nicht für TLS-Server-Authentifizierung zugelassen",
        "Extended Key Usage 'serverAuth' fehlt im Zertifikat.",
    ),
    62: (
        "Hostname passt nicht zum Zertifikat",
        (
            "Den Namen verwenden, der im Zertifikat (SAN) steht, oder das Zertifikat um den\n"
            "verwendeten Namen erweitern. Typisch: Zugriff per Load-Balancer-Name oder Alias."
        ),
    ),
    64: (
        "IP-Adresse passt nicht zum Zertifikat",
        (
            "Beim Zugriff per IP muss die IP als SAN (IP Address) im Zertifikat stehen.\n"
            "Besser den DNS-Namen aus dem Zertifikat verwenden."
        ),
    ),
}

_REASON_HINTS: list[tuple[tuple[str, ...], str, str]] = [
    (
        ("WRONG_VERSION_NUMBER", "PACKET_LENGTH_TOO_LONG", "HTTP_REQUEST", "RECORD_LAYER_FAILURE"),
        "Gegenstelle spricht kein TLS",
        (
            "Auf dem Port läuft vermutlich Klartext-LDAP: ldap:// (ggf. mit --starttls) statt ldaps:// nutzen\n"
            "oder den richtigen LDAPS-Port (meist 636) angeben."
        ),
    ),
    (
        ("UNSUPPORTED_PROTOCOL", "PROTOCOL_VERSION", "NO_PROTOCOLS_AVAILABLE", "VERSION_TOO_LOW"),
        "Keine gemeinsame TLS-Version",
        (
            "Der Server bietet vermutlich nur TLS 1.0/1.1 an, die der Client ablehnt. Server auf\n"
            "TLS 1.2/1.3 umstellen."
        ),
    ),
    (
        ("CERTIFICATE_REQUIRED",),
        "Server verlangt ein Client-Zertifikat (mTLS)",
        "Dieser Check sendet kein Client-Zertifikat.",
    ),
    (
        ("UNRECOGNIZED_NAME",),
        "Server kennt den per SNI gesendeten Namen nicht",
        "Den Hostnamen verwenden, für den der Server bzw. Load Balancer konfiguriert ist.",
    ),
    (
        ("KEY_TOO_SMALL", "MD_TOO_WEAK", "DH_KEY_TOO_SMALL", "UNSAFE_LEGACY_RENEGOTIATION"),
        "Server nutzt zu schwache Kryptografie",
        (
            "Die lokale OpenSSL-Policy lehnt Schlüssellänge, Hash oder DH-Parameter ab.\n"
            "Zertifikat/Konfiguration auf dem Server modernisieren."
        ),
    ),
    (
        ("HANDSHAKE_FAILURE", "NO_SHARED_CIPHER", "NO_CIPHERS_AVAILABLE", "INSUFFICIENT_SECURITY"),
        "TLS-Handshake abgelehnt",
        "Keine gemeinsame Cipher-Suite, oder der Server verlangt ein Client-Zertifikat.",
    ),
]


def make_context(ca_file: str | None) -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ca_file)


def lenient_context() -> ssl.SSLContext:
    """Accept anything, including old protocols, to inspect what the server offers."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ValueError, ssl.SSLError:
        pass
    return ctx


EOF_HINT = (
    "Mögliche Ursachen: Server verlangt ein Client-Zertifikat (mTLS), kein TLS auf diesem\n"
    "Port, auf dem Server ist kein Zertifikat konfiguriert, SNI-Name unbekannt oder eine\n"
    "Firewall/IPS bricht TLS ab."
)


def describe_failure(exc: Exception, target: Target) -> tuple[str, str | None, list[str]]:
    """Map a handshake exception to (message, hint, details)."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        code = exc.verify_code
        message = exc.verify_message or "Zertifikatsprüfung fehlgeschlagen"
        text, hint = _VERIFY_HINTS.get(code, (message, None))
        if code not in _VERIFY_HINTS and any(k in message.lower() for k in _STRICT_MARKERS):
            text = f"Zertifikat verletzt die strikte X.509-Prüfung: {message}"
            hint = (
                "Python ab 3.13 und aktuelle OpenSSL-Clients prüfen strikt (VERIFY_X509_STRICT).\n"
                "Ältere Clients akzeptieren das evtl. noch. Zertifikat/CA mit korrekten Erweiterungen\n"
                "(keyUsage, basicConstraints, Key Identifier) neu ausstellen."
            )
        if code == 62 and _is_ip(target.host):
            text, hint = _VERIFY_HINTS[64]
        return text, hint, [f"OpenSSL: {exc.verify_message} (Code {code})"]
    if isinstance(exc, TimeoutError):
        return (
            "Handshake-Timeout, der Server antwortet nicht auf ClientHello",
            (
                "Der Dienst spricht kein TLS und wartet auf Klartext, oder größere Pakete gehen\n"
                "verloren (MTU/PMTU-Blackhole, VPN, Middlebox)."
            ),
            [],
        )
    if isinstance(exc, (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionResetError, BrokenPipeError)):
        return "Server hat die Verbindung während des Handshakes beendet", EOF_HINT, [repr(exc)]
    if isinstance(exc, ssl.SSLError):
        reason = exc.reason or str(exc)
        for keys, text, hint in _REASON_HINTS:
            if any(k in reason for k in keys):
                return text, hint, [f"OpenSSL: {exc}"]
        return f"Fehler {reason}", None, [str(exc)]
    return f"Verbindungsfehler im Handshake: {exc}", None, [repr(exc)]


def handshake(
    rep: Reporter, sock: socket.socket, target: Target, ctx: ssl.SSLContext, timeout: float
) -> tuple[ssl.SSLSocket | None, bool]:
    """Run the verified handshake. Returns (socket, failed_only_on_certificate)."""
    sock.settimeout(timeout)
    try:
        tls = ctx.wrap_socket(sock, server_hostname=target.host)
    except OSError as exc:  # ssl.SSLError and TimeoutError are OSError subclasses
        text, hint, details = describe_failure(exc, target)
        rep.add(Status.FAIL, f"TLS: {text}", hint, details)
        return None, isinstance(exc, ssl.SSLCertVerificationError)

    version = tls.version() or "?"
    cipher = tls.cipher()
    cipher_text = cipher[0] if cipher else "?"
    rep.add(Status.OK, f"TLS-Handshake erfolgreich, Zertifikat gültig ({version}, {cipher_text})")
    if version in OLD_VERSIONS:
        rep.add(Status.WARN, f"Veraltete TLS-Version {version}", "Server auf TLS 1.2/1.3 umstellen.")
    report_chain(rep, tls.get_verified_chain(), target)
    return tls, False


def unverified_handshake(
    rep: Reporter, sock: socket.socket, target: Target, timeout: float
) -> ssl.SSLSocket | None:
    """Second attempt without verification, only to look at what the server presents."""
    sock.settimeout(timeout)
    try:
        tls = lenient_context().wrap_socket(sock, server_hostname=target.host)
    except OSError as exc:
        text, hint, details = describe_failure(exc, target)
        rep.add(Status.INFO, f"Auch ohne Zertifikatsprüfung kein TLS möglich: {text}", hint, details)
        return None
    version = tls.version() or "?"
    cipher = tls.cipher()
    rep.add(
        Status.INFO,
        f"Ohne Zertifikatsprüfung klappt der Handshake ({version}, {cipher[0] if cipher else '?'})",
    )
    if version in OLD_VERSIONS:
        rep.add(Status.WARN, f"Server handelt nur {version} aus", "Server auf TLS 1.2/1.3 umstellen.")
    report_chain(rep, tls.get_unverified_chain() or [], target)
    return tls


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _name(name: x509.Name) -> str:
    return name.rfc4514_string() or "(leer)"


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    names = [f"DNS:{n}" for n in ext.get_values_for_type(x509.DNSName)]
    names += [f"IP:{ip}" for ip in ext.get_values_for_type(x509.IPAddress)]
    return names


def _key_text(cert: x509.Certificate) -> tuple[str, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}", None
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}", None
    return type(key).__name__, None


def report_chain(rep: Reporter, chain: list[bytes], target: Target) -> None:
    if not chain:
        rep.add(Status.WARN, "Server hat kein Zertifikat geliefert")
        return
    certs = [x509.load_der_x509_certificate(c) for c in chain]
    leaf = certs[0]
    now = dt.datetime.now(dt.UTC)
    not_before = leaf.not_valid_before_utc
    not_after = leaf.not_valid_after_utc
    days_left = (not_after - now).days
    key_text, rsa_bits = _key_text(leaf)
    sig = leaf.signature_hash_algorithm.name if leaf.signature_hash_algorithm else "?"
    sans = _sans(leaf)

    details = [
        f"Subject:  {_name(leaf.subject)}",
        f"Issuer:   {_name(leaf.issuer)}",
        f"SAN:      {', '.join(sans) if sans else '(keine)'}",
        f"Gültig:   {not_before:%Y-%m-%d} bis {not_after:%Y-%m-%d} (noch {days_left} Tage)",
        f"Schlüssel: {key_text}, Signatur {sig}",
    ]
    for i, cert in enumerate(certs[1:], start=1):
        details.append(f"Kette[{i}]: {_name(cert.subject)}")
        details.append(f"          gültig bis {cert.not_valid_after_utc:%Y-%m-%d}")
    rep.add(Status.INFO, f"Serverzertifikat ({len(certs)} Zertifikat(e) in der Kette)", details=details)

    if not_after < now:
        rep.add(Status.FAIL, f"Zertifikat seit {-days_left} Tagen abgelaufen")
    elif days_left < EXPIRY_WARN_DAYS:
        rep.add(Status.WARN, f"Zertifikat läuft in {days_left} Tagen ab")
    if not_before > now:
        rep.add(Status.FAIL, "Zertifikat ist noch nicht gültig", "Systemzeit prüfen (NTP).")
    for cert in certs[1:]:
        if cert.not_valid_after_utc < now:
            rep.add(
                Status.FAIL,
                f"CA-/Zwischenzertifikat abgelaufen am {cert.not_valid_after_utc:%Y-%m-%d}: {_name(cert.subject)}",
                "Das Serverzertifikat selbst ist ggf. gültig, aber die Kette nicht.\n"
                "Neue CA bzw. neues Zwischenzertifikat auf dem Server hinterlegen.",
            )
    if not sans:
        rep.add(
            Status.WARN,
            "Zertifikat hat keine Subject Alternative Names",
            "Moderne Clients ignorieren den CN und brechen die Hostnamenprüfung ab.",
        )
    if rsa_bits is not None and rsa_bits < 2048:
        rep.add(Status.WARN, f"RSA-Schlüssel nur {rsa_bits} Bit")
    if sig in ("sha1", "md5"):
        rep.add(Status.WARN, f"Zertifikat ist mit {sig.upper()} signiert")
    if len(certs) == 1 and leaf.issuer != leaf.subject:
        rep.add(
            Status.INFO,
            "Server liefert nur das Serverzertifikat ohne Zwischenzertifikate",
            "Funktioniert nur, wenn der Client die Zwischen-CA selbst kennt.",
        )
    cn = leaf.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if cn and not sans and str(cn[0].value).lower() != target.host.lower():
        rep.add(Status.INFO, f"CN '{cn[0].value}' weicht vom Hostnamen '{target.host}' ab")
