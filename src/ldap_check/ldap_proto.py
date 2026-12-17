"""Minimal LDAPv3 BER codec: just enough for anonymous bind, RootDSE search and StartTLS.

Hand-written on purpose: every byte on the wire is under our control, so an
unexpected answer (TLS alert, HTTP, SSH banner, garbage) can be named precisely.
"""

import socket
import ssl
from dataclasses import dataclass, field

STARTTLS_OID = "1.3.6.1.4.1.1466.20037"
NOTICE_OF_DISCONNECTION_OID = "1.3.6.1.4.1.1466.20036"
MAX_MESSAGE_SIZE = 4 * 1024 * 1024

# Protocol op tags (APPLICATION class)
BIND_RESPONSE = 0x61
SEARCH_RESULT_ENTRY = 0x64
SEARCH_RESULT_DONE = 0x65
SEARCH_RESULT_REFERENCE = 0x73
EXTENDED_RESPONSE = 0x78

RESULT_CODES = {
    0: "success",
    1: "operationsError",
    2: "protocolError",
    3: "timeLimitExceeded",
    4: "sizeLimitExceeded",
    7: "authMethodNotSupported",
    8: "strongerAuthRequired",
    10: "referral",
    11: "adminLimitExceeded",
    12: "unavailableCriticalExtension",
    13: "confidentialityRequired",
    32: "noSuchObject",
    34: "invalidDNSyntax",
    48: "inappropriateAuthentication",
    49: "invalidCredentials",
    50: "insufficientAccessRights",
    51: "busy",
    52: "unavailable",
    53: "unwillingToPerform",
    80: "other",
}


def result_name(code: int) -> str:
    return f"{code} ({RESULT_CODES.get(code, 'unbekannt')})"


# ---------------------------------------------------------------- encoding


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def integer(value: int, tag: int = 0x02) -> bytes:
    size = max(1, (value.bit_length() + 8) // 8)
    return tlv(tag, value.to_bytes(size, "big", signed=True))


def octets(value: str | bytes, tag: int = 0x04) -> bytes:
    return tlv(tag, value.encode() if isinstance(value, str) else value)


def boolean(value: bool) -> bytes:
    return tlv(0x01, b"\xff" if value else b"\x00")


def sequence(*parts: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b"".join(parts))


def message(message_id: int, op: bytes) -> bytes:
    return sequence(integer(message_id), op)


def bind_request(message_id: int, dn: str = "", password: str = "") -> bytes:
    op = sequence(integer(3), octets(dn), octets(password, tag=0x80), tag=0x60)
    return message(message_id, op)


def search_rootdse_request(message_id: int, attributes: list[str], time_limit: int = 10) -> bytes:
    op = sequence(
        octets(""),  # baseObject: RootDSE
        integer(0, tag=0x0A),  # scope: baseObject
        integer(0, tag=0x0A),  # derefAliases: never
        integer(0),  # sizeLimit
        integer(time_limit),  # timeLimit
        boolean(False),  # typesOnly
        octets("objectClass", tag=0x87),  # filter: (objectClass=*)
        sequence(*(octets(a) for a in attributes)),
        tag=0x63,
    )
    return message(message_id, op)


def starttls_request(message_id: int) -> bytes:
    return message(message_id, sequence(octets(STARTTLS_OID, tag=0x80), tag=0x77))


def unbind_request(message_id: int) -> bytes:
    return message(message_id, tlv(0x42, b""))


# ---------------------------------------------------------------- decoding


class ProtocolError(Exception):
    """The peer sent something that is not a valid LDAP message."""

    def __init__(self, text: str, raw: bytes = b"") -> None:
        super().__init__(text)
        self.raw = raw


class ConnectionClosed(Exception):
    """The peer closed the connection before a complete message arrived."""


def parse_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Return (tag, content, next_position)."""
    if pos + 2 > len(data):
        raise ProtocolError("BER-Element abgeschnitten", data)
    tag = data[pos]
    first = data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > len(data):
            raise ProtocolError("Ungültige BER-Längenangabe", data)
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ProtocolError("BER-Element abgeschnitten", data)
    return tag, data[pos:end], end


def parse_children(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    pos = 0
    while pos < len(data):
        tag, content, pos = parse_tlv(data, pos)
        items.append((tag, content))
    return items


def _int(content: bytes) -> int:
    return int.from_bytes(content, "big", signed=True) if content else 0


@dataclass
class LdapResult:
    code: int
    matched_dn: str
    diagnostic: str
    response_name: str | None = None


@dataclass
class Response:
    message_id: int
    op_tag: int
    result: LdapResult | None = None
    dn: str | None = None
    attributes: dict[str, list[str]] = field(default_factory=dict)


def _parse_result(children: list[tuple[int, bytes]]) -> LdapResult:
    if len(children) < 3:
        raise ProtocolError("LDAPResult unvollständig")
    result = LdapResult(
        code=_int(children[0][1]),
        matched_dn=children[1][1].decode(errors="replace"),
        diagnostic=children[2][1].decode(errors="replace"),
    )
    for tag, content in children[3:]:
        if tag == 0x8A:
            result.response_name = content.decode(errors="replace")
    return result


def parse_message(raw: bytes) -> Response:
    tag, content, _ = parse_tlv(raw)
    if tag != 0x30:
        raise ProtocolError("LDAPMessage ist keine SEQUENCE", raw)
    children = parse_children(content)
    if len(children) < 2 or children[0][0] != 0x02:
        raise ProtocolError("LDAPMessage ohne messageID", raw)
    resp = Response(message_id=_int(children[0][1]), op_tag=children[1][0])
    op = children[1][1]
    if resp.op_tag in (BIND_RESPONSE, SEARCH_RESULT_DONE, EXTENDED_RESPONSE):
        resp.result = _parse_result(parse_children(op))
    elif resp.op_tag == SEARCH_RESULT_ENTRY:
        entry = parse_children(op)
        resp.dn = entry[0][1].decode(errors="replace")
        for _, attr in parse_children(entry[1][1]) if len(entry) > 1 else []:
            parts = parse_children(attr)
            name = parts[0][1].decode(errors="replace")
            values = [v.decode(errors="replace") for _, v in parse_children(parts[1][1])]
            resp.attributes[name] = values
    return resp


# ---------------------------------------------------------------- socket I/O


def _recv_exact(sock: socket.socket | ssl.SSLSocket, n: int, received: bytearray) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            received.extend(buf)
            raise ConnectionClosed(bytes(received))
        buf.extend(chunk)
    received.extend(buf)
    return bytes(buf)


def read_message(sock: socket.socket | ssl.SSLSocket) -> Response:
    """Read exactly one LDAPMessage from the socket."""
    received = bytearray()
    head = _recv_exact(sock, 2, received)
    if head[0] != 0x30:
        # Not LDAP. Grab whatever else is already waiting for the diagnosis.
        try:
            sock.settimeout(0.5)
            received.extend(sock.recv(256))
        except OSError:
            pass
        raise ProtocolError("Antwort ist keine LDAP-Nachricht", bytes(received))
    first = head[1]
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4:
            raise ProtocolError("Ungültige BER-Längenangabe", bytes(received))
        length = int.from_bytes(_recv_exact(sock, count, received), "big")
    if length > MAX_MESSAGE_SIZE:
        raise ProtocolError(f"LDAP-Nachricht unplausibel groß ({length} Bytes)", bytes(received))
    _recv_exact(sock, length, received)
    return parse_message(bytes(received))


def describe_foreign_bytes(raw: bytes) -> str:
    """Guess what kind of service answered instead of LDAP."""
    if len(raw) >= 2 and raw[0] in (0x15, 0x16) and raw[1] == 0x03:
        return "TLS-Record: der Port erwartet TLS, also ldaps:// statt ldap:// verwenden"
    if raw.startswith(b"HTTP/"):
        return "HTTP-Antwort: auf dem Port läuft ein Webserver oder Proxy"
    if raw.startswith(b"SSH-"):
        return "SSH-Banner: auf dem Port läuft ein SSH-Server"
    if raw[:3] in (b"220", b"+OK", b"* O"):
        return "Text-Banner (SMTP/POP3/IMAP o. ä.): kein LDAP-Dienst"
    return "Unbekanntes Protokoll"


def hexdump(raw: bytes, limit: int = 48) -> str:
    part = raw[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in part)
    more = " …" if len(raw) > limit else ""
    return f"{part.hex(' ')}{more}  |{text}|"
