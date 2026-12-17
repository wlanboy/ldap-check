import socket
import threading

import pytest

from ldap_check import ldap_proto as lp


def _result(op_tag: int, code: int, diag: str = "") -> bytes:
    return lp.sequence(lp.integer(code, tag=0x0A), lp.octets(""), lp.octets(diag), tag=op_tag)


def test_length_encoding_short_and_long() -> None:
    assert lp.tlv(0x04, b"a") == b"\x04\x01a"
    long = lp.tlv(0x04, b"x" * 300)
    assert long[:4] == b"\x04\x82\x01\x2c"


def test_integer_encoding_keeps_sign_bit_clear() -> None:
    assert lp.integer(0) == b"\x02\x01\x00"
    assert lp.integer(127) == b"\x02\x01\x7f"
    assert lp.integer(128) == b"\x02\x02\x00\x80"


def test_bind_request_matches_reference_bytes() -> None:
    # Anonymous simple bind, messageID 1, as sent by ldapsearch -x
    assert lp.bind_request(1) == bytes.fromhex("300c020101600702010304008000")


def test_starttls_request_contains_oid() -> None:
    raw = lp.starttls_request(1)
    assert lp.STARTTLS_OID.encode() in raw
    tag, _, end = lp.parse_tlv(raw)
    assert tag == 0x30 and end == len(raw)


def test_parse_bind_response() -> None:
    raw = lp.message(2, _result(lp.BIND_RESPONSE, 13, "TLS required"))
    resp = lp.parse_message(raw)
    assert resp.message_id == 2
    assert resp.result is not None
    assert resp.result.code == 13
    assert resp.result.diagnostic == "TLS required"


def test_parse_search_entry() -> None:
    attr = lp.sequence(lp.octets("namingContexts"), lp.sequence(lp.octets("dc=example,dc=org"), tag=0x31))
    entry = lp.sequence(lp.octets(""), lp.sequence(attr), tag=lp.SEARCH_RESULT_ENTRY)
    resp = lp.parse_message(lp.message(3, entry))
    assert resp.attributes == {"namingContexts": ["dc=example,dc=org"]}


def test_parse_rejects_truncated() -> None:
    with pytest.raises(lp.ProtocolError):
        lp.parse_message(b"\x30\x10\x02\x01")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b"\x15\x03\x03\x00\x02\x02\x46", "TLS"),
        (b"HTTP/1.1 400 Bad Request", "HTTP"),
        (b"SSH-2.0-OpenSSH_9.6", "SSH"),
        (b"\x00\x01", "Unbekannt"),
    ],
)
def test_describe_foreign_bytes(raw: bytes, expected: str) -> None:
    assert expected in lp.describe_foreign_bytes(raw)


def _serve_once(payload: bytes) -> tuple[int, threading.Thread]:
    srv = socket.create_server(("127.0.0.1", 0))
    port = srv.getsockname()[1]

    def run() -> None:
        conn, _ = srv.accept()
        with conn, srv:
            conn.recv(1024)
            conn.sendall(payload)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread


def test_read_message_over_socket() -> None:
    port, thread = _serve_once(lp.message(2, _result(lp.BIND_RESPONSE, 0)))
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(lp.bind_request(2))
        resp = lp.read_message(sock)
    thread.join(2)
    assert resp.op_tag == lp.BIND_RESPONSE
    assert resp.result is not None and resp.result.code == 0


def test_read_message_detects_foreign_protocol() -> None:
    port, thread = _serve_once(b"HTTP/1.1 400 Bad Request\r\n\r\n")
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(lp.bind_request(1))
        with pytest.raises(lp.ProtocolError) as info:
            lp.read_message(sock)
    thread.join(2)
    assert info.value.raw.startswith(b"HTTP/")


def test_read_message_reports_closed_connection() -> None:
    port, thread = _serve_once(b"")
    with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
        sock.sendall(lp.bind_request(1))
        with pytest.raises(lp.ConnectionClosed):
            lp.read_message(sock)
    thread.join(2)
