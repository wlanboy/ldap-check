"""Quiet probes with the opposite protocol to explain a scheme/port mix-up."""

import socket

from . import ldap_proto as lp
from .tls_check import lenient_context


def speaks_plain_ldap(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            sock.sendall(lp.bind_request(1))
            return lp.read_message(sock).op_tag == lp.BIND_RESPONSE
    except OSError, lp.ProtocolError, lp.ConnectionClosed:
        return False


def speaks_tls(ip: str, port: int, host: str, timeout: float) -> str | None:
    """Return the negotiated TLS version, or None if the port does not speak TLS."""
    try:
        with (
            socket.create_connection((ip, port), timeout=timeout) as sock,
            lenient_context().wrap_socket(sock, server_hostname=host) as tls,
        ):
            return tls.version()
    except OSError:
        return None
