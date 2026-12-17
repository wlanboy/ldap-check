"""Parse the LDAP URL given on the command line."""

from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_PORTS = {"ldap": 389, "ldaps": 636}


class TargetError(ValueError):
    """The URL cannot be used as an LDAP target."""


@dataclass(frozen=True)
class Target:
    scheme: str
    host: str
    port: int
    starttls: bool

    @property
    def uses_tls(self) -> bool:
        return self.scheme == "ldaps" or self.starttls

    @property
    def tls_mode(self) -> str:
        if self.scheme == "ldaps":
            return "LDAPS"
        if self.starttls:
            return "StartTLS"
        return "keins"

    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"


def parse_target(raw: str, starttls: bool = False) -> Target:
    """Accept ldap://host[:port], ldaps://host[:port] or a bare host[:port]."""
    if "://" not in raw:
        raw = f"ldap://{raw}"
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in DEFAULT_PORTS:
        raise TargetError(f"Unbekanntes Schema '{parts.scheme}', erlaubt sind ldap:// und ldaps://")
    if not parts.hostname:
        raise TargetError(f"Kein Hostname in '{raw}'")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise TargetError(f"Ungültiger Port in '{raw}'") from exc
    if starttls and scheme == "ldaps":
        raise TargetError("StartTLS geht nur mit ldap://, ldaps:// verschlüsselt bereits")
    return Target(scheme=scheme, host=parts.hostname, port=port, starttls=starttls)
