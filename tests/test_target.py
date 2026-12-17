import pytest

from ldap_check.target import TargetError, parse_target


def test_default_ports() -> None:
    assert parse_target("ldap://h").port == 389
    assert parse_target("ldaps://h").port == 636


def test_bare_host_with_port() -> None:
    t = parse_target("dc01.example.com:3268")
    assert (t.scheme, t.host, t.port) == ("ldap", "dc01.example.com", 3268)


def test_ipv6_literal() -> None:
    t = parse_target("ldaps://[2001:db8::5]")
    assert t.host == "2001:db8::5"
    assert t.url() == "ldaps://[2001:db8::5]:636"


def test_tls_mode() -> None:
    assert parse_target("ldaps://h").tls_mode == "LDAPS"
    assert parse_target("ldap://h", starttls=True).tls_mode == "StartTLS"
    assert not parse_target("ldap://h").uses_tls


@pytest.mark.parametrize("raw", ["http://h", "ldap://", "ldap://h:99999"])
def test_invalid(raw: str) -> None:
    with pytest.raises(TargetError):
        parse_target(raw)


def test_starttls_with_ldaps_rejected() -> None:
    with pytest.raises(TargetError):
        parse_target("ldaps://h", starttls=True)
