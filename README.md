# ldap-check

Prüft, ob ein LDAP-Server erreichbar ist, ohne sich anzumelden. Das Script geht Schicht für Schicht vor
und sagt bei einem Fehler, wo es hängt und was die wahrscheinliche Ursache ist.

```bash
uv run main.py ldaps://dc01.example.com
uv run main.py ldap://ldap.example.com --starttls --ca-file intern-ca.pem
uv run main.py ldaps://ldap.example.com --ip 10.0.0.7
```

Exit-Code: `0` erreichbar (Warnungen möglich), `1` mindestens ein Fehler, `2` falscher Aufruf.

## Was geprüft wird

| Schritt | Erkennt |
|---------|---------|
| DNS | NXDOMAIN, Resolver nicht erreichbar, Name ohne A/AAAA, langsame Auflösung, fehlender PTR |
| Routing | keine Route ins Zielnetz, gewählte Quelladresse und Interface (`ip route get`) |
| TCP | Port geschlossen (RST), Firewall DROP (Timeout), ICMP unreachable, lokale Firewall. Nach einem Timeout werden weitere Ports getestet, um „Host weg“ von „nur dieser Port gefiltert“ zu unterscheiden |
| StartTLS | Server kennt StartTLS nicht oder hat kein Zertifikat |
| TLS | unbekannte CA, selbstsigniert, abgelaufen (auch CA und Zwischenzertifikate), Hostname/IP passt nicht, unvollständige Kette, strikte X.509-Prüfung, alte TLS-Version, mTLS verlangt, Handshake-Timeout (MTU) |
| LDAP | anonymer Bind, RootDSE (Naming Contexts, Hersteller, SASL-Mechanismen, AD-Infos), `confidentialityRequired`, Verbindung ohne Antwort geschlossen, fremder Dienst auf dem Port (TLS, HTTP, SSH) |
| Port-Verwechslung | `ldaps://` auf einem Klartext-Port oder `ldap://` auf einem TLS-Port wird per Gegenprobe erkannt |

Löst ein Name auf mehrere Adressen auf, wird jede einzeln geprüft. Funktioniert nur ein Teil, gibt es eine
Warnung, mit eigenem Hinweis, wenn nur IPv6 betroffen ist.

Schlägt die Zertifikatsprüfung fehl, baut das Script eine zweite Verbindung ohne Prüfung auf. Es zeigt dann
das Zertifikat an und testet LDAP trotzdem weiter. Clients mit Zertifikatsprüfung scheitern in dem Fall
weiterhin.

## Optionen

| Option | Bedeutung |
|--------|-----------|
| `--starttls` | nach dem Verbinden per StartTLS verschlüsseln (nur mit `ldap://`) |
| `--ca-file PEM` | eigene CA statt System-Truststore |
| `--ip ADRESSE` | DNS überspringen und diese IP prüfen, mehrfach möglich. Der Hostname gilt weiter für SNI und Zertifikatsprüfung |
| `-4` / `-6` | nur IPv4 bzw. IPv6 |
| `-t SEKUNDEN` | Timeout pro Schritt, Standard 5 |
| `--first-only` | nur die erste aufgelöste Adresse prüfen |
| `--no-color` | keine Farben |

## Entwicklung

```bash
uv run pytest
uv run ruff check
uv run pyright
```

Das LDAP-Protokoll ist bewusst selbst implementiert (`ldap_proto.py`, kleiner BER-Codec für Bind, Suche auf
die RootDSE und StartTLS). Dadurch sieht das Script die rohen Antwortbytes und erkennt zum Beispiel einen
TLS-Alert, eine HTTP-Antwort oder ein SSH-Banner. Einzige Laufzeitabhängigkeit ist `cryptography`, um auch Zertifikate
auszulesen, die die Prüfung nicht bestehen.

## Testserver

`scripts/ldap-testserver.sh` startet OpenLDAP (`osixia/openldap:1.5.0`) mit LDAP auf Port 13389 und LDAPS
auf Port 13636. Beim ersten Start erzeugt das Script unter `.testserver/certs/` eine Test-CA und ein
Serverzertifikat für `ldap.example.org`, `localhost` und `127.0.0.1`.

```bash
scripts/ldap-testserver.sh start
uv run main.py ldaps://localhost:13636 --ca-file .testserver/certs/ca.crt
uv run main.py ldap://localhost:13389 --starttls --ca-file .testserver/certs/ca.crt
scripts/ldap-testserver.sh stop
```

Andere Ports setzt man über `LDAP_PORT` und `LDAPS_PORT`. Für eine neue CA löscht man `.testserver/`.
