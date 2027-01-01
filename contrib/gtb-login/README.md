# Zammad mit GTB-Anmeldung

Zammad läuft hier unverändert aus dem offiziellen Image und lässt sich normal aktualisieren. Angemeldet wird mit der
GTB-App statt mit einem Passwort. Hinein kommt nur, wen ein Hauptbenutzer freigegeben hat.

Der Dienst `gtb-login` ist für Zammad ein Anmeldedienst nach OpenID Connect. Er stammt aus
[ThkRepos/yuvomi](https://github.com/ThkRepos/yuvomi/tree/main/deploy/gtb-login) und braucht nur Node, keine Pakete.

1. Auf der Anmeldeseite von Zammad steht der Knopf **GTB**. Er führt zu `/gtb-login/authorize` mit einem QR-Code.
2. Die Person scannt ihn in der GTB-App unter **Web-Anmeldung** und bestätigt.
3. GTB nennt dem Dienst eine UUID. Sie ist für dieselbe Person immer gleich und gilt nur für diese Adresse. Name und
   E-Mail-Adresse gibt GTB nicht weiter.
4. Ist die Person freigegeben, öffnet Zammad ihr Konto oder legt es an, zuerst immer als Kunde. Sonst sieht sie einen
   Code, die ersten acht Zeichen ihrer UUID, und wartet auf die Freigabe.

## Voraussetzungen

- Docker mit Compose, empfohlen 8 GB Arbeitsspeicher, 4 Kerne und 20 GB freie Platte. Im Test ohne Tickets
  belegte alles zusammen etwa 2,2 GB Arbeitsspeicher, die Images belegten etwa 4,5 GB Platte.
- `vm.max_map_count` mindestens 262144 auf dem Host, das verlangt Elasticsearch.
- IPv6 im Kernel, sonst startet der Webserver im Image von Zammad nicht. `test -e /proc/net/if_inet6` prüft das.
- Für die Anmeldung ein GTB-Siegel für genau die Adresse von Zammad.

## Zammad installieren

Dieses Verzeichnis auf den Docker-Host kopieren, `env.example` als `.env` ablegen (Modus 0600) und ausfüllen. Ohne
Siegel bleiben `GTB_SEAL_ID` leer und `COMPOSE_PROFILES` auskommentiert, dann startet nur Zammad.

**1. Ordner und Start.** Vorher mit `ss -ltn` prüfen, dass beide Ports frei sind. Der erste Start dauert einige Minuten.

```bash
mkdir -p gtb people backups && sudo chown 1000:1000 gtb people && sudo chmod 700 gtb people
sudo docker compose config --quiet && sudo docker compose up -d
```

**2. Notkonto, vor dem Veröffentlichen.** Bis zu diesem Befehl legt das Administratorkonto an, wer die Seite zuerst
öffnet. Das Konto nimmt `ADMIN_EMAIL` und `ADMIN_PASSWORD` aus `.env`.

```bash
sudo docker compose exec zammad-railsserver bundle exec rails runner /gtb/zammad-setup.rb install
```

**3. Reverse Proxy.** Ein Proxy-Host für `PUBLIC_HOST` mit Zertifikat, **Force SSL** und **Websockets Support**, Ziel
`http`, `LISTEN_ADDRESS`, Port 3030. Dazu unter **Custom Locations** der Pfad `/gtb-login/` mit Ziel `http`,
`LISTEN_ADDRESS`, Port 3031, ohne Schrägstrich hinter dem Port. Beide Ports darf nur der Proxy erreichen.

Zammad ist jetzt mit dem Notkonto benutzbar.

## GTB-Anmeldung einschalten

**4. Schlüssel für das Siegel.** Der private Teil bleibt auf dem Docker-Host.

```bash
werkzeug() { sudo docker run --rm -u 1000:1000 -v "$PWD:/app:ro" -v "$PWD/gtb:/gtb" node:24-slim node /app/server.mjs "$@"; }
werkzeug key /gtb/seal-key.pem
```

**5. Siegel.** Den ausgegebenen öffentlichen Schlüssel für `seal-request` mit `domain` = `PUBLIC_HOST` verwenden. Das
Register nennt Siegel-ID, TXT-Eintrag und Prüftext. Den TXT-Eintrag im DNS anlegen und den Prüftext beantworten, das
Ergebnis ist `keyProof` für `seal-approve`:

```bash
werkzeug prove /gtb/seal-key.pem '<Prüftext>'
```

Danach `GTB_SEAL_ID` eintragen, `COMPOSE_PROFILES=gtb` freigeben und starten:

```bash
sudo docker compose up -d
sudo docker compose exec zammad-railsserver bundle exec rails runner /gtb/zammad-setup.rb gtb
```

**6. Erster Hauptbenutzer.** Zammad in einem privaten Fenster öffnen, **GTB** wählen und scannen. Mit dem angezeigten
Code auf dem Docker-Host den Hauptbenutzer bestimmen, die Seite geht dann weiter. Sie gilt 10 Minuten, danach neu
scannen, der Code bleibt gleich. Nach dieser ersten Anmeldung macht der zweite Befehl ihn auch in
Zammad zum Administrator, danach die Seite neu laden:

```bash
sudo docker compose exec gtb-login node server.mjs admin '7745 E724' 'Anna Beispiel'
sudo docker compose exec zammad-railsserver bundle exec rails runner /gtb/zammad-setup.rb admin '7745 E724'
```

## Personen

Hauptbenutzer verwalten die Personen unter `/gtb-login/admin`, mit dem GTB-Handy, nach 30 Minuten erneut.

- **Aufnehmen:** Die Person meldet sich an und nennt ihren Code. Der Hauptbenutzer vergleicht ihn, gibt einen Namen ein
  und wählt **Freigeben**.
- **Agent werden:** Neue Personen sind in Zammad Kunden. Agent oder Administrator macht sie ein Administrator unter
  **Verwalten**, **Benutzer**. Hauptbenutzer und Administratoren sind zwei getrennte Rollen.
- **Sperren:** Danach auch den Benutzer in Zammad auf inaktiv setzen, sonst läuft eine offene Sitzung weiter.
- **Weitere Hauptbenutzer:** Mindestens zwei bestimmen, falls ein Handy ausfällt.

## Sicherung

Zammad sichert jede Nacht um 3 Uhr nach `backups/` und hebt sieben Tage auf. Dazu gehören `.env`, `gtb/` (Schlüssel des
Siegels) und `people/`. Das alles liegt auf demselben Host und muss auch an einen anderen Ort kopiert werden.

## Grenzen

- Das Notkonto behält sein Passwort, auch wenn das Formular ausgeblendet ist. Über die Schnittstelle von Zammad gilt es
  weiter, deshalb muss es lang und zufällig sein. Fällt GTB aus, holt `zammad-setup.rb password` das Formular zurück,
  `zammad-setup.rb gtb` blendet es wieder aus.
- Zammad kann kein Client-Geheimnis hinterlegen. Jeder Anmeldecode ist deshalb per PKCE an die Sitzung gebunden, die
  begonnen hat. PKCE in den Einstellungen von Zammad nicht ausschalten, sonst klappt keine Anmeldung.
- Ohne E-Mail-Adresse bekommen Personen keine Nachrichten von Zammad. Sie lässt sich im Benutzer nachtragen.
- Ein QR-Code lässt sich weiterleiten. Vor dem Bestätigen die Adresse auf dem Handy prüfen.
- Wird das Siegel durch eines mit anderer Siegel-ID ersetzt, ändern sich alle UUIDs. Eine Verlängerung ändert nichts.

## Prüfen

```bash
node --test contrib/gtb-login/gtb-login.test.mjs   # im Repository
curl -s https://zamm.gtb.zone/gtb-login/.well-known/openid-configuration
```
