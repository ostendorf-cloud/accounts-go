# Konten und Sitzungen

## PostgreSQL einrichten

Wähle für alle Server, Hintergrundprozesse und Verwaltungswerkzeuge
dasselbe Schema. Das lokale Beispiel nutzt einen Pool mit Eigentümerrechten.
Verwende im Betrieb zwei Pools für dieselbe Datenbank.

```go
storage := accounts.PostgresConfig{}
if err := storage.Migrate(ctx, migrationPool); err != nil {
    return err
}
store, err := storage.NewPostgres(pool)
if err != nil {
    return err
}
```

`Schema` ist ein String. Bleibt er leer, verwendet die Bibliothek
`accounts_go` und führt die Historie in `accounts_go.accounts_go_version`.
Bei `accounts.PostgresConfig{Schema: "members"}` liegt die Historie in
`members.accounts_go_version`. Der Speicher behält das gewählte Schema.
Die Abfragen ändern den Suchpfad nicht. Verwende für Datenbankfunktionen
einen vertrauenswürdigen Suchpfad. Die App kann im selben Pool ihre
eigene Tabelle `public.accounts` weiterverwenden.

Der Name darf 1 bis 42 Zeichen enthalten, damit auch die Namen für den
Rollback Platz haben. Beginne mit einem kleinen ASCII-Buchstaben. Danach
sind auch Ziffern und Unterstriche erlaubt. Ausgeschlossen sind Schlüsselwörter
von PostgreSQL 16, `information_schema`, die Präfixe `pg_` und `ag_rb_`
sowie Namen, die mit `accounts_go_` beginnen und auf `_rollback` enden.
Leerzeichen, Anführungszeichen und Punkte sind unzulässig. Die Beispiele
verwenden das Standardschema. Ersetze bei einem eigenen Schema den Namen
vor dem Punkt und den Teil `accounts_go` in `ag_rb_accounts_go_<Version>`.

Die Paketfunktionen NewPostgres, Migrate, Rollback und RevokeAccountAPIKeys
verwenden wie `accounts.PostgresConfig{Schema: "public"}` das Schema
`public`, die Historie `public.accounts_go_version` und die bisherigen
Rollback-Namen aus der Tabelle unten. Prüfe vor dem Upgrade, ob die
Historie in `public` liegt. Ältere Versionen verwendeten den `search_path`
der Migrationsrolle. Liegt die Historie in einem anderen Schema, kläre
die Abweichung, bevor du Migrate aufrufst. Ein anderes Schema erhält bei
Migrate eigene Tabellen. Die Daten bleiben im bisherigen Schema.
Führe Migrationen nacheinander aus. Migrate holt auch ältere Versionen nach.
Stoppe vor Rollback den Datenverkehr und die Hintergrundprozesse. Jeder
Aufruf nimmt eine Migration zurück. Starte erst wieder, wenn Migrate alle
Tabellen wiederhergestellt hat und die Prüfung der Faktoren aktiv ist.

### Datenbankrollen

Die App richtet die Rollen ein. Der Eigentümer braucht CREATE auf der
Datenbank, damit er das gewählte Schema und die Rollback-Schemas anlegen
kann. Nur er darf dort Objekte anlegen.

```sql
GRANT CREATE ON DATABASE example TO accounts_owner;
```

Gib accounts_owner bei der bisherigen Installation auch CREATE und USAGE
auf public. Führe vor dem Start als accounts_owner zuerst Migrate aus und
vergib dann [die Rechte für accounts_app](../serve.sql). Die Rolle erhält
USAGE auf dem Schema und die nötigen Rechte pro Tabelle. Vergib Rechte für
App-Tabellen getrennt. Prüfe vor dem Start und nach jedem Upgrade auch
geerbte Rechte und Standardrechte. Die App darf weder DDL ausführen noch
auf Historie, Sequenz oder Rollback-Schemas zugreifen, auch nicht über
PUBLIC. Verschobene Tabellen behalten ihre Rechte. Vergib Rechte für neue
Tabellen einzeln, ohne pauschale Standardrechte.

### Bestehende Tabellen verschieben

1. Stoppe alle Server, Hintergrundprozesse und Migrationsjobs. Sichere
   die Datenbank und prüfe, ob du sie wiederherstellen kannst. Gleiche
   Eigentümer, Historie und Tabellen mit [move.sql](../move.sql) ab.
   Eine Tabelle namens accounts reicht als Nachweis nicht aus. Führe
   die Paketfunktion Migrate in public aus, damit sie frühere Rollbacks
   aufhebt und die Datenbank auf Version 20261231230200 bringt.
2. Führe im Hauptverzeichnis als Eigentümer
   `psql -X -v ON_ERROR_STOP=1 -f docs/move.sql` aus. Das Zielschema
   muss frei sein. Die Transaktion prüft Eigentümer, Spalten und Historie.
   Sie verschiebt die aufgeführten Tabellen samt Indizes und Constraints
   und prüft vor dem Commit die Objektkennungen der Tabellen und der
   Sequenz. Brich bei Fehlern die offene Transaktion ab und behebe die
   Ursache vor dem nächsten Versuch.
3. Vergib die Rechte für accounts_app und prüfe Historie, Fremdschlüssel
   der App, Anmeldung und eine bestehende Sitzung. Stelle vor dem Start
   alle Aufrufer samt Transaktionsfunktionen gemeinsam auf den Nullwert um.
4. Stoppe für den Rückweg erneut alle Dienste und Jobs. Solange alle
   ursprünglichen Namen frei sind, verschiebe die Tabellen einschließlich
   der Historie in einer Transaktion zurück. Führe dafür
   `ALTER TABLE accounts_go.accounts SET SCHEMA public` entsprechend für
   jede Tabelle aus. Vertausche in ALTER FUNCTION und EXECUTE für die
   Triggerfunktion in move.sql die Schemanamen public und accounts_go.
   Führe beide Anweisungen in derselben Transaktion aus, damit die
   Funktion wieder auf public.email_sign_ins zugreift. Prüfe vor dem Commit Rechte und Objektkennungen.
   Stelle alle Aufrufer zusammen zurück. Wenn das scheitert, brich die
   Transaktion ab und spiele vor dem Start die Sicherung ein.

## Anmeldung mit Authenticator

1. Führe Migrate aus, bevor du die neue Version startest. Aktualisiere alle
   Server und Clients, bevor du die Einrichtung freigibst. Reserviere
   accounts_go.totp_enrollments, accounts_go.totp_recovery_codes, accounts_go.totp_challenges
   und ag_rb_accounts_go_20261227101552 für die Bibliothek.
2. Übergib NewWithTOTP den Aussteller (Issuer, etwa `Example`), die aktuelle
   Schlüsselversion (CurrentVersion, etwa `v1`) und die Funktion Key. Alle
   drei Angaben sind Pflicht. Key muss parallele Zugriffe erlauben und für
   unbekannte Versionen nil liefern. Bewahre die 32 zufälligen Bytes je
   Schlüssel außerhalb von PostgreSQL auf. Verteile einen neuen Schlüssel
   vor dem Versionswechsel. Behalte alte Schlüssel, solange ein Konto oder
   eine Sicherung sie braucht.
3. Rufe BeginTOTP mit Sitzung und CSRF-Nachweis auf. Zeige die private URI
   nur der Person, die die Einrichtung gestartet hat. Ein neuer Versuch
   ersetzt eine offene Einrichtung. Bestätige sie binnen zehn Minuten mit
   ConfirmTOTP in derselben Sitzung. Der Code aus der App ist danach verbraucht.
   Alle anderen Sitzungen enden. Zeige die zehn Wiederherstellungscodes einmal
   an, damit die Person sie offline aufbewahren kann.
4. Prüfe bei Login mit errors.As auf `*ChallengeRequired`. Bei HTTP 202
   bleibt die Challenge im Arbeitsspeicher. Sie gewährt keinen Zugriff.
   Übergib sie binnen fünf Minuten mit genau einem frischen Code an
   CompleteLogin. Erst HTTP 200 setzt die Cookies. Der
   [HTTP-Vertrag](../../api/openapi.yaml) beschreibt die Anfragen.
   Protokolliere weder Anfrageinhalte noch Challenges, Codes oder die URI.
5. Übergib DisableTOTP die Sitzung, den CSRF-Nachweis und CredentialProof. Danach
   gelten die Codes und alle offenen Challenges der Einrichtung nicht mehr.

Nach fünf Fehlversuchen bleiben beide Verfahren für 15 Minuten gesperrt.
Die Sperre gilt über Sitzungen und Server hinweg. Nach Ablauf der Sperre
oder bei Erfolg beginnt die Zählung von vorn. Eine neue Einrichtung setzt
den Zähler einer offenen Einrichtung nicht zurück. Die Anwendung begrenzt
weiterhin die Passwortversuche.

Das Beispiel liest den Base64-Text aus ACCOUNTS_TOTP_KEY oder der Datei
ACCOUNTS_TOTP_KEY_FILE. Setze nur eine Variable. Ohne beide verwendet es
New und verweigert die Anmeldung für Konten mit aktivem TOTP.

## Sitzungen im Browser

Setze Config.IdleTimeout für sieben Tage ohne Aktivität auf
`7 * 24 * time.Hour`. Null schaltet die Erfassung aus. Wähle mindestens
zehn Minuten und höchstens Lifetime. Eigene Speicher brauchen IdleSessionStore.
Aktualisiere zuerst alle Instanzen. Ältere Versionen erfassen keine Nutzung.
Ohne Eintrag zählt der Sitzungsbeginn. Beim Einschalten können ältere
Sitzungen deshalb sofort enden. Der Dienst erfasst die Nutzung nach der
Zugangsprüfung und einer etwaigen CSRF-Prüfung mit 1 % Toleranz.
Verwende CurrentPassive für automatische Abfragen und Ereignisströme.
Cookie-Ablauf, maximale Laufzeit und Alter der Anmeldung bleiben gleich.

Der PostgreSQL-Speicher schneidet bei Grant.ExpiresAt Bruchteile einer
Mikrosekunde ab. Ab dem gespeicherten Zeitpunkt lehnen Current und
CurrentPassive die Sitzung ab. Steht in Grant.ExpiresAt zum Beispiel
`12:00:00,123456987`, läuft die Sitzung um `12:00:00,123456` ab.

Dank SameSite=Lax sendet der Browser das Sitzungs- und das CSRF-Cookie
schon beim ersten GET, wenn du einem externen Link im Hauptfenster folgst.
Beide verwenden Path=/ ohne Domain und bei HTTPS auch Secure. Nur das Sitzungscookie hat
das Attribut HttpOnly. Expires nennt den festen Ablaufzeitpunkt in UTC,
Max-Age die verbleibenden ganzen Sekunden. Eine erneute Anmeldung setzt
neue Cookies. Lesen verschiebt den festen Ablaufzeitpunkt nicht. Der Server prüft Ablauf
und Widerruf. Beim Abmelden, beim Passwortwechsel und bei Annahme der
Kontolöschung leert er beide Cookies mit Max-Age=0 und einem abgelaufenen
Datum. Das gilt auch bei weniger als einer Sekunde Restlaufzeit.

Schreibzugriffe verlangen genau eine passende Origin, Änderungen mit
Sitzung zusätzlich das zugehörige CSRF-Cookie und den CSRF-Header.
Nur `GET /v1/oidc/{provider}/callback` darf Daten ändern. Im direkten Modus
meldet dich der Rückruf an, verknüpft eine Identität oder liefert eine Challenge für
eine Änderung oder Löschung. Verknüpfungen und Nachweise bleiben an die
ursprüngliche Sitzung gebunden. Der Browsernachweis gilt fünf Minuten
mit denselben Ablaufregeln. Stimmen Anbieter, state und Nachweis
überein, verbraucht der Server den Versuch. Im direkten Modus löscht
er dabei das Cookie, auch bei Ablehnung oder fehlgeschlagenem
Codeaustausch. Bei einer Weiterleitung speichert der Server das Ergebnis
und antwortet mit 303. Das Cookie läuft von selbst ab. Für GET gelten
SameSite=Lax und PKCE mit S256. Apple sendet ein Formular per POST mit
der Origin `https://appleid.apple.com`. Nur dafür gilt SameSite=None.

## Lokale Sitzungen anzeigen und beenden

Rufe mit dem Sitzungscookie per GET `/v1/sessions?limit=10` ab.
ListSessions prüft den Zugang und liest die eigene Sitzung und die Liste
aus demselben Datenbankstand. Die Abfrage verlängert keine Sitzung.
Du siehst für jede gültige Sitzung den Beginn, die letzte Nutzung
(anfangs den Beginn) und den absoluten Ablauf in UTC. Das Feld current
kennzeichnet die eigene Sitzung. Widerrufene und abgelaufene Sitzungen
fehlen, auch nach Ablauf der Frist für Inaktivität.

Wähle 1 bis 64 Einträge pro Seite (Standard 64). Sende next_cursor als
cursor weiter, bis next_cursor leer ist. Jede Seite zeigt den Stand zum
Zeitpunkt der Abfrage. Die neuesten Sitzungen stehen zuerst. Bei gleichem
Beginn bleibt die Reihenfolge auch nach einer Nutzung gleich.
Ein ungültiger oder fremder Cursor ergibt 400 invalid, eine fehlende oder
ungültige Sitzung 401 unauthorized. Fehlt die Zulassung oder scheitert
der Nachweis, erhältst du 403 forbidden.

Damit dieser Browser angemeldet bleibt, sende POST
`/v1/sessions/logout-others` ohne Inhalt mit zugelassenem Origin, beiden
Cookies und dem Wert des CSRF-Cookies in X-CSRF-Token. LogoutOthers prüft
die Sitzung unter Sperre und beendet alle anderen Browser- und
Mobilgerätesitzungen des Kontos. Die leere Antwort 204 enthält
Cache-Control `private, no-store` und kein Set-Cookie. Behalte beide
Cookies. API-Schlüssel bleiben gültig. Mobile Zugriffs- und
Aktualisierungstoken sowie offene Anmeldecodes aus abgemeldeten Browsern
verlieren ihre Gültigkeit. Ein gültiger Code aus diesem Browser kann
weiterhin eine neue Sitzung auf dem Mobilgerät starten.

Eigene Speicher können LogoutOthersStore implementieren. Leite
RevokeOtherSessions in einem Wrapper ausdrücklich weiter. Ohne diese
Unterstützung liefert LogoutOthers den Fehler ErrInvalid. Für die Liste
und LogoutAll genügt weiterhin SessionManagementStore.

Sende POST `/v1/sessions/logout-all` ohne Inhalt mit zugelassenem Origin,
beiden Cookies und dem Wert des CSRF-Cookies in X-CSRF-Token. LogoutAll
prüft die Sitzung unter Sperre und widerruft alle lokalen Sitzungen des
Kontos. Mobile Zugriffs- und Aktualisierungstoken sowie offene Anmeldecodes
verlieren ihre Gültigkeit. Die Antwort 204 löscht beide Cookies. API-Schlüssel und Sitzungen
beim Anbieter bleiben gültig. DELETE `/v1/sessions/current` beendet nur die
eigene Sitzung. Ein Bearer-Schlüssel reicht für keine der beiden Aktionen.
Implementiere für eigene Speicher SessionManagementStore für die Liste
und LogoutAll. Ohne diese Unterstützung erhältst du ErrInvalid.

## Anmeldung mit Passwort auf localhost

Wenn deine App unter `http://localhost:3000` läuft, rufst du
`Handler("http://localhost:3000", "wishlist_session", "wishlist_csrf")`
auf und bindest den Handler unter `http://localhost:8080` in die API ein.
Bei kompatiblen Sitzungen kannst du die bisherigen Cookie-Namen behalten.
Verwende HTTP ohne TLS nur auf der Loopback-Schnittstelle. Dort entfällt
bei HTTP das Attribut Secure für das Sitzungscookie und das CSRF-Cookie.
Wähle zwei verschiedene Namen, die in keiner Schreibweise mit `__Host-`,
`__Secure-` oder `__Http-` beginnen. Verwende für beide Ports denselben
Hostnamen. Da Cookies für alle Ports gelten, musst du jedem Dienst auf
diesem Host vertrauen.

Setze bei `fetch` die Option `credentials: "include"`. Kopiere bei
Schreibzugriffen mit Sitzung den Wert des lesbaren CSRF-Cookies in
`X-CSRF-Token`. Jeder Schreibzugriff braucht genau einen `Origin`-Header.
Sein Wert muss der Origin der App entsprechen, wie der Browser sie sendet,
mit kleingeschriebenem Hostnamen und dem Port der App. Mit dem Port der
API schlägt die Prüfung fehl. Beantworte CORS-Preflights in der App,
erlaube Anfragen mit Cookies nur für diese Origin und sende `Vary: Origin`.

Für die integrierte OIDC-Anmeldung muss die HTTPS-Rückrufadresse unter
der konfigurierten Browser-Origin liegen und das Pfadpräfix des Handlers
enthalten. Leite den Rückruf bei Bedarf über einen Proxy auf der Origin
der App an den Handler weiter. Apple verlangt eine registrierte Domain
und ein Cookie mit Secure und SameSite=None für den Browsernachweis.
`WithPasskeys` verlangt auch auf localhost HTTPS. Trage in `Origins` die
genaue Origin der Seite mit Port ein, etwa `https://localhost:3000`.
Als RP-ID gibst du `localhost` ohne Port an.

## Anmeldemethoden

Wenn du nur bestehende Konten über einen Anbieter zulassen willst, richte
zuerst WithOIDC ein. Als OIDCProvider.DisplayName kannst du etwa Arbeit
angeben. Ohne Namen erscheint die Anbieter-ID. Richte bei Bedarf auch
WithPasskeys ein. Setze dann in WithSignInPolicy beide Schalter auf true
und rufe Handler auf dem zurückgegebenen Dienst auf.

DisablePasswordLogin und DisableSignup stehen anfangs auf false.
Um die Anmeldung per Passwort abzuschalten, brauchst du beim Start die
Anmeldung per E-Mail, Passkeys
oder einen nutzbaren Anbieter. Auch offene Anmeldungen per Passwort kannst
du danach nicht mehr abschließen. Jeder der beiden Schalter sperrt die
Registrierung per Passwort mit 403. Bei geschlossener Registrierung erhalten
unbekannte Identitäten beim Anbieter wie üblich 401. Bestehende Verknüpfungen
funktionieren weiter und angemeldete Personen können weitere hinzufügen.
Für Passwortänderungen, Nachweise und das Zurücksetzen per E-Mail gelten
weiterhin die bisherigen Regeln.

SignInMethods und GET `/v1/sign-in-methods` ignorieren Anmeldedaten.
Sie zeigen nutzbare Anbieter nach ID und melden die Registrierung unabhängig
von der Passwortanmeldung. Zum Zurücksetzen brauchst du den Mailversand
mit aktivem PasswordReset. Bei der Anmeldung prüft die App weiterhin den
Zugang und begrenzt die Versuche.

Zu jedem Anbieter bekommst du ein Feld `kind`, mit dem du zum Beispiel das
passende Logo auswählst. Ob dort `google`, `apple` oder `microsoft` steht,
ergibt sich aus dem Issuer. Bei einem Realm von Keycloak setzt du
OIDCProvider.Kind auf `keycloak`, damit dieser Wert auch in `kind` steht.
Alle übrigen Anbieter haben den Wert `oidc`. Wenn du in OIDCProvider.Kind
etwas anderes einträgst oder `keycloak` mit einem Issuer von Google,
Microsoft oder Apple kombinierst, schlägt WithOIDC fehl. Ohne Angabe gilt
der Wert, der sich aus dem Issuer ergibt. Bei verknüpften Identitäten steht
derselbe Wert. Später können weitere Werte dazukommen. Behandle deshalb
einen unbekannten oder fehlenden Wert wie `oidc`, damit eine ältere Web-App
weiter funktioniert.

Rufe AccountSignInMethods oder GET `/v1/accounts/current/sign-in-methods`
mit einer gültigen Sitzung auf. Jede Seite zeigt, ob ein Passwort-Hash
vorliegt. Auch beim Wechsel des Authenticators zählen die ungenutzten
Codes des bestätigten Geräts. Die Liste ist nach Zeitpunkt der Verknüpfung,
Issuer und Subject aufsteigend sortiert. Wähle für limit einen Wert von
1 bis 64. Über HTTP gilt ohne Angabe 64. Lass cursor zuerst weg und
übernimm danach next_cursor unverändert, bis der Wert leer ist. Jede Seite
zeigt den Stand zum Zeitpunkt der Abfrage. Beginne von vorn, wenn die
Verknüpfung zum Cursor fehlt.

Die E-Mail-Adresse stammt vom Anbieter zum Zeitpunkt der Verknüpfung.
Fehlt sie, ist sie ungültig oder stammt die Verknüpfung aus einer früheren
Version, erhältst du null. Spätere Anmeldungen ändern sie nicht. Beim Lösen
der Verknüpfung oder beim Aufräumen des Kontos entfällt die Adresse.
Bei entfernten Anbietern ist provider null und die Verknüpfung bleibt
gesperrt. Abgelaufene Anbieter bleiben erkennbar. Zum Lösen brauchst du
die konfigurierte Anbieter-ID, den exakten Wert von subject und einen
frischen Nachweis. Halte subject aus URLs und Protokollen heraus.
Für removable zählen alle Seiten. Der Dienst prüft unter Sperre erneut,
ob ein nutzbares und zugelassenes Passwort, ein Passkey, die Anmeldung
über eine bestätigte E-Mail-Adresse oder eine weitere Verknüpfung bleibt. Sonst erhältst du 409.

### Richtlinie einführen

Stoppe den Datenverkehr und reserviere accounts_go.oidc_identity_emails und
ag_rb_accounts_go_20261228002200. Führe Migrate nach der Migration für
credential_authorizations aus. Lass auch während der Rücknahme und
Wiederherstellung keine Anfragen zu. Aktualisiere alle Server, bevor du
überall dieselben Schalter setzt.

Prüfe in eigenen Speichern mit Store.SignInSnapshot die Sitzung und das
aktive Konto im selben Datenstand. Sichere in LinkIdentity und CreateIdentity
die optionale Adresse. Prüfe in FinishChallenge unter Sperre SignInPolicy.
Verwende FirstFactors in UnlinkIdentity und RemovePasskey. Letzteres ersetzt
RemoveWithIdentities. Ermittle nutzbare Anbieter erst nach dem Sperren und
prüfe nach dem Entfernen MethodSnapshot.Remains.

## Änderungen an Anmeldedaten bestätigen

Standardmäßig kannst du bis zu zehn Minuten nach dem gespeicherten
Zeitpunkt der vollständigen Anmeldung einen API-Schlüssel erstellen.
Beim Speichern in PostgreSQL entfallen Bruchteile einer Mikrosekunde.
Bei der Prüfung zählt der genaue Wert von Clock.Now. Für drei Minuten setzt du
`cfg.FreshAuthMaxAge = 3 * time.Minute`. Der Wert vom Typ time.Duration
steht bei null für zehn Minuten. New lehnt negative Werte ab. Die
Registrierung zählt als Anmeldung. Bei einem zweiten Faktor beginnt die
Frist erst nach dessen Bestätigung. Änderst du den Authenticator, endet
die Frist auch für die verbleibende Sitzung.

1. Übergib `CredentialProof{}` als letztes Argument, wenn du Passkeys,
   verknüpfte Konten, das Passwort, den Authenticator oder die
   Wiederherstellungscodes änderst oder einen API-Schlüssel erstellst.
   Behalte Sitzung und CSRF-Nachweis bei. Der Browser sendet die genaue
   Origin, beide Cookies und X-CSRF-Token.
2. Bei ErrFreshAuthenticationRequired oder HTTP 403 mit
   `fresh_authentication_required` wiederholst du die Anfrage mit dem
   aktuellen Passwort in CredentialProof.Password oder `current_password`.
   Das neue Passwort hat ein eigenes Feld. Jeder mitgesendete Nachweis muss
   gültig sein. Er gilt für eine Änderung und verlängert die Frist nicht.
3. Ohne Passwort verwendest du einen vorhandenen Passkey oder einen
   verknüpften Anbieter. Wähle die Aktion laut
   [HTTP-Vertrag](../../api/openapi.yaml), etwa `create_api_key`.
   Rufe BeginCredentialPasskey und FinishCredentialPasskey oder
   StartCredentialOIDC und CompleteOIDC auf. Gehe im Browser wie beim
   Löschen vor und verwende `/v1/accounts/current/credential-changes`.
   Der Anbieter muss den Anmeldezeitpunkt innerhalb des Vorgangs mit
   auth_time signieren. CompleteOIDC liefert *CredentialChallenge als
   Fehler. Im direkten Modus liefert der Rückruf die Challenge mit
   Status 202. Bei einer Weiterleitung antwortet der Rückruf mit 303
   und der POST an `/v1/oidc/results` mit 202 und der Challenge.
   Übergib die Challenge vor Ablauf
   von fünf Minuten ab Beginn in derselben Sitzung als
   CredentialProof.Challenge oder `challenge`. Zum Löschen brauchst du
   einen eigenen Nachweis. Eine Ausnahme ist der Link per E-Mail unter
   [Nach kürzlicher Anmeldung löschen](#nach-kürzlicher-anmeldung-löschen).
4. Ergänze bei aktivem Authenticator einen frischen Code in
   CredentialProof.Factor oder als `totp_code` oder `recovery_code`.
   Der Code entfällt, wenn der vorhandene Passkey dich bei der Einrichtung
   und beim Nachweis verifiziert hat.
5. Schließe die Passkey-Registrierung oder Verknüpfung innerhalb von fünf
   Minuten ab. Bestätige den neuen Authenticator binnen zehn Minuten mit
   seinem eigenen Code. Diese Fristen laufen auch nach Ende der Anmeldefrist
   weiter. Bis zur Bestätigung bleiben der alte Authenticator und seine
   Codes gültig. RegenerateRecoveryCodes ersetzt alle Codes auf einmal.
   Speichere sie bei der einmaligen Anzeige.
6. Setze auch das erste Passwort mit ChangePassword. Damit enden alle
   Sitzungen. Übergib bei festen Anbietern UnlinkOIDC die konfigurierte Anbieter-ID und den
   genauen Wert von subject. Behalte ein gültiges Passwort, einen Passkey
   oder eine Identität bei einem eingerichteten Anbieter.

### Umstellung vor dem Start

Vor Version 1.0 ändern sich die Aufrufe in Go und die Schnittstellen für
eigene Speicher. Stoppe den Datenverkehr, reserviere
accounts_go.credential_authorizations und ag_rb_accounts_go_20261227215002
und führe Migrate aus. Aktualisiere alle Server und Clients gemeinsam.
Ältere Versionen prüfen die Frist nicht. Bestehende Sitzungen erlauben
Lesezugriffe, benötigen für Änderungen aber einen Nachweis. Starte offene
Einrichtungen und Verknüpfungen neu. Halte den Datenverkehr auch während
der Rücknahme und Wiederherstellung an.

Speichere die vollständige Anmeldung zusammen mit der Sitzung. Sperre
zuerst das aktive Konto und die ursprüngliche Sitzung und lies danach
die Uhr ab. Prüfe Zuordnung, Ablauf, Widerruf, Anmeldedaten und Faktoren.
Verbrauche den Nachweis in derselben Transaktion wie die Änderung oder
die Freigabe eines einzelnen Vorgangs. Binde ihn an Aktion, Anmeldemittel
und Sitzung. Prüfe und verbrauche die Freigabe beim Abschluss. Entwerte
offene Nachweise beim Entfernen von Anmeldemitteln und alle Zeitnachweise
bei Änderungen am zweiten Faktor. Speichere Fehlversuche auch bei Ablehnung.
Speichere nur die Hashes der Challenges. Halte Nachweise aus URLs und
Protokollen heraus.

## Speicherung und Import

Implementiere TOTPStore für einen eigenen Speicher. Sperre zuerst das Konto.
Issue muss auch mit New bei aktivem TOTP ablehnen. Prüfe Passwortstand und
Sitzung erneut, bevor du die Einrichtung sperrst. Speichere Fehlversuche
auch bei Ablehnung. Verbrauche Code und Challenge in derselben Transaktion,
die die Sitzung anlegt. Binde die Challenge an die Einrichtung und den
SHA-256-Wert des gespeicherten Passwort-Hashes. Siehe [store.go](../../store.go).

Verschlüssele die 20 Bytes des Geheimnisses mit AES-256-GCM. Stelle die
12 Bytes der Nonce dem verschlüsselten Wert samt Tag voran. Verwende die
16 Bytes der Konto-UUID als zusätzliche authentifizierte Daten. Übernimm
Schlüsselversion, Bestätigungszeit und höchsten verbrauchten Zeitschritt.
TOTP verwendet SHA-1, sechs Ziffern und 30 Sekunden pro Schritt. Von den
Treffern im vorigen, aktuellen und nächsten Schritt zählt der höchste.
Er muss über dem gespeicherten Schritt liegen.

Übernimm used_at und den SHA-256-Wert jedes normalisierten Codes. Schreibe
ASCII-Buchstaben klein, entferne ASCII-Leerzeichen und Bindestriche und
ersetze o durch 0 sowie i und l durch 1. Neue Codes haben vier Gruppen
mit je fünf Crockford-Zeichen. Für den Import reichen auch zwei Gruppen.

## Migrationen zurücknehmen

Stoppe vor dem Rollback den Datenverkehr und alle Hintergrundaufgaben.
Rollback nimmt jeweils die Migration zurück, die Goose zuletzt ausgeführt
hat. Mit dieser Abfrage siehst du die nächsten drei Schritte. Ersetze
`public` durch den Namen deines Schemas.

```sql
SELECT version_id FROM public.accounts_go_version ORDER BY id DESC LIMIT 3;
```

Die Tabelle zeigt die Reihenfolge bei einer Neuinstallation. Wenn du die
Anmeldung per E-Mail erst nach dem Microsoft-Import eingerichtet hast,
verschiebt Rollback zuerst email_sign_ins und dann microsoft_identity_imports.

| Schritt | Tabellen | Rollback im Standardfall | Rollback für public |
| --- | --- | --- | --- |
| 1 | email_passkey_policies, email_passkey_selections, email_passkey_codes, email_passkey_challenges | ag_rb_accounts_go_20261231230200 | accounts_go_email_passkeys_rollback |
| 2 | Keine Änderung am aktiven Schema | Keines | Keines |
| 3 | account_profiles (first_name, last_name), oidc_returns (Profildaten) | ag_rb_accounts_go_20261229174612 | accounts_go_profile_seed_rollback |
| 4 | mobile_authorizations, mobile_tokens | ag_rb_accounts_go_20261229170005 | accounts_go_mobile_rollback |
| 5 | apple_refresh_tokens, oidc_returns (refresh_key_version, refresh_ciphertext) | ag_rb_accounts_go_20261229015000 | accounts_go_apple_tokens_rollback |
| 6 | sessions.last_used_at, oidc_returns.email_verified | ag_rb_accounts_go_20261229011000 | accounts_go_session_use_rollback |
| 7 | Löschlinks in account_mail_tokens | ag_rb_accounts_go_20261229002500 | accounts_go_deletion_links_rollback |
| 8 | Einladungen mit Bereich oder vom Server samt Annahmen | ag_rb_accounts_go_20261229000500 | accounts_go_scoped_invitations_rollback |
| 9 | invitations, invitation_acceptances, invitation_flows | ag_rb_accounts_go_20261228183904 | accounts_go_invitations_rollback |
| 10 | microsoft_identity_imports | ag_rb_accounts_go_20261228154000 | accounts_go_microsoft_identity_imports_rollback |
| 11 | email_sign_ins | ag_rb_accounts_go_20261228140000 | accounts_go_email_sign_ins_rollback |
| 12 | oidc_returns | ag_rb_accounts_go_20261228135800 | accounts_go_oidc_returns_rollback |
| 13 | account_profiles | ag_rb_accounts_go_20261228134532 | accounts_go_account_profiles_rollback |
| 14 | oidc_identity_emails | ag_rb_accounts_go_20261228002200 | accounts_go_identity_emails_rollback |
| 15 | credential_authorizations | ag_rb_accounts_go_20261227215002 | accounts_go_credential_authorizations_rollback |
| 16 | account_deletions, deletion_challenges | ag_rb_accounts_go_20261227173200 | accounts_go_account_deletions_rollback |
| 17 | api_keys | ag_rb_accounts_go_20261227135804 | accounts_go_api_keys_rollback |
| 18 | account_mail_tokens | ag_rb_accounts_go_20261227114539 | accounts_go_mail_rollback |
| 19 | oidc_identities und oidc_attempts | ag_rb_accounts_go_20261227111927 | accounts_go_oidc_rollback |
| 20 | Passkey-Tabellen | ag_rb_accounts_go_20261227104136 | accounts_go_passkey_rollback |
| 21 | TOTP-Tabellen | ag_rb_accounts_go_20261227101552 | accounts_go_totp_rollback |
| 22 | Basistabellen | ag_rb_accounts_go_20261227083824 | accounts_go_rollback |

Verwende für Rollback und Wiederherstellung durchgehend die Bibliothek mit
Migration 20261231230200. Schritt 2 erhält die Daten von 0.8.0. Ab Schritt 3
löscht ein Fremdschlüssel beim Entfernen eines Profils auch die gesicherten
Namen. Prüfe nach Migrate die Rechte erneut.

Schritt 3 sichert ausgefüllte Felder unter der UUID der jeweiligen Zeile.
Migrate stellt nur Felder vorhandener Zeilen wieder her. Verstoßen gesicherte
Werte gegen die Regeln, bricht Migrate ab. Erhalte die Sicherung, während
du den Konflikt behebst.

Schritt 8 verschiebt nur Einladungen, die zu einem Bereich gehören oder
vom Server stammen, samt Annahmen und laufenden Vorgängen. Alle anderen
Einladungen bleiben nutzbar. Migrate stellt die Zeilen wieder her. Wurde das
Konto dazu inzwischen gelöscht, bleibt der Verweis darauf leer.

Führe Migrate aus und stelle die Schlüssel wieder her, bevor du Anfragen
zulässt. Ältere Versionen mit reiner Passwortprüfung dürfen keine Konten
mit aktivem TOTP bedienen.

## HTTP auf dem Entwicklungsrechner nutzen

Lass `Config.AllowLoopbackHTTP` (bool) auf jedem Server beim Standardwert
false. Nur auf deinem Entwicklungsrechner kannst du true setzen. Dann kannst
du in WithInvitations etwa `http://localhost:3000/invite` als Ziel angeben.
SignInVerifiedIdentity und AttachOIDCIdentity akzeptieren dann zum Beispiel
`http://localhost:9000` als exakte Kennung des Ausstellers.
HTTP ist nur für `localhost` in ASCII unabhängig von der Großschreibung,
IPv4 aus `127.0.0.0/8` und IPv6 `[::1]` erlaubt, jeweils mit oder ohne Port.
Die Bibliothek fragt keinen DNS-Server ab. Die Regeln für Browser, Cookies
und Passkey-Origins bleiben gleich. WithOIDC verlangt weiterhin HTTPS.

## Passkeys

Setze PasskeyConfig.RequireUserVerification bei neuen Installationen auf
true. Dann muss das Gerät die Person bei der Anmeldung, beim Löschen und
bei Änderungen der Zugangsdaten verifizieren. Der Standard ist `preferred`.
Gib Personen ohne Passwort, deren Schlüssel sie nicht verifizieren können,
vor dem Wechsel zu `required` eine andere Anmeldemöglichkeit. Auch ein
gültiger Authenticator-Code ersetzt diese Prüfung nicht.

1. Führe Migrate aus. Reserviere accounts_go.passkey_credentials,
   accounts_go.passkey_ceremonies und ag_rb_accounts_go_20261227104136. Verwende
   pro Speicher eine feste RP-ID, damit die Geräte ihre Passkeys finden.
2. Rufe nach New oder NewWithTOTP die Methode WithPasskeys auf. Nur der
   zurückgegebene Dienst stellt die Passkey-Routen bereit. Setze wie im
   [Beispiel](../../examples/basic/main.go) alle Felder von PasskeyConfig.
   Für die RP-ID `example.org` eignen sich der Anzeigename `Example`, die
   Origin `https://app.example.org` und ein eigenes Cookie `__Host-passkey`.
   Binde für jede erlaubte HTTPS-Origin einen Handler ein. Begrenze die
   Versuche mit dem Schlüssel `passkey` pro Client bei beiden Anmeldeschritten.
3. Melde dich an. Sende bei beiden Registrierungsschritten das Sitzungscookie
   und den CSRF-Nachweis. Übergib BeginRegistration bei Bedarf den Nachweis. Wandle
   publicKey mit PublicKeyCredential.parseCreationOptionsFromJSON um und
   übergib das Ergebnis als publicKey an navigator.credentials.create.
   Das Gerät muss den Passkey auffindbar speichern und dich verifizieren.
   Die Anfrage verlangt keine Attestierung. Sende das Ergebnis von toJSON()
   an FinishRegistration.
4. Prüfe ID und Erstellungszeit mit ListPasskeys. Über HTTP erhältst du
   standardmäßig bis zu 64 Passkeys pro Seite. Mit `limit` kannst du die
   Seitengröße auf 1 bis 64 festlegen. Lass `cursor` bei der ersten Anfrage
   weg. Solange `next_cursor` nicht leer ist, übergib den Wert als `cursor`
   für die nächste Seite.
5. Melde dich ab und rufe BeginPasskeyLogin auf.
   Wandle publicKey mit parseRequestOptionsFromJSON
   um und rufe navigator.credentials.get ohne Benutzernamen auf. Sende das
   Ergebnis von toJSON() an FinishPasskeyLogin. Nur 200 startet eine Sitzung.
   Bei aktivem TOTP genügt der Passkey, wenn das Gerät dich bei der Einrichtung
   und jetzt verifiziert hat. Bei 202 schließt du die Anmeldung wie oben mit
   CompleteLogin ab.
6. Entferne einen Passkey mit RemovePasskey, ID und CSRF-Nachweis. Ohne
   nutzbare Alternative bleibt er erhalten und du erhältst 409.
   TOTP und Wiederherstellungscodes zählen nicht. Nach dem Entfernen kannst
   du offene Anmeldungen mit diesem Passkey nicht mehr abschließen.

Schließe jeden Vorgang innerhalb von fünf Minuten im selben Browser und
unter derselben Origin ab. Bleibe bei der Registrierung in derselben Sitzung.
Ein neuer Start ersetzt das HttpOnly-Cookie mit SameSite=Strict. Lehnt der
Server die Origin ab, bleibt der Versuch gültig. Nach erfolgreicher Prüfung
der Origin verbraucht der Abschluss den Versuch auch bei Fehlern. Sende
höchstens 64 KiB und beginne bei einem Fehler von vorn.

Implementiere für eigene Speicher PasskeyStore. Speichere nur den Hash
des Cookies. Verwende die 16 Bytes der Konto-UUID als Benutzerkennung.
Dekodiere IDs aus Base64url ohne Füllzeichen. Übernimm COSE-Schlüssel,
Transportwege, AAGUID (16 Bytes), Attestierungstyp, Zeitstempel und
Backup-Flags. Setze uv_initialized nur bei belegter Verifizierung während
der Einrichtung. Der Zähler muss steigen oder bei null bleiben. Sperre das
Konto, prüfe den aktuellen Schlüssel und speichere Zähler und Backup-Status
mit der Sitzung oder Challenge. Prüfe vor dem zweiten Faktor, ob die Bindung
in password_digest noch zu ID, Schlüssel und Erstellungszeit passt.

### Einen abgelehnten Zählerstand protokollieren

Der Standardwert von `PasskeyConfig.CounterRejected` ist nil. Wenn du
Ablehnungen protokollieren willst, weise dem Feld vor WithPasskeys eine
Funktion mit dieser Signatur zu.

```go
func(ctx context.Context, accountID uuid.UUID, credentialID string)
```

Steht der Zähler auf 7 und meldet eine sonst gültige Antwort 6, ruft die
Bibliothek deine Funktion einmal auf. Sie erhält den Kontext der Anfrage,
die Konto-UUID und Passkey.ID in Base64url ohne Füllzeichen. Der Aufruf
beginnt nach dem Rollback und endet, bevor FinishPasskeyLogin,
FinishCredentialPasskey oder FinishDeletionPasskey ErrUnauthorized
zurückgibt. Der Browser erhält weiterhin 401 `unauthorized`. Ist die Frist
abgelaufen oder die Signatur ungültig, bleibt die Meldung aus.
Wenn der Zähler nicht mehr steigt, kann das auf eine Kopie des Passkeys
hindeuten. Ein Beweis ist es nicht.

Rufe bei einem eigenen Speicher PasskeyAttempt.Verify mit dem gesperrten
Schlüssel und seinem aktuellen Zählerstand auf. Prüfe danach die Fristen
für die Passkey-Prüfung und den Vorgang. Ist eine abgelaufen, gib
ErrUnauthorized zurück. Schlägt die Prüfung innerhalb der Fristen fehl,
rolle die Transaktion zurück und gib die Verbindung frei. Reiche dann den
Prüffehler weiter.

## OpenID Connect

Reserviere für OpenID Connect accounts_go.oidc_identities,
accounts_go.oidc_attempts und ag_rb_accounts_go_20261227111927.

## Mit einer von der App geprüften Identität anmelden

Begrenze die Aufrufrate des Callbacks. Binde ihn mit state und, soweit
verfügbar, PKCE an diesen Browser. Prüfe Signatur, Issuer, Audience, Ablauf
und Nonce eines frischen ID-Tokens. Prüfe, dass die Organisation diesen
Anbieter eingerichtet hat, ihr die Domain gehört und der Anbieter die
Adresse bestätigt hat.

Rufe SignInVerifiedIdentity mit dem genauen Issuer und Subject auf.
Dafür brauchst du OIDCStore. WithOIDC ist optional. Bekannte Identitäten
brauchen keine Adresse. Übergib für neue Konten eine freie Adresse.
Setze AllowSignup nur, wenn die Organisation die Registrierung auch bei
eingeschränkter öffentlicher Anmeldung erlaubt. Eine belegte Adresse wählt
kein Konto aus. Schließe Microsoft-Importe über den eingebauten Ablauf ab.

Übergib eine ChallengeRequired vertraulich an CompleteLogin. Halte die
Challenge aus URL-Parametern und Logs heraus. Ergänze nach dem Grant die
Mitgliedschaften so, dass sich der Vorgang sicher wiederholen lässt.
Rufe SetSessionCookies mit den Einstellungen von Handler auf.

## Adressnachweis des Anbieters

In Admit meldet ProviderEmailVerified, ob der eingebaute Anbieter die
Kontoadresse bestätigt und ob die Anmeldung über einen Anbieter läuft.
Nur ein gültiges, passendes Feld `email` zählt. Beachte die Groß- und
Kleinschreibung der Claims.

| Anbieter | Claim | Gültige JSON-Werte |
| --- | --- | --- |
| Microsoft | `xms_edov` | `true`, `"true"`, `1`, `"1"` |
| Google, Apple | `email_verified` | `true`, `"true"` |
| Andere | `email_verified` | `true` |

Fordere `xms_edov` in der Microsoft-App-Registrierung an. Bei Microsoft
bleibt `email_verified` unbeachtet. Aktiviere OIDCProvider.TrustEmail nur
für Anbieter, die über ihre Adressen bestimmen. Dann genügt der Nachweis
bei der Registrierung für eine passende, von Hand übergebene Einladung.
E-Mail-Anmeldung, Passwortwiederherstellung und Löschlinks erfordern weiter
den Postfachnachweis. Die Bereinigung entfernt angenommene Einladungen an
die Kontoadresse auch ohne diesen Nachweis.

## Geprüfte Identität vom Server verknüpfen

Manche Apps prüfen ID-Token selbst, etwa weil jede Organisation ihren eigenen
Anbieter hat. Mit AttachOIDCIdentity verknüpfst du eine solche Identität mit
einem bestehenden Konto. Du brauchst dafür weder eine Sitzung noch WithOIDC.
Angemeldet ist danach noch niemand.

Rufe die Methode nur auf, wenn all das nachgewiesen ist:

- Deine App hat ein ID-Token von einem Anbieter geprüft, dem sie für diese
  Organisation vertraut. Issuer und Subject stammen aus diesem Token.
- Der Anbieter hat die Adresse bestätigt.
- Die Domain der Adresse gehört nachweislich der Organisation.
- Das Konto gehört bereits zur Organisation.

Eine gleiche Adresse reicht nie aus. Sonst könnte jeder, der den Anbieter
kontrolliert, beliebige Konten übernehmen.

Mit einer leeren Adresse speicherst du keine. Rufst du die Methode für
dasselbe Konto noch einmal auf, ändert sich nichts und du bekommst keinen
Fehler. ErrConflict heißt, dass die Identität schon an einem anderen Konto
hängt, auch wenn dieses auf seine Löschung wartet, oder dass ein offener
Microsoft-Import sie reserviert. Ein solcher Import wird bei der nächsten
Anmeldung abgeschlossen. ErrUnauthorized heißt, dass es das Konto nicht gibt
oder dass es gelöscht ist. Halte den Aufruf im Audit-Log deiner App fest.

Ein eigener Speicher kann dafür IdentityAttachStore implementieren. Fehlt das
Interface, bekommst du ErrForbidden.

## Private und geschäftliche Microsoft-Konten

Setze OIDCProvider.Issuer für beide Kontoarten auf
`https://login.microsoftonline.com/common/v2.0`. Ersetze `common` für
Geschäfts- und Schulkonten durch `organizations`, für private Konten durch
`consumers` oder für einen einzelnen Mandanten durch dessen UUID.
Private Konten gehören zum Mandanten `9188040d-6c67-4c5b-b112-36a304b66dad`.
So begrenzt du common auf zwei Mandanten.

```go
MicrosoftTenants: []string{
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "9188040d-6c67-4c5b-b112-36a304b66dad",
},
```

Ohne MicrosoftTenants gelten alle Mandanten des gewählten Endpunkts.
Verwende kanonische UUIDs in Kleinbuchstaben. WithOIDC lehnt leere Listen,
unpassende Mandanten und Überschneidungen zwischen Anbietern ab. Die
Discovery nutzt den eingerichteten Endpunkt. Signaturschlüssel und signierte
Mandantenkennung müssen zum konkreten Issuer passen. Die direkte Anmeldung
und die Rückkehr zur App verwenden diesen Issuer und das genaue Subject.
Starte die Anmeldung nach Änderungen an den Regeln neu. Bestätige das
Postfach separat.

Übernimm bei einem Alias issuer und subject aus AccountSignInMethods in
Identity für UnlinkOIDCIdentity. Sende dieses JSON per POST an
`/v1/accounts/current/oidc/unlink`. Verwende Sitzung, Origin, CSRF und
frischen Nachweis wie bei anderen Änderungen an Anmeldedaten.

```json
{
  "provider": "work",
  "issuer": "https://login.microsoftonline.com/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/v2.0",
  "subject": "person"
}
```

Fehlt der Issuer beim Alias oder ist er ungültig, erhältst du 400.
Ausgeschlossene Verknüpfungen haben keinen Anbieter und zählen beim
Entfernen der letzten Anmeldemethode nicht mit. Für feste Anbieter bleibt
UnlinkOIDC ohne issuer gültig. Implementiere für Aliasse TenantStore.
Prüfe mit FirstFactors.UsableIssuer alle gespeicherten Issuer im selben
Datenstand und beim Entfernen von Verknüpfungen und Passkeys unter Sperre.

## Microsoft-Konten importieren

Stoppe Datenverkehr und Hintergrundaufgaben. Führe Migrate nach der Migration
für oidc_returns aus. Aktualisiere vor dem Neustart alle Server. Prüfe in
accounts_go_version, wann Migration 20261228154000 an der Reihe ist.
Bei der Rücknahme dieser Migration verschiebt Rollback
accounts_go.microsoft_identity_imports ins geschützte Schema aus der
Tabelle oben. Stelle die Daten vor dem Neustart mit Migrate wieder her.
Verwende nur eindeutige, vertrauenswürdige Zuordnungen. Fehlt der Nachweis
oder wechselt die Client-ID, nutze die Kontowiederherstellung oder verknüpfe
den Anbieter aus einer gültigen Sitzung neu.

Binde eine neue UUIDv7, die UUID des aktiven Kontos, die ursprüngliche
Client-ID, das genaue Subject, die unbestätigte E-Mail-Adresse oder NULL,
den ursprünglichen Zeitpunkt der Verknüpfung und den Importzeitpunkt.

```sql
INSERT INTO accounts_go.microsoft_identity_imports
    (id, account_id, client_id, subject, email, linked_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7);
```

Implementiere für eigene Importe MicrosoftImportStore. Reserviere Client-ID
und Subject gegen Registrierung und Verknüpfung. Sperre das aktive Konto,
prüfe die Zuordnung erneut und lehne bestehende konkrete Verknüpfungen ab.
Offene Importe gewähren keinen Zugriff und zählen als keine Anmeldemethode.
Nur die neueste Challenge gilt. Prüfe Client, Mandant und Eigentümer erneut.
Löse vor dem Löschen von Challenges die Verweise darauf. Speichere nach
allen Nachweisen die Verknüpfung, die optionale Adresse und die Sitzung
zusammen mit dem Löschen des Imports in einer Transaktion. Vergleiche die
Konto-UUID vor und nach der Anmeldung. Prüfe Issuer und Zeitpunkt in
AccountSignInMethods und kontrolliere, dass der Import für Client-ID und
Subject verschwunden ist.

## Nach der Anmeldung beim Anbieter zur App zurückkehren

Reserviere accounts_go.oidc_returns und ag_rb_accounts_go_20261228135800.
Führe Migrate aus und aktualisiere alle Server, bevor du die Weiterleitung
einschaltest. Stoppe vor der Rücknahme den Datenverkehr. Prüfe in
accounts_go_version, wann Migration 20261228135800 an der Reihe ist.
Bei der Rücknahme dieser Migration verschiebt Rollback die laufenden
Vorgänge und Ergebnisse in das geschützte Schema.
Stelle sie mit Migrate wieder her, bevor du Anfragen zulässt.

1. Verwende nach WithOIDC den Dienst aus `WithOIDCReturn("/app/resume")`.
   Wähle auf allen Servern denselben Pfad einschließlich des Präfixes der
   App. Die Zielseite liegt unter der HTTPS-Origin von Handler. Verwende
   weder Abfrageparameter noch Fragmente oder kodierte Zeichen. Bei einer
   API unter `/auth` bleibt zum Beispiel `/auth/v1/oidc/work/callback`
   beim Anbieter registriert. Ohne WithOIDCReturn bleibt der Endpunkt für
   Ergebnisse ausgeschaltet.
2. Sende beim Start der Anmeldung, Registrierung, Verknüpfung oder
   Bestätigung einer Änderung oder Löschung zusätzlich `"redirect": true`.
   Sonst erhältst du direkt JSON. Merke dir attempt_id und den Vorgang nur
   im aktuellen Tab und öffne authorization_url. Jeder neue Start ersetzt
   das gemeinsame Browser-Cookie, auch bei einem anderen Anbieter.
   Beim Rückruf und beim Abruf bleibt es bis zum Ablauf erhalten.
3. Folge der Antwort 303 mit GET, auch nach dem POST von Apple. Der
   Rückruf speichert das Ergebnis und lässt das Konto unverändert.
   Sende von der Zielseite `{"attempt_id":"…"}` als JSON per POST an
   `/auth/v1/oidc/results` mit der exakten Origin der App und den Cookies.
   Der Sitzungszustand muss dem beim Start entsprechen. Für angemeldete
   Aktionen brauchst du die ursprüngliche Sitzung und den Wert des
   CSRF-Cookies in X-CSRF-Token. Eine Minute nach der Prüfung oder fünf
   Minuten nach dem Start verfällt das Ergebnis, je nachdem, was zuerst
   eintritt.
4. Lösche die Angaben im Tab. Bei 200 erhältst du das Konto und die
   Sitzungscookies. 204 bestätigt die Verknüpfung. Prüfe bei 202 kind,
   challenge und expires_at. Für login folgt CompleteLogin. Prüfe bei
   credential auch operation. Bei credential und deletion musst du den
   Nachweis vor Ablauf der ursprünglichen Frist mit der Aktion einreichen.
5. 403 oidc_refused bedeutet Abbruch, 502 oidc_failed einen Fehler beim
   Anbieter und 410 oidc_stale ein fehlendes oder verbrauchtes Ergebnis.
   Starte nach verlorener Weiterleitung neu. Fehlt die Antwort auf den
   Abruf, prüfe zuerst die Sitzung oder die Verknüpfungen. Verwende
   Ergebnisse und Nachweise nur einmal.

Lass Protokollparameter beim registrierten Rückruf. Übernimm sie weder
in die Navigation noch in den Browserspeicher. Halte Abfrageparameter,
Anfrageinhalte, Autorisierungsadressen, Cookies und Antworten aus den
Protokollen von App und Proxy und aus der Telemetrie heraus. Begrenze
die Häufigkeit von Start, Rückruf und Abruf.

Eigene Speicher brauchen OIDCReturnStore nur für Weiterleitungen.
Speichere Versuch und Bindung zusammen und schließe diese Versuche von
TakeAttempt aus. Verbrauche den Versuch vor dem Austausch und speichere
einmalig die geprüfte Identität oder den Fehler. Speichere für Browser
und Sitzung nur Hashwerte. Prüfe beim atomaren Verbrauch vor der
Kontoaktion ID, Browser, Konfiguration und Frist. Prüfe Sitzung, Konto
und Vorgang erneut. Die ursprüngliche Frist gilt auch für den zweiten
Faktor. Entferne abgelaufene Einträge und lösche Kontodaten bei der
Bereinigung.

## Einladungen

Aktiviere InvitationConfig.AcceptAddressed nur, wenn Personen bei der ersten
Registrierung per E-Mail allen Gruppen beitreten sollen, die sie eingeladen
haben. Informiere sie vorher. Zuerst gilt die mitgebrachte Einladung, dann
folgen offene Einladungen an das Postfach in UUID-Reihenfolge über alle
Bereiche und Versandarten hinweg. Bis zu 100 Annahmen gelingen zusammen.
Bei einem Fehler setzt der Dienst Konto, Link und Rechte zurück. Weitere
Einladungen und solche für bestehende Konten müssen die Personen einzeln
annehmen. Bei `invitation_only` öffnen sie vor der Anforderung des
E-Mail-Links eine Einladung.

Mit Einladungen legst du fest, wer ein Konto anlegen darf, und gibst neuen
oder bestehenden Personen Rechte in deiner App. Den Ablauf im Browser
beschreibt die [englische Fassung](../design.md#send-and-accept-a-link).

1. Reserviere accounts_go.invitations, accounts_go.invitation_acceptances,
   accounts_go.invitation_flows und die Rollback-Schemas aus den Zeilen 6 und 7
   der [Tabelle](#migrationen-zurücknehmen). Stoppe Datenverkehr und
   Hintergrundprozesse, führe Migrate aus und vergib die Rechte aus
   [serve.sql](../serve.sql). Aktualisiere alle Instanzen, bevor du die
   Registrierung einschränkst oder Links verschickst.
2. Rufe WithMail für den Versand, dann WithInvitations und zuletzt
   WithSignInPolicy auf und verwende jeweils den Rückgabewert. Setze
   Destination auf eine feste HTTPS-Adresse deiner App. Auf der Seite dort
   dürfen keine fremden Skripte laufen.
3. Entscheide in Authorize, wer Einladungen erstellt, auflistet und widerruft.
   Beim Auflisten kommt zuerst nil an, danach jede gespeicherte Einladung.
   Was du ablehnst, fehlt in der Liste. Rufe weitere Seiten ab, bis
   next_cursor leer ist, auch wenn eine Seite keine Einträge hat.
4. Schreibe in Apply nur mit der übergebenen Transaktion. Acceptance.ID ist
   die eindeutige ID der Annahme. Bei einem Fehler nimmt der Dienst alles
   zurück, auch ein neues Konto. Verschicke dort keine E-Mails und rufe keine
   anderen Dienste auf.
5. Setze SignupMode auf `open`, `invitation_only` oder `closed`. Bei `closed`
   entstehen keine neuen Konten, bestehende können Einladungen weiter annehmen.

Authorize beim Widerruf, Admit bei der Annahme und Allow für die Adresse einer
Bestätigung laufen innerhalb einer Transaktion. Sie dürfen keine weitere
Verbindung aus demselben Pool anfordern.

Wer sein Konto löscht, widerruft damit sofort alle eigenen Einladungen ohne
Bereich. Bei der Bereinigung verschwinden sie ganz. Einladungen eines Bereichs
bleiben offen: Der Dienst entfernt nur den Verweis auf das Konto und behält
den angezeigten Namen, die Annahmen und die Zahl der Nutzungen. War die
Adresse des Kontos bestätigt, löscht die Bereinigung auch die Einladungen an
diese Adresse.

### Einladungen einem Bereich zuordnen

Eine Organisation hat zwei Administratoren. Der eine lädt jemanden ein und
verlässt danach die Organisation. Der andere muss den Link trotzdem sehen und
widerrufen können. Dafür gibst du der Einladung einen Bereich mit, zum
Beispiel die ID der Organisation.

1. Führe Migrate aus und aktualisiere alle Instanzen, bevor die erste
   Einladung mit Bereich oder vom Server entsteht. Ältere Instanzen können
   Zeilen ohne Aussteller nicht lesen und beachten den Bereich nicht.
2. Prüfe in Authorize das Feld Scope und setze erst dann
   InvitationConfig.Scoped auf true. Der Standardwert ist false, weil eine
   Regel, die Scope nicht kennt, sonst Anfragen für jeden Bereich erlauben
   würde. Solange er gilt, beantwortet der Dienst solche Anfragen mit 403.
3. Sende `scope` beim Erstellen mit. Der Wert hat 1 bis 100 Zeichen, enthält
   keine Steuerzeichen und lässt sich später nicht ändern. Er darf nicht
   nur aus Leerraum bestehen. Der Dienst vergleicht ihn Zeichen für Zeichen.
4. Rufe die Liste mit GET `/v1/invitations?scope=team-7` ab. Authorize bekommt
   zuerst ein Objekt, in dem nur der Bereich steht, und danach jede
   gespeicherte Einladung. Die Einträge enthalten `scope`, `email` und
   `payload`. Erlaube den Zugriff deshalb nur Personen, die das lesen dürfen.
5. Widerrufe mit DELETE `/v1/invitations/{id}?scope=team-7`. Authorize prüft
   den Bereich, bevor der Dienst nach der ID sucht. Eine Ablehnung verrät
   deshalb nicht, ob es die ID gibt. Gehört die ID zu einem anderen Bereich,
   kommt 204 zurück und die Einladung bleibt, wie sie ist.

Ohne `scope` geht es beim Auflisten und Widerrufen nur um die eigenen
Einladungen ohne Bereich, und in der Liste fehlen `email` und `payload`. Wer
seine Rechte in einem Bereich verliert, kommt auch an die Einladungen nicht
mehr heran, die er dort selbst erstellt hat.

### Einladungen vom Server aus verwalten

Diese Go-Methoden setzen WithInvitations voraus. Über HTTP sind sie nicht
erreichbar, und weder Authorize noch Allow wird gefragt. Rufe sie deshalb nur
aus vertrauenswürdigem Code auf, etwa aus einem Befehl für den Betrieb.
InvitationConfig.Scoped spielt für sie keine Rolle.

| Methode | Wirkung |
| --- | --- |
| CreateServerInvitation | Erstellt eine Einladung ohne Aussteller, als Link oder per E-Mail. Bei der Annahme laufen Admit und Apply wie sonst auch. |
| ListServerInvitations | Listet die Einladungen eines Bereichs auf, mit nil alle ohne Bereich, egal wer sie erstellt hat. Die Einträge enthalten `email` und `payload`. |
| RevokeServerInvitation | Widerruft eine beliebige Einladung über ihre ID. Fehlt sie oder ist sie schon widerrufen, passiert nichts. |
| ImportInvitation | Übernimmt eine Einladung aus einem anderen System mit UUIDv7, Zeiten, Zahl der Nutzungen und Prüfsumme des Tokens. |

Die Bibliothek führt kein Audit-Log. Halte jede Einladung, die der Server
erstellt, widerruft oder importiert, im Audit-Log deiner App fest und trage
dort den Server als Urheber ein.

ImportInvitation erwartet den SHA-256-Wert des Tokens in genau der Schreibweise,
die im Link steht. Das Token muss aus 32 zufälligen Bytes in Base64url ohne
Füllzeichen bestehen, also aus 43 Zeichen. Hat dein System den Wert aus den
dekodierten Bytes berechnet, musst du die Einladungen neu ausstellen. Gibt es
die ID oder den SHA-256-Wert schon, bekommst du ErrConflict. Fehlt das Konto des
Ausstellers oder ist es gelöscht, bekommst du ErrUnauthorized. Für einen Import
ohne Aussteller lässt du IssuerID auf nil.

## Anmeldung per E-Mail

Du kannst die Anmeldung allein per E-Mail anbieten. Deine App entscheidet,
wer sich anmelden darf, und übernimmt Warteschlange und Versand.

1. Reserviere accounts_go.email_sign_ins und ag_rb_accounts_go_20261228140000.
   Stoppe für Migrate den Verkehr und die Hintergrundjobs. Vergib vor dem
   Neustart auch bei deaktivierten Links die Rechte aus serve.sql. Der
   Trigger braucht Zugriff auf email_sign_ins für Registrierung,
   Adressänderung und Löschung.
   Führe Migrate aus und aktiviere die Links erst, wenn alle Instanzen
   aktualisiert und gleich eingerichtet sind. Stoppe vor dem Rollback
   Anfragen und Versand. Migrate stellt die gesicherte Tabelle wieder her.
2. Verwende jeweils den Rückgabewert von WithMail, WithEmailSignIn und
   WithSignInPolicy in dieser Reihenfolge. Anfangs ist die Anmeldung per
   E-Mail aus. Mit DisablePasswordLogin kannst du auf Passwörter verzichten.
   PasswordReset bleibt unabhängig davon. Bei DisableSignup erhalten nur
   bestehende Konten mit bestätigter aktueller Adresse einen Link. Übernimm
   die Bestätigung beim Import nur bei nachgewiesenem Zugriff aufs Postfach.
3. Zeige die Option, wenn SignInMethods für email_sign_in true meldet.
   Sende die Adresse per POST an `/v1/email-sign-ins` unter dem Pfad der
   App. Verwende bei beiden Anfragen JSON und die genaue Origin der App.
   Zeige bei jeder leeren Antwort mit 202 „Prüfe dein Postfach, falls du
   dich mit dieser Adresse anmelden darfst.“ Begrenze in Allow die Anfragen
   je Quelle und je normalisierter Adresse getrennt über alle Instanzen.
   Beim Einlösen gilt das Limit je Quelle mit dem Schlüssel email_sign_in.
4. Reihe den Auftrag ohne Wartezeit ein. Admit prüft beim Versand und beim
   Einlösen das Konto oder dieselbe vorgeschlagene UUID samt Adresse.
   Verwende für EmailSignIn den Empfänger und ExpiresAt. Setze das Geheimnis
   ins Fragment einer festen HTTPS-Adresse der App. Entferne das Fragment
   sofort und behalte den Wert nur im Arbeitsspeicher. Beim Öffnen und in
   der Vorschau bleibt der Link gültig. Halte ihn aus Protokollen und
   Nutzungsstatistiken heraus.
5. Sende den Wert als token erst nach einem Klick zur Bestätigung per POST
   an `/v1/email-sign-ins/confirm`. Der jüngste Link gilt ab der Anfrage
   15 Minuten. Fordere bei 400 einen neuen an. Bei 202 bleiben die Cookies
   aus. Bei next_step email_passkey folge dem nächsten Abschnitt. Sonst
   sende die Challenge binnen fünf Minuten mit einem TOTP oder
   Wiederherstellungscode an `/v1/sessions/complete`. Admit prüft den Zugang
   erneut. Erst bei 200 erhältst du Cookies. Ein neues Konto hat eine
   bestätigte Adresse und kein Passwort. Bei einer erneuten Anmeldung
   erhältst du nach Abschluss eine Nachricht.

Für Änderungen an Zugangsdaten und zum Löschen gilt der Link als Anmeldung
ohne eigenen weiteren Nachweis. Hat das Konto keine anderen Zugangsdaten, kannst
du damit [einen Löschlink anfordern](#nach-kürzlicher-anmeldung-löschen). Implementiere bei eigener Speicherung
EmailSignInStore. Sperre zuerst das Konto und dann den Nachweis. Ordne
Anfragen nach Zeitpunkt und UUIDv7. Behalte den jüngsten Stand auch nach
dem Einlösen und bei Versandfehlern. Entferne abgelaufene Einträge bei der
Ausgabe. Speichere nur Prüfsummen und sperre bei Fehlern nur den betroffenen
Link. Prüfe Konto, Bestätigung, freie Adresse und Frist in derselben
Transaktion, in der du den Link verbrauchst und bei Bedarf das Konto
anlegst. Speichere dabei eine frische Sitzung oder binde die Challenge an
Postfach und zweiten Faktor. Prüfe beim Abschluss beides und die Freigabe
der Methode erneut. Sperre Nachweise bei Adressänderung und Löschung.
Das [Beispiel](../../example_test.go) enthält beide Sprachfassungen.

### Passkey nach dem Link verlangen

1. Führe Migrate bis 20261231230200 aus und wende [serve.sql](../serve.sql)
   an. Aktualisiere alle Instanzen und Hintergrundprozesse, bevor du die
   Auswahl freigibst. Rufe WithEmailPasskeyFactor auf der Kopie mit
   WithEmailSignIn und WithPasskeys auf. Behalte TOTP für bestehende
   Einrichtungen bei. Halte während des Rollbacks alle Anfragen und
   Hintergrundprozesse an. Schritt 1 verschiebt alle vier Tabellen zusammen.
   Stelle sie mit Migrate wieder her und prüfe die Rechte, bevor du den
   Betrieb mit kompatibler Software fortsetzt.
2. Lies email_passkey_enabled und email_passkey_ids über die Kontomethoden
   oder AccountSignInMethodsWithEmailPasskeys. Die Pflicht gilt auch bei
   leerer Liste. Registriere bei Bedarf einen Passkey. Wähle ihn danach
   ausdrücklich aus. Sende unter `/v1/accounts/current/email-passkeys`
   credential_id per POST an `/begin` und die signierte Antwort an
   `/finish`. Behalte das Cookie. Jede Änderung braucht eine bestätigte
   Adresse, eine Browsersitzung, den CSRF-Nachweis und eine kürzlich
   abgeschlossene Anmeldung. Melde dich bei Bedarf erneut an.
3. Sichere passkey_codes bei der Aktivierung offline. Andere Sitzungen
   enden auch auf Mobilgeräten. Wähle weitere Passkeys genauso aus. Die
   Codes bleiben gültig. Entferne eine Auswahl per DELETE mit der ID.
   Beim Abwählen oder Löschen muss ein ausgewählter Passkey bleiben.
   DELETE auf der Sammlung hebt die Pflicht auf und löscht die Codes.
   Änderungen machen offene Anmeldelinks und Challenges per E-Mail ungültig.
4. Bei EmailPasskeyRequired oder 202 mit next_step email_passkey sende
   challenge per POST an `/v1/email-sign-ins/passkeys/begin`. Sende
   challenge und die signierte Antwort als credential an
   `/v1/email-sign-ins/passkeys/finish`. Bei totp_required kommt totp_code
   oder ein ungenutzter recovery_code des Authenticators hinzu. Die
   Benutzerverifikation ersetzt diesen Nachweis auch bei Einladungen nicht.
5. Fehlen alle ausgewählten Passkeys, sende challenge und passkey_code
   an `/v1/email-sign-ins/passkeys/recovery/begin`. Das verbraucht den
   Code. Sende challenge und die Registrierung als credential an
   `/recovery/finish` unter derselben Passkey-Route. Nutze die Optionen
   und das neue Cookie für die abschließende Signatur. Erst
   FinishEmailPasskeyLogin erstellt die Sitzung, aktiviert den Ersatz als
   einzige Auswahl, erneuert die Codes und beendet frühere Sitzungen.
   Alte Passkeys bleiben für die direkte Anmeldung registriert. Die
   E-Mail allein reicht zur Wiederherstellung nicht aus.
6. Die fünf Minuten laufen ab Bestätigung des Links. Halte Geheimnisse
   aus URLs und Protokollen heraus. Implementiere EmailPasskeyStore auch
   innerhalb von Einladungstransaktionen. Sperre das Konto bei Änderungen
   und Anmeldung. Lehne ältere Abschlüsse für geschützte Konten ab.
   Speichere alle Nachweise, Einladung und Sitzung in einer Transaktion.

## E-Mails für Benutzerkonten einrichten

1. Führe Migrate aus und reserviere accounts_go.account_mail_tokens und
   ag_rb_accounts_go_20261227114539. Verwende auf allen Servern dieselben Einstellungen.
   Rufe NewWithMail auf. Wenn du NewWithTOTP verwendest, rufe anschließend
   WithMail auf und arbeite mit dem zurückgegebenen Dienst weiter.
2. Das [Beispiel](../../examples/basic/main.go) verschickt E-Mails, sobald du
   die [SMTP-Einstellungen](#smtp-einstellungen) setzt. Standardmäßig kann nur der Betreiber
   den Zugang wiederherstellen. Wenn du das Zurücksetzen per E-Mail erlaubst,
   setze ACCOUNTS_PASSWORD_RESET auf true. Angemeldete Personen können ihr
   Passwort unabhängig davon ändern.
3. Erstelle in Send die Nachricht für Message.Recipient passend zu
   Message.Purpose. Verwende für Links eine fest vorgegebene HTTPS-Origin
   deiner Anwendung und setze das Token hinter das Rautezeichen im URL-Fragment.
   Lade auf der Zielseite keine Skripte von Dritten und entferne das Token
   sofort aus dem Browserverlauf. Sende die JSON-Anfrage an den
   [HTTP-Endpunkt](../../api/openapi.yaml) erst, wenn die Person die Aktion
   ausdrücklich bestätigt. Protokolliere weder Nachrichten noch Token oder
   Anfrageinhalte. Behandle Versandfehler innerhalb deines Adapters.
4. Submit muss sofort zurückkehren. Begrenze die Zahl paralleler Aufträge und
   setze für jeden angenommenen Auftrag eine eigene Zeitgrenze. Wenn alle
   Plätze belegt sind, gib false zurück. Prüfe die Zugangsberechtigung anhand
   der Kontodaten, die beim Ausführen des Auftrags vorliegen.
5. Begrenze Anfragen serverübergreifend pro Client und normalisierter
   E-Mail-Adresse. Begrenze das Einlösen von Links pro Client und Zweck
   sowie die Zahl der gleichzeitig berechneten Passwort-Hashes.

### Adresse bestätigen und Passwort zurücksetzen

Weder die Registrierung per Passwort noch die über einen Anbieter belegt
den Zugriff auf das Postfach. Rufe nach der Registrierung
RequestEmailConfirmation mit Sitzung und CSRF-Nachweis auf. Der Link geht
nur an die gespeicherte Adresse. Rufe ConfirmEmail mit dem Token innerhalb
von 24 Stunden auf. Das geht auch bei Konten ohne Passwort.

Übergib RequestPasswordReset die E-Mail-Adresse. Jede gültige Anfrage erhält
HTTP 202, auch wenn du die Funktion deaktiviert hast, ein Limit greift oder
Submit den Auftrag ablehnt. Einen Link erhalten nur zugelassene Konten mit
bestätigter Adresse und vorhandenem Passwort. Übergib ResetPassword innerhalb
von 30 Minuten das Token und das neue Passwort (token und newPassword im
JSON-Objekt). Beim Zurücksetzen beendet der Dienst alle Sitzungen und
widerruft alle API-Schlüssel in derselben Transaktion. Das gilt auch
ohne WithAPIKeys.
Zweite Faktoren und verknüpfte Anmeldeverfahren bleiben erhalten. Melde dich
erneut an.

Beide Endpunkte antworten beim Einlösen mit HTTP 204 ohne Cookies.
Ein ungültiger Link ergibt HTTP 400. Pro Konto und Zweck gilt nur der
neueste Link. Eine Passwortänderung macht offene Links zum Zurücksetzen und
zum Löschen des Kontos ungültig. Wenn der Versand fehlschlägt, löscht der Dienst den zugehörigen
Hash. Fordere dann einen neuen Link an.

### Benachrichtigung bei der Anmeldung

Nach erfolgreicher Anmeldung an einem bestehenden Konto erhält Send eine
Nachricht mit dem Zweck NewSignIn, sofern die aktuelle Adresse bestätigt ist.
Bei der Registrierung, beim Verknüpfen einer Identität und bei einer offenen
Challenge entfällt die Nachricht. Auch wenn der Versand scheitert, bleibt
die Sitzung gültig. Beim Herunterfahren können offene Versandaufträge
verloren gehen.

### Eigene Speicher

Implementiere MailStore und speichere nur die Hashes der Token. Sperre das
aktive Konto, bevor du die Anmeldedaten und den Bestätigungsstatus erneut
prüfst. Prüfe bei einer Bestätigungsanfrage auch die auslösende Sitzung.
Prüfe beim Einlösen die normalisierte Adresse, den Zweck, den Hash und die
Ablaufzeit erneut. Schon zum Ablaufzeitpunkt ist der Link ungültig.
Lehne hier den Zweck deletion ab. Wenn eine Adresse bestätigt wird, entferne
einen älteren Löschlink.
Verbrauche das Token und ändere das Konto in derselben Transaktion.
Wenn du die Adresse außerhalb der Bibliothek änderst, lösche die Bestätigung
und alle offenen Nachweise.

### SMTP-Einstellungen

Welcher Absender in einer E-Mail steht, legt der Adapter deiner App fest, denn
die Nachricht an Send enthält keinen. Das gilt für jeden Zweck. Der
[Adapter im Beispiel](../../examples/basic/smtp.go) liest beim Start diese
Variablen:

| Variable | Typ | Standard | Beispiel |
| --- | --- | --- | --- |
| `ACCOUNTS_SMTP_HOST` | Hostname ohne Port | Keiner, Versand ist aus | `smtp.example.com` |
| `ACCOUNTS_SMTP_PORT` | Zahl von 1 bis 65535 | `587` | `465` |
| `ACCOUNTS_SMTP_USER` | Text | Keiner, ohne Anmeldung | `mailer` |
| `ACCOUNTS_SMTP_PASSWORD` | Text | Keiner | `synthetic-password` |
| `ACCOUNTS_SMTP_PASSWORD_FILE` | Pfad einer Datei mit dem Passwort | Keiner | `/run/secrets/smtp` |
| `ACCOUNTS_SMTP_TLS` | `starttls` oder `tls` | `starttls` | `tls` |
| `ACCOUNTS_SMTP_FROM` | Eine Adresse mit oder ohne Namen | Keiner, mit Host erforderlich | `My App <no-reply@example.com>` |

Solange der Host fehlt, haben die übrigen Variablen keine Wirkung. Benutzer und
Passwort gehören zusammen. Das Passwort gibst du entweder direkt oder über eine
Datei an, wobei Leerraum am Anfang und Ende der Datei nicht zählt.

Mit `tls` ist die Verbindung vom ersten Byte an verschlüsselt, meist auf
Port 465. Bei `starttls` bricht das Beispiel den Versand ab, wenn der Server
kein STARTTLS anbietet. Unverschlüsselt verschickt es nichts.

In deiner App verwendest du dein eigenes Präfix, zum Beispiel
`MY_APP_SMTP_FROM="My App <no-reply@example.com>"`. Für den Absender gilt:

- Enthält der Name ein Komma, muss er innerhalb des Werts in
  Anführungszeichen stehen: `"Acme, Inc." <no-reply@example.com>`.
- Wenn der Name fehlt, nimm den Namen deiner App. Im Beispiel ist das `Example`.
- Der Name gehört nur in den Header `From` und wird dort kodiert, wenn er
  andere Zeichen als ASCII enthält. Im Envelope steht die Adresse ohne Namen.

Wenn deine App in E-Mails Texte von Nutzern übernimmt, musst du einschränken,
was sie eingeben dürfen. Deshalb lässt das Beispiel solche Texte weg, etwa
den Namen der einladenden Person und den Zweck der Einladung.

Die Links in den E-Mails führen zu `/confirm-email`, `/reset-password`,
`/sign-in`, `/confirm-deletion` und `/join` unter `https://localhost:8443`.
Seiten dafür hat das Beispiel nicht. Wenn der Versand scheitert, findest du den Zweck der Nachricht
und den fehlgeschlagenen Schritt in der Standardfehlerausgabe.

## API-Schlüssel

1. Reserviere accounts_go.api_keys und ag_rb_accounts_go_20261227135804. Führe
   Migrate aus, bevor du Anfragen zulässt. Aktualisiere alle Instanzen,
   bevor du Schlüssel ausgibst. Ältere Versionen können beim Zurücksetzen
   des Passworts keine Schlüssel widerrufen. Rollback verschiebt die Tabelle
   samt Daten in das geschützte Schema. Lass Anfragen erst wieder zu, wenn
   Migrate die Tabelle wiederhergestellt hat und alle Instanzen Schlüssel
   widerrufen können.
2. Verwende den Dienst, den WithAPIKeys zurückgibt. Wähle ein festes Präfix
   aus mindestens einem ASCII-Buchstaben, einer Ziffer oder einem der Zeichen
   `-._~`. Mit Limit legst du die Obergrenze pro Konto fest. Bei null entfällt
   sie. Create erhält das zugelassene Konto, den gewünschten Scope und bei
   Bedarf den Ablaufzeitpunkt in UTC. Prüfe, welche Berechtigungen das Konto
   für welche Dauer vergeben darf.
3. Verwalte Schlüssel mit dem Sitzungscookie über /v1/accounts/current/api-keys.
   POST und DELETE verlangen zusätzlich Origin sowie das CSRF-Cookie und den
   CSRF-Header. Speichere den geheimen Wert aus der Antwort mit HTTP 201
   sicher ab. Du siehst ihn nur einmal. Halte ihn aus Protokollen, URLs und
   Telemetriedaten heraus. Ersetze verlorene Schlüssel. ListAPIKeys liefert
   bis zu 64 Einträge pro Seite. Abgelaufene Schlüssel bleiben sichtbar und
   zählen bis zum Widerruf mit. Die Gültigkeit endet genau zum gespeicherten
   Zeitpunkt mit einer Genauigkeit von einer Mikrosekunde.
4. Übertrage das Bearer-Token über TLS. Übergib VerifyAPIKey den Kanal und
   die Berechtigung, die deine Anwendung für die Route vorgibt. Nach der
   Zulassungsprüfung erhält Use die Metadaten ohne Geheimnisse. Prüfe bei
   jeder Anfrage Scope, Kanal und Berechtigung sowie den Zugriff auf die
   einzelne Ressource. Begrenze die Anfragerate und protokolliere Ablehnungen
   mit den UUIDs von Konto und Schlüssel. Ein API-Schlüssel berechtigt weder
   zur Kontoverwaltung noch zur Schlüsselverwaltung.
5. Übernimm beim Import die UUIDs von Konto und Schlüssel, Namen, Scopes
   und Zeitstempel. Lass fehlende Ablaufzeiten leer. Kopiere nur den 32 Byte
   langen SHA-256-Hash des gesamten Tokens. Dazu gehören das Präfix und die
   32 Zufallsbytes in Base64url-Kodierung ohne Füllzeichen. Behalte das
   Präfix und die Regeln für die Scopes bei. Importiere keinen Klartext.

Wenn du als Betreiber ein Passwort zurücksetzt, sperre zuerst das Konto.
Ändere das Passwort, beende die Sitzungen und rufe `storage.RevokeAccountAPIKeys(ctx, tx, id, now)`
in derselben pgx-Transaktion auf. Brich die Transaktion bei einem Fehler ab.
Die Schlüsselausgabe aktualisiert die Kontozeile. Meldet PostgreSQL einen
Serialisierungsfehler (SQLSTATE 40001), wiederhole die gesamte Transaktion
mit einem neuen Snapshot. Wer sein Passwort in einer laufenden Sitzung
ändert, behält seine Schlüssel.

Implementiere für einen eigenen Speicher APIKeyStore. Sperre zuerst das
aktive Konto, auch wenn es kein Passwort hat. Sperre dann die Sitzung und
prüfe erneut, ob sie abgelaufen ist oder widerrufen wurde. Prüfe vor dem
Einfügen die Obergrenze. Liefere die Metadaten aller noch gültigen und
abgelaufenen Schlüssel ohne Widerruf nach dem Cursor in aufsteigender
UUID-Reihenfolge. Beachte die angeforderte Seitengröße einschließlich der
zusätzlichen Zeile für die nächste Seite. Prüfe Hash, Konto, Scope, Widerruf
und Ablaufzeit erneut, bevor du die letzte Nutzung vermerkst.

## Konto löschen

Ein vertrauenswürdiger Serverbefehl kann DeleteAccountAsOperator mit der
UUID aufrufen. Aktiviere WithDeletion und verwende einen Speicher mit
OperatorDeletionStore. Lass die ausführende Person bestätigen, sofern sie
nicht `--yes` angibt, und protokolliere ihren Namen im Audit-Log. Admit
und der E-Mail-Link entfallen. Dieselbe Check-Funktion kann ablehnen.
Die Annahme sperrt den Zugang sofort. Wiederholte Aufrufe gelingen.
RunPendingDeletions übernimmt dieselbe Bereinigung und Abschlussnachricht.

Wer in zwei Sitzungen angemeldet ist und einen API-Schlüssel hat, kann das
Konto aus einer Sitzung löschen. Ist der E-Mail-Versand eingerichtet und die
Adresse bestätigt, kommt zuerst ein Link per E-Mail. Bis zur Bestätigung
funktionieren beide Sitzungen und der Schlüssel weiter, danach verfallen sie.
Bereits autorisierte Anfragen können noch Daten schreiben. Prüfe deshalb bei
wichtigen Änderungen die Berechtigung in der Transaktion erneut und warte vor
dem Aufräumen auf laufende Schreibzugriffe.

1. Führe Migrate aus, bevor du die Funktion aktivierst. Reserviere
   accounts_go.account_deletions, accounts_go.deletion_challenges und
   ag_rb_accounts_go_20261227173200. Verwende den Dienst, den
   WithDeletion zurückgibt. Ohne DeletionConfig.Cleanup und DeletionStore
   bleiben die Routen abgeschaltet. NewPostgres implementiert DeletionStore.
   Ob du WithMail vor oder nach WithDeletion aufrufst, spielt keine Rolle.
   Konfiguriere Faktoren und Versand auf allen Instanzen gleich.
2. Verwende durchgehend dieselbe Sitzung und denselben CSRF-Nachweis.
   Für POST unter `/v1/accounts/current/deletion` braucht der Browser
   den exakten Origin, beide Cookies und X-CSRF-Token. Beim Rückruf des
   Anbieters gilt dessen eigener Browsernachweis. API-Schlüssel, Nachweise
   aus der Anmeldung und Zusicherungen der App reichen nicht aus.
3. Hat das Konto weder Passwort noch Passkey oder Anbieter, gehe wie unter
   [Nach kürzlicher Anmeldung löschen](#nach-kürzlicher-anmeldung-löschen) vor.
   Setze für ein Passwort DeletionProof.Password oder sende
   `current_password`. Für einen Passkey verwendest du BeginDeletionPasskey
   und FinishDeletionPasskey. Rufe im Browser unter dem Löschpfad
   `/passkeys/begin` per POST auf und übergib publicKey an
   navigator.credentials.get. Behalte das Cookie und sende die Antwort als
   JSON per POST an `/passkeys/finish`. Die Antwort mit Status 202 enthält
   eine Challenge.
4. Für einen verknüpften Anbieter rufst du StartDeletionOIDC auf oder
   sendest die Anbieterkennung als JSON per POST an `/oidc/start` unter dem
   Löschpfad. Öffne die zurückgegebene URL. Bei Erfolg liefert CompleteOIDC
   einen Fehler vom Typ *DeletionChallenge. Im direkten Modus liefert
   der Rückruf die Challenge mit Status 202. Bei einer Weiterleitung
   antwortet der Rückruf mit 303 und der POST an `/v1/oidc/results`
   mit 202 und der Challenge. Issuer und Subject müssen übereinstimmen. Fehlt im
   signierten Token auth_time oder liegt der Zeitpunkt außerhalb des
   laufenden Vorgangs, lehnt der Dienst den Nachweis ab.
5. Rufe DeleteAccount auf oder sende JSON per POST direkt an den Löschpfad.
   Nach der Prüfung durch Passkey oder Anbieter verwendest du
   DeletionProof.Challenge oder `challenge` vor expires_at, spätestens
   fünf Minuten nach Beginn. Die Prüfung allein startet keine Sitzung und
   löscht kein Konto. Ist ein zweiter Faktor aktiv, sende ihn in
   DeletionProof.Factor oder als `totp_code` oder `recovery_code`. Nur wenn
   der Passkey die Person bei der Registrierung und jetzt verifiziert hat,
   entfällt der zweite Faktor. Die üblichen Versuchslimits gelten.
6. Werte das Ergebnis aus. Bei DeletionAccepted, also Status 202 mit
   `accepted`, ist das Konto gesperrt. In einer Transaktion entwertet der
   Dienst offene Nachweise, widerruft Sitzungen und Schlüssel und speichert den
   Auftrag mit der UUID. Die Antwort löscht beide Cookies. Beende hier den
   Ablauf im Browser ohne weitere Abfrage. Der Auftrag bleibt erhalten, auch
   wenn die Antwort verloren geht. Bei DeletionPending, also
   `confirmation_pending`, ist nur der Link eingereiht und das Konto bleibt
   nutzbar.

### Löschung per E-Mail bestätigen

Den Link gibt es, wenn WithMail eingerichtet ist und die gespeicherte Adresse
über diese Bibliothek bestätigt wurde. Das gilt auch für eine Relay-Adresse
von Apple. Die Angabe eines Anbieters reicht nicht aus. Wer sich nur über
einen Anbieter anmeldet und die Adresse nie bestätigt hat, löscht das Konto
deshalb sofort. Dafür ist immer ein eigener Nachweis aus den Schritten 3 bis 5
nötig.

1. Frage den Löschpfad per GET ab oder rufe AccountDeletion auf, bevor du das
   Formular zeigst. Ist `email_confirmation_required` false, weise darauf hin,
   dass das Konto mit dem Absenden gesperrt wird. Hat das Konto keine
   Zugangsdaten für einen Nachweis, lässt es sich so nicht löschen. Bitte die
   Person dann, zuerst ihre Adresse zu bestätigen. Ist `pending` true, biete an,
   die Löschung zurückzuziehen.
2. Schreibe in Send die Nachricht für den Zweck DeletionConfirmation. Baue den
   Link aus einer festen HTTPS-Origin der App und hänge das Token als Fragment
   an. Protokolliere das Token nie.
3. Entferne das Fragment auf der verlinkten Seite aus dem Browserverlauf und
   sende das Token als JSON per POST an `/v1/account-deletions/preview`. Du
   bekommst die E-Mail-Adresse und den Ablaufzeitpunkt. Der Link bleibt dabei
   gültig, auch wenn ein Mailscanner die Seite öffnet. Zeige, welches Konto und
   welche Daten gelöscht werden.
4. Sende das Token erst nach einem ausdrücklichen Klick per POST an
   `/v1/account-deletions/confirm`, nie beim Laden der Seite. Dafür ist keine
   Sitzung nötig, der Link funktioniert also auch auf einem anderen Gerät.
   Gesperrt wird das Konto, zu dem der Link gehört. Die Cookies im Browser
   bleiben unverändert.
5. Zum Zurückziehen sendest du DELETE mit Sitzung, Origin und CSRF-Nachweis an
   den Löschpfad oder rufst WithdrawAccountDeletion auf. Ein frischer Nachweis
   ist nicht nötig. Auch ohne offenen Link kommt 204 zurück.

Der Link gilt 30 Minuten und nur einmal. Eine neue angenommene Anfrage
ersetzt ihn. Er wird auch ungültig, wenn sich das Passwort oder die
Adresse ändert oder die Adresse neu bestätigt wird. Nach dem Abmelden gilt er
weiter. Wenn deine App die Adresse außerhalb der Bibliothek ändert, leere in
derselben Transaktion email_verified_at und lösche die Zeilen des Kontos in
account_mail_tokens. Falsche, abgelaufene und verbrauchte Links ergeben 400.

Sind alle Versandplätze belegt, antwortet der Dienst mit 429. Scheitert der
Versand, entfernt er den Link. In beiden Fällen bleibt das Konto nutzbar.
Vorschau und Bestätigung prüfen Config.Allow mit dem Schlüssel `deletion`.
Begrenze ihn pro Client.

### Nach kürzlicher Anmeldung löschen

Wer sich nur per E-Mail-Link oder über den Anbieter seiner Organisation
anmeldet, kann womöglich nichts erneut nachweisen. Dann reicht die Anmeldung der
aktuellen Sitzung, um den Löschlink anzufordern. Gesperrt wird das Konto erst
über diesen Link.

1. Biete diesen Weg an, wenn das Konto kein Passwort, keinen nutzbaren Passkey
   und keinen verknüpften Anbieter hat, der hier für die Anmeldung eingerichtet
   ist. Ein gespeichertes Passwort zählt auch bei aktivem DisablePasswordLogin.
   Ohne WithPasskeys zählt ein Passkey nicht. Eine Identität aus
   SignInVerifiedIdentity zählt nur, wenn WithOIDC ihren Issuer akzeptiert.
2. Rufe DeleteAccount mit `DeletionProof{}` auf oder sende `{}` per POST an den
   Löschpfad. Zusätzlich erlaubt ist nur `expected_email_confirmation_required`.
   Sitzung, Origin und CSRF-Nachweis brauchst du weiterhin. Du erhältst
   DeletionPending oder 202 mit `confirmation_pending`. Beide Cookies und alle
   Sitzungen bleiben gültig.
3. Bei ErrFreshAuthenticationRequired oder 403 mit dem Code
   `fresh_authentication_required` bittest du die Person, sich neu anzumelden,
   und wiederholst die Anfrage. Die vollständige Anmeldung dieser Sitzung samt
   allen nötigen Faktoren darf höchstens so alt sein wie Config.FreshAuthMaxAge,
   standardmäßig zehn Minuten. Auch eine Änderung am Authenticator beendet
   diese Frist.

| Antwort | Grund |
| --- | --- |
| 400 `invalid` | Das Konto hat andere Zugangsdaten, der Versand ist aus, die Adresse ist unbestätigt oder der Speicher unterstützt den Weg nicht. |
| 401 `unauthorized` | Die Sitzung ist beendet. |
| 403 `fresh_authentication_required` | Die Anmeldung ist zu alt oder ihr Eintrag fehlt. |
| 409 `conflict` | Die erwartete Bestätigung per E-Mail weicht vom tatsächlichen Wert ab. |
| 409 `deletion_refused` | DeletionConfig.Check hat abgelehnt. |
| 429 `limited` | Config.Allow hat den Schlüssel der Adresse abgelehnt oder alle Versandplätze sind belegt. |

Keine dieser Antworten sperrt das Konto. Ein vorhandener Link bleibt gültig,
außer wenn alle Versandplätze belegt sind. Dann entfällt auch der Link, den der
neue ersetzen sollte.

NewPostgres unterstützt diesen Weg. Aktualisiere alle Replikate, bevor Clients
`{}` senden. Ältere Versionen antworten mit 400. Ein eigener Speicher meldet ihn mit
RecentDeletionStore an, sobald RequestDeletion den Wert DeletionIntent.MaxAge
verarbeitet. Sonst antwortet der Dienst mit ErrInvalid. Prüfe bei gesperrter
Konto- und Sitzungszeile in der Reihenfolge aus [store.go](../../store.go).
Wiederhole die Prüfung von Sitzung und Anmeldung nach DeletionConfig.Check.
Schreibe DeletionIntent mit Feldnamen. Password, Challenge und MaxAge schließen
einander aus. Challenge mit dem Wert nil steht nicht mehr für ein Passwort. Lies
dafür das Feld Password und lehne eine Anfrage ohne Nachweis ab.

Bettet ein Wrapper DeletionStore ein, ist er damit noch nicht angemeldet.
Ergänze SupportsRecentDeletion erst, wenn er alle Felder weitergibt. Akzeptiert
deine App Anmeldungen weiterer Issuer, die auch eine Löschung bestätigen können,
ergänze diese zuerst in DeletionIntent.FirstFactors. Sonst entfällt für solche
Konten der eigene Nachweis.

### Löschablauf vor dem Absenden prüfen

Liefert GET `"email_confirmation_required": false`, sende im POST neben dem
eigenen Nachweis auch `"expected_email_confirmation_required": false`. Übernimm
`true` genauso. Ohne das Feld entscheidet der Server anhand seiner
Maileinstellungen und des aktuellen Bestätigungsstands der Adresse.

Weicht der Wert in einer der beiden Richtungen ab, liefert POST 409 mit dem
Code `conflict`. Das Konto und ein vorhandener Link bleiben unverändert.
Rufe den Status erneut ab und zeige an, ob das Konto sofort oder erst nach
Bestätigung per E-Mail gesperrt wird. Hole vor dem erneuten Absenden die
Zustimmung der Person ein.

Aktualisiere alle Replikate, die Anfragen bearbeiten, und alle eigenen Stores,
bevor Clients das Feld senden. Ältere Handler weisen unbekannte Felder mit
400 zurück. Prüfe in RequestDeletion nach dem Nachweis und der Freigabe
durch die App bei gesperrter Kontozeile, ob ExpectedEmailConfirmationRequired
dem tatsächlichen Wert entspricht. Überspringe den Vergleich bei nil.
Ein Link ist nötig, wenn Link ungleich nil und die Adresse bestätigt ist.
Bei einer Abweichung mache die Transaktion rückgängig und gib ErrConflict zurück.

### Löschung ablehnen

Mit DeletionConfig.Check kann deine App eine Löschung ablehnen. Gib dazu eine
DeletionRefusal wie `last_owner` zurück. Die Antwort ist 409 mit dem Code
`deletion_refused`, und in `reason` steht dein Code. Den Text dazu schreibst du
selbst. Erlaubt sind bis zu 64 Zeichen aus Kleinbuchstaben, Ziffern und
Unterstrichen, am Anfang ein Buchstabe. Jeder andere Fehler ergibt 500, ohne
dass sein Text nach außen gelangt.

Check läuft nach dem Nachweis bei der Anfrage und noch einmal bei der
Bestätigung, jeweils in der Transaktion, die das Konto sperrt. Bei einem Fehler
wird alles zurückgerollt. Nach einer abgelehnten Bestätigung gilt der Link bis
zum Ablauf weiter. Verwende nur die übergebene Transaktion. Schließe sie nicht
ab, verschicke nichts und hole keine weitere Verbindung aus demselben Pool.

Damit eine Organisation nicht ohne Eigentümer bleibt, sperrst du zuerst ihre
Zeile und zählst dann die anderen Eigentümer mit aktivem Konto:

```sql
SELECT id FROM orgs WHERE id = $1 FOR UPDATE;
SELECT count(*) FROM org_owners o JOIN accounts_go.accounts a ON a.id = o.account_id
WHERE o.org_id = $1 AND a.id <> $2 AND a.deleted_at IS NULL;
```

Die Mitgliedschaft eines gesperrten Kontos besteht bis Cleanup weiter. Prüfe
deshalb deleted_at mit. Jede andere Änderung an den Eigentümern muss dieselbe
Zeile sperren. Sperrt sie die Organisation vor einem Konto, kann PostgreSQL
einen Deadlock mit einem Fehler beenden. Die Löschung ergibt dann 500 und lässt
sich wiederholen.

### Aufräumen

Rufe RunPendingDeletions beim Start und danach regelmäßig aus der App auf.
Der Dienst liest jeweils 64 Aufträge nach Zeitpunkt und UUID. Außerhalb
der Transaktion erhält Cleanup den Kontext des Aufrufers, die alte UUID und
die ursprüngliche UTC-Zeit. Gib false zurück, um die Arbeit aufzuschieben.
Bei Fehlern bleibt der Auftrag offen. Der Dienst bearbeitet die übrigen
Aufträge und meldet anschließend die Fehler. Ein Abbruch beendet den Lauf.

Parallele Aufrufe und Neustarts können Cleanup auch nach Erfolg wiederholen.
Sorge dafür, dass ein weiterer Aufruf für dieselbe UUID unschädlich ist.
Die App bestimmt Fristen, Aufbewahrung, Protokollierung und den Widerruf
bei anderen Anbietern. Entferne alle Verweise der App, bevor du true ohne
Fehler zurückgibst. Für Apple kannst du den [Widerruf einrichten](#zugriff-bei-apple-widerrufen).

Erst beim Abschluss entfernt der Dienst Konto und Zugangsdaten in einer
Transaktion und gibt E-Mail-Adresse, Passkeys und Anbieterbindungen frei.
Nur die UUID und die Zeitpunkte von Auftrag und Abschluss bleiben erhalten.
Eine neue Registrierung erhält eine neue UUID. Ein älterer Eintrag in
deleted_at allein löst keinen Auftrag aus. Stoppe vor Rollback den Zugriff
und die Verarbeitung. Rollback verschiebt Aufträge und laufende Nachweise
in das geschützte Schema. Stelle sie mit Migrate wieder her, bevor du den
Betrieb fortsetzt.

Ist der Versand eingerichtet, geht an eine bestätigte Adresse eine Nachricht mit
dem Zweck DeletionCompleted und ohne Token. Sie wird erst eingereiht, wenn das
Konto gelöscht ist. Geht sie verloren, kann der Dienst sie nicht wiederholen,
weil er die Adresse nicht mehr kennt.

Ein eigener Speicher implementiert RequestDeletion, DeletionState,
WithdrawDeletion, DeletionCandidate und ConfirmDeletion. CompleteDeletion gibt
die Adresse zurück. Die Regeln stehen in [store.go](../../store.go).

### Auf die Bestätigung per E-Mail umstellen

Wenn deine App WithMail und WithDeletion schon verwendet, verschickt sie mit
dieser Version den Link. Ältere Instanzen sperren das Konto ohne Link.

1. Ergänze beide Zwecke in deinen Vorlagen und veröffentliche die verlinkte
   Seite.
2. Werte das Ergebnis von DeleteAccount oder `status` in der Antwort mit 202
   aus. Nur bei `accepted` ist das Konto gesperrt.
3. Stoppe die Löschanfragen. Führe Migrate aus, damit account_mail_tokens den
   Zweck deletion erlaubt, und reserviere ag_rb_accounts_go_20261229002500.
4. Aktualisiere alle Instanzen und Hintergrundaufgaben. Lass danach
   Löschanfragen wieder zu.

Für den Rückweg stoppst du Datenverkehr und Hintergrundaufgaben und rufst
Rollback bis einschließlich Schritt 7 auf. Dieser Schritt verschiebt offene Löschlinks in das geschützte
Schema. Das nächste Migrate macht sie mit ihrem alten Ablauf wieder gültig. Lass
den Datenverkehr von Rollback bis Migrate gestoppt. Die alte Version kann einen
verschobenen Link nicht entfernen. Er würde deshalb eine Änderung oder ein
Zurücksetzen des Passworts in der Zwischenzeit überstehen. Lässt du die alte
Version trotzdem mit Datenverkehr laufen, warte nach Rollback 30 Minuten, bevor
du Migrate aufrufst, oder lösche vorher die Zeilen in
ag_rb_accounts_go_20261229002500.account_mail_tokens. Links zu inzwischen
gelöschten Konten entfallen. Kollidiert ein Link mit einer vorhandenen Zeile,
bricht Migrate ohne Änderung ab.

## Zugriff bei Apple widerrufen

Sobald der Dienst einen Löschauftrag angenommen hat, kann RunPendingDeletions
den Zugriff bei Apple widerrufen. Auch wenn du die Funktion ausgeschaltet
lässt, prüft der Dienst, ob noch Token gespeichert sind.

1. Stoppe den Datenverkehr und die Löschaufträge. Reserviere
   accounts_go.apple_refresh_tokens und ag_rb_accounts_go_20261229015000.
   Führe Migrate aus, vergib die [Rechte](../serve.sql) und aktualisiere
   alle Instanzen und Hintergrunddienste.
2. Bewahre einen eigenen Schlüssel mit 32 Bytes außerhalb von PostgreSQL
   auf. Setze CurrentVersion auf seinen Namen, etwa `v2`. Die Funktion Key
   muss parallele Aufrufe erlauben. Sie liefert die Bytes der jeweiligen
   Version und bei unbekannter Version nil.
3. Rufe nach WithOIDC die Methode WithAppleRevocation auf und verwende den
   zurückgegebenen Dienst. Richte für die Löschaufträge denselben Anbieter,
   dieselbe Client-ID und dieselben Schlüssel ein wie für die Anmeldung.
   Das Client-Geheimnis muss beim Widerruf gültig sein. Erstelle die Dienste
   nach jedem Wechsel neu, bevor du den Betrieb fortsetzt.
4. Verteile neue Schlüssel, bevor du CurrentVersion änderst. Behalte alte
   Versionen, solange ein Token, ein Zwischenergebnis oder eine Sicherung
   sie braucht. Lass den Betrieb von Rollback bis Migrate ruhen.

Speichere keine Client-Geheimnisse oder Token von Anbietern in PostgreSQL.
Die einzige Ausnahme ist das Refresh-Token von Apple. Der Dienst verschlüsselt
es mit AES-256-GCM, auch während es auf die Abholung durch den Browser wartet.
Er speichert es bei Anmeldung, Verknüpfung und erneutem Nachweis in derselben
Transaktion wie die Identität, auch wenn der zweite Faktor noch aussteht.
Ein neues Token ersetzt das bisherige für dieselbe Client-ID und dasselbe
Subject. Fehlt es oder löst du die Verknüpfung, bleibt das bisherige Token
erhalten. Eigene Speicher implementieren [AppleTokenStore](../../store.go).

| Ergebnis | Verhalten des Dienstes |
| --- | --- |
| Kein Token | Der Löschauftrag läuft weiter. |
| HTTP 200 | Der Dienst löscht das Token. Nach einem Absturz darf er den Aufruf wiederholen. |
| Verbindungsfehler, Zeitüberschreitung nach 10 Sekunden, HTTP 429 oder 5xx | Er meldet den Fehler und überspringt Apple für den Rest des Durchlaufs. |
| Anderer HTTP-Status | Er meldet den Fehler und folgt keiner Weiterleitung. |
| Konfiguration, Anbieter oder Schlüssel fehlt, falsche Client-ID, unlesbares Token oder abgelaufenes Client-Geheimnis | Er meldet den Fehler ohne Anfrage an Apple. |
| Abbruch durch den Aufrufer | Der Durchlauf endet. |

Auch nach einem Fehler läuft Cleanup. Jeder Durchlauf versucht den Widerruf
erneut. Sobald Cleanup erfolgreich war und alle Token gelöscht sind, löscht
der Dienst das Konto. Ab sieben Tagen nach Annahme des Auftrags löscht er
auch verbliebene Token zusammen mit dem Konto. Prüfe mit errors.Is auf
ErrAppleRevocationAbandoned und melde dem Betrieb die Konto-UUID. Danach
ist kein weiterer Versuch möglich. Prüfe bei früheren Fehlern Zugangsdaten
und Schlüssel.

Für ältere Konten und mit AttachOIDCIdentity verknüpfte Identitäten fehlt
das Token, bis eine spätere Anmeldung bei Apple eines liefert. Die Löschung
läuft trotzdem weiter. Erkläre den Betroffenen auch nach einem aufgegebenen
Widerruf, wie sie den Zugriff der App in ihrem Apple-Account beenden.

## Profile aktivieren

1. Reserviere accounts_go.account_profiles und ag_rb_accounts_go_20261228134532.
   Reserviere auch ag_rb_accounts_go_20261229174612 für die neuen Felder.
   Rufe Migrate auf, bevor Dienste die Felder schreiben. Bestehende Konten bleiben
   unverändert. Stoppe vor der Rücknahme den Datenverkehr und die
   Löschaufträge, bis die Tabellen wiederhergestellt sind.
2. Verwende den Dienst, den WithProfiles zurückgibt. Prüfe für jeden
   Bildabruf, ob der angemeldete Nutzer das Bild der Ziel-UUID sehen darf.
   Im [Beispiel](../../examples/basic/main.go) sieht jeder nur sein eigenes
   Bild. Bei der Anmeldung mit Weiterleitung bleibt der Name neuer Konten
   leer. Die Bibliothek fragt dabei den Scope profile nicht an.
   Bei der direkten OIDC-Anmeldung fragt die Bibliothek zusätzlich den Scope
   profile an, wenn der Anbieter ihn in der Discovery aufführt. Apple bleibt
   ausgenommen. Der Anbieter kann dafür eine Zustimmung verlangen. Nur neue
   Konten übernehmen einen gültigen Namen aus dem geprüften ID-Token.
   Spätere Anmeldungen und Verknüpfungen ändern den Namen nicht.
   Bilder des Anbieters ignoriert die Bibliothek.
3. Rufe unter deinem Einhängepunkt `/v1/accounts/current/profile` mit dem
   Sitzungscookie ab. Zeige Profile.Label als Text an. Zuerst gilt
   display_name, danach folgen die vorhandenen Teile first_name und
   last_name mit einem Leerzeichen dazwischen. Fehlen alle Namen, erscheint
   die vollständige E-Mail-Adresse.
4. Sende `{"display_name":"Ada"}` als JSON per PUT an dieselbe Adresse.
   Mit `{"display_name":null,"first_name":"Ada","last_name":"Lovelace"}`
   löschst du den Anzeigenamen und setzt Vor- und Nachnamen. Gib mindestens
   ein Feld an. Ausgelassene Werte bleiben erhalten. Doppelte und unbekannte
   Schlüssel verhindern die gesamte Änderung. Sende bei jeder
   Änderung den zugelassenen Origin, beide Cookies und den Wert des
   CSRF-Cookies in `X-CSRF-Token`.
5. Hänge `/picture` an die Profiladresse an. Sende die Bilddaten direkt
   per PUT mit dem passenden Medientyp aus dem
   [Vertrag](../../api/openapi.yaml). Mit DELETE entfernst du das Bild.
   Jede Änderung liefert das Profil zurück. Fehlt picture_version, zeige
   lokal die Initialen an. Sonst lade unter demselben Einhängepunkt
   `/v1/accounts/{account_id}/pictures/{picture_version}`. Das JPEG enthält
   nur den mittigen Ausschnitt auf Weiß. Prüfe mit If-None-Match, ob die
   Version noch gilt. Nach dem Ersetzen oder Entfernen verfällt die alte URL.
   Begrenze in der App die Zahl gleichzeitiger Bilduploads, weil das
   Dekodieren eines Bildes mehr als 100 MiB Speicher belegen kann.
6. Prüfe die Berechtigung für den Export in der App. Rufe danach ExportProfile
   mit der UUID auf und übernimm FirstName, LastName, DisplayName und JPEG aus demselben Lesevorgang.
   Gesperrte Konten sind sofort unsichtbar. Die abschließende Löschung
   entfernt das Profil.

Implementiere für eigene Speicher ProfileStore. SetDisplayName und
Anfragen nur mit display_name verwenden weiter SaveDisplayName.
Für Vor- und Nachnamen braucht UpdateProfile die Methode
ProfileUpdateStore.SaveProfile. Fehlt sie, erhältst du ErrInvalid.
Setze für jedes zu ändernde Feld das zugehörige Set-Flag. Ein nil-Wert
löscht dann das Feld. Sperre zuerst das aktive
Konto und dann die Sitzung. Prüfe unter der Sperre die Zuordnung, den
Ablauf einschließlich der Frist für Inaktivität und den Widerruf. Ändere nur die angeforderten Felder und lies
das Ergebnis in derselben Transaktion. Liefere Bilddaten nur für ein aktives
Zielkonto und die aktuelle Version. Mit OIDC muss ProfileIdentityStore
das neue Konto zusammen mit dem optionalen Namen, der Identität und der
Sitzung in einer Transaktion speichern.

Lass fehlende Namen beim Import leer. Prüfe vorhandene Namen mit
ValidateDisplayName. Die Funktion weist Steuerzeichen zurück, entfernt
äußere Leerzeichen und akzeptiert danach 1 bis 100 Unicode-Codepunkte.
Binde in der Kontotransaktion eine neue UUIDv7, die Konto-UUID, die drei
optionalen Namen und den Importzeitpunkt an diese Anweisung. Brich die
Transaktion bei Fehlern ab.

```sql
INSERT INTO accounts_go.account_profiles
    (id, account_id, display_name, first_name, last_name, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $6);
```

### Profil bei der ersten Anmeldung über einen vertrauten Adapter anlegen

1. Prüfe Anbieter, Token, Browserbindung und Adresse. Setze EmailVerified
   ausdrücklich. FinishReturn speichert ProfileSeed nur bei einer fertigen
   Anmeldung mit bestätigter Adresse. Ungültige optionale Angaben entfallen
   einzeln. Halte die Daten aus Protokollen und Antworten an Clients heraus.
2. Lies das gültige Ergebnis mit FindReturn und prüfe Browser, state und
   Anbieterkonfiguration. Schließe TakeReturn vor der Kontoerstellung und
   vor jedem Rückruf ab. Abgelaufene oder verbrauchte Ergebnisse verfallen.
   Nach einem Fehler muss sich die Person erneut anmelden.
3. Prüfe unabhängig vom Profil die Zuordnung der Identität, die Regeln für
   neue Konten und den Zugang. Melde bekannte Personen wie gewohnt an.
   Übernimm keine Profildaten beim Verknüpfen, bei einem erneuten Nachweis
   oder wenn ein anderer Vorgang das Konto bereits angelegt hat.
4. Prüfe vor dem Abruf, ob du der Bildquelle vertraust und die URL keine
   Geheimnisse enthält. Begrenze im Adapter Ziele, Weiterleitungen, Zeit
   und Größe. Übergib vor dem Sperren den Medientyp und den Reader optional
   an PrepareProfileSeed. Wie beim Hochladen entsteht ein privates JPEG
   mit neuer UUIDv7 als Version. Fehlende oder unbrauchbare Bilder entfallen.
   GivenName und FamilyName liefern Vor- und Nachnamen. Name bleibt ungeteilt.
5. Rufe für ein neues Konto SeedIdentityStore.CreateIdentityWithSeed mit
   dem vorbereiteten Profil auf. Der optionale Rückruf erhält Kontext,
   pgx.Tx und das neue Account-Objekt. Verwende die Transaktion nur für
   Datenbankzugriffe. Bei einem Fehler im Rückruf oder einem Konflikt mit
   einem eindeutigen Wert entfallen Konto, Identität, Profil, vollständige
   Anmeldung und Sitzung gemeinsam. Prüfe nach einem Konflikt Zuordnung
   und Zugang erneut, bevor du die Person regulär anmeldest.

Ordne über WithProviderAccountURLs jedem exakten Aussteller eine feste
Adresse für die Kontoverwaltung zu. Der Dienst kopiert die Zuordnung.
ProviderAccountURL funktioniert ohne Discovery. Für account_url zählt
nur der tatsächlich verknüpfte Aussteller, bei Microsoft der konkrete
Mandant. Ohne Zuordnung fehlt das Feld. Bildquellen und Kontoadressen
brauchen HTTPS und einen Host. Erlaubt sind höchstens 2048 Byte ohne
Zugangsdaten, Abfrage oder Fragment. Prüfe das Vertrauen in das Ziel separat.

### Go-Aufrufer aktualisieren

Benenne bei Literalen für Profile, ProfileExport, OIDCReturn und die
generierten Profil- und Identitätstypen alle verwendeten Felder. Die neuen
Felder ändern die Positionen. Erzeuge die HTTP-Anbindung erneut und
implementiere ListSessions, LogoutAll und LogoutOthers für generierte Server.
Bisherige Speicherschnittstellen und Änderungen nur am Anzeigenamen
funktionieren weiter. Du brauchst keinen neuen Scope beim Anbieter.

## Mobile Sitzungen

Bei der Anmeldung kann die Person den HTTPS-Server eingeben oder ändern.
Die App merkt sich für den gesamten Vorgang diesen Server mit dem Pfad,
unter dem die API erreichbar ist. Prüfe das Zertifikat und lehne bei
Anfragen mit Zugangsdaten Weiterleitungen ab.

1. Reserviere mobile_authorizations und mobile_tokens im gewählten Schema.
   Halte Anfragen und Hintergrundprozesse an. Führe Migrate bis 20261231230200
   aus und vergib die Rechte aus [serve.sql](../serve.sql). Aktualisiere alle
   Instanzen, bevor du die Routen freigibst. Bestehende Browsersitzungen
   bleiben gültig. Halte beim Rollback den Betrieb bis zum nächsten Migrate
   an. Schritt 4 verschiebt beide Tabellen mit Indizes und Fremdschlüsseln
   in das geschützte Schema aus der Tabelle zum Rollback. Prüfe Eigentümer
   und Rechte dort und nach der Wiederherstellung die Rechte der Anwendung.
2. Verwende die Kopie aus `s.WithMobileClients(map[string][]string{"my-wishes": {callback}})`.
   Registriere für den offiziellen Dienst `https://app.my-wishes.de/mobile/callback`,
   für den eigenen Server `my-wishes://auth/callback`. Registriere nur die
   passende Adresse. Die Bibliothek gibt keine vor. Schreibe den Host klein,
   verwende einen eindeutigen absoluten Pfad und für private Schemas einen
   Namen mit Punkt oder Bindestrich. Benutzerangaben, Platzhalter, Parameter
   und Fragmente sind unzulässig. Die Adresse muss bei beiden Prüfungen
   exakt übereinstimmen. Das [Beispiel](../../examples/basic/main.go) liest
   die Zeichenkette ACCOUNTS_MOBILE_CALLBACK. Bleibt sie leer, ist die
   mobile Anmeldung ausgeschaltet.
3. Erzeuge für state und den Verifier unabhängig je 32 Zufallsbytes.
   Kodiere beide in Base64url ohne Füllzeichen. Bilde den SHA-256-Wert des
   Verifiers in ASCII und kodiere ihn genauso. Öffne die Anmeldeseite im
   Systembrowser mit response_type=code, client_id, redirect_uri, state,
   code_challenge_method=S256 und code_challenge. Der Verifier bleibt auf
   dem Gerät. Die App hat kein gemeinsames Geheimnis mit dem Server.
4. Lehne doppelte Parameter ab und prüfe die Anfrage vor der Anmeldung mit
   ValidateMobileAuthorization. Behalte sie in der ursprünglichen Seite
   und entferne die Parameter aus der Adresse. Setze no-store und no-referrer.
   Protokolliere weder Parameter noch Cookies, Authorization oder Inhalte
   von Anfragen und Antworten. Verwende für den Anbieter eigene Werte für
   state und PKCE. Schließe die Anmeldung mit Passwort, Passkey, E-Mail
   oder Anbieter samt zweitem Faktor ab. Hole das OIDC-Ergebnis im Tab
   der Anmeldung ab. Öffnet die E-Mail einen anderen Tab, prüfe die Sitzung
   nach der Rückkehr zur ursprünglichen Seite. Bei 202 fehlt noch ein
   Faktor. Verwirf beim Abbruch die Anfrage. Leite bei Fehlern nie weiter.
5. Zeige App, Server und Konto an. Lies den CSRF-Wert vor der Kontoabfrage
   und vergleiche ihn danach erneut. Sende erst nach ausdrücklicher Zustimmung
   dieselben Felder mit beiden Cookies, vertrautem Origin und diesem Wert per
   POST an den Endpunkt aus dem [Vertrag](../../api/openapi.yaml). Öffne
   die zurückgegebene callback_url. Die App prüft Adresse und ursprünglichen
   state einmal und tauscht den Code innerhalb von zwei Minuten beim gewählten
   Server mit derselben Client-ID, Adresse und dem Verifier ein. Abmelden
   im Browser entwertet offene Codes. Die neue Sitzung ist unabhängig.
   Der Nachweis einer kürzlich erfolgten Anmeldung verlängert sich nicht.
6. Speichere das Paar im Schlüsselbund und sende das Zugriffstoken als Bearer.
   Native Anfragen enthalten weder Cookies noch Origin oder CSRF. Der Zugriff
   gilt höchstens zehn Minuten. Erneuere die beiden Werte immer zusammen und
   nur einmal gleichzeitig. Das alte Zugriffstoken verfällt sofort. Verwendet
   die App das alte Refresh-Token erneut, endet die Sitzung auch bei verlorener
   Antwort. Melde dich dann erneut an. Die Frist für Inaktivität gilt ebenfalls.
   Das feste Ende in UTC liegt 30 Tage nach dem Tausch oder früher, falls
   Config.Lifetime kürzer ist. Widerrufe beim Abmelden das aktuelle Refresh-Token
   und lösche das Paar vom Gerät. Passwortwechsel, Zurücksetzen des Passworts
   und die Annahme eines Löschantrags beenden alle Sitzungen.

Mit dem Zugriffstoken kannst du das aktuelle Konto und seine Anmeldeverfahren
lesen und die freigegebenen Profil- und Bildfunktionen nutzen. Die Regeln für
die Sichtbarkeit von Bildern gelten weiter. Zugangsdaten, API-Schlüssel und
Löschung bleiben im Browser. Begrenze Versuche unter `mobile` pro Aufrufer.
Gib die Verbindung vor dem einmaligen Aufruf von Admit frei. Admit darf
denselben Pool nutzen. Überspringe Admit bei Widerruf und bekannter
Wiederverwendung. Prüfe Zustand und Registrierung unter Sperre und behandle
Wiederverwendung vor der gespeicherten Entscheidung. Eigene Speicher implementieren MobileStore.
Prüfe nur bei der Zustimmung unter Sperre den gültigen Nachweis der vollen
Browseranmeldung anhand von Config.FreshAuthMaxAge (Standard zehn Minuten).
Passe eigene Speicher und positionale MobileRequest-Literale an. Nach HTTP
403 `fresh_authentication_required` erneut vollständig im Browser anmelden
und die Zustimmung wiederholen. Zum Einlösen und Erneuern ist kein neuer
Nachweis nötig. Speichere nur
Hashwerte. Bewahre auch die der verbrauchten Refresh-Tokens bis zum Ende
der Sitzung auf.
Erteile vor dem Einsatz der neuen Version DELETE auf mobile_tokens wie in
serve.sql. Entferne in derselben Transaktion vor jeder Codeausgabe abgelaufene
Codes und vor jeder Paarausgabe einschließlich Rotation abgelaufene Familien.
Prüfe die Zeit unter Sperre. Entferne auch Einträge, deren Frist genau dann endet.
Der Ablauf eines Zugriffstokens allein löscht keine Zeile.

Für Profiländerungen mit Bearer-Token brauchst du auch MobileProfileStore.
Sonst antwortet der Dienst mit 401. Gib für jede Anfrage einen eigenen
ProfileWriter mit dem Hashwert des Zugriffstokens und der Inaktivitätsfrist
zurück. Für Vor- und Nachnamen muss dieser Writer auch ProfileUpdateStore
implementieren. Sperre zuerst Konto und Sitzung, dann die passende Token-Generation
dieser Sitzung. Lies erst jetzt die Uhr ab. Gib ErrUnauthorized zurück,
wenn das Token fehlt, ersetzt wurde oder abgelaufen ist, wenn die Sitzung
abgelaufen oder widerrufen ist oder wenn die Inaktivitätsfrist erreicht ist.
Bei einer Frist von null entfällt die letzte Prüfung. Halte die Sperren bis
zum Ende der Transaktion.

Verwende in Wishlist die erste Version mit diesen Methoden. Ergänze die
Schnittstelle von ownerStore um `accounts.MobileStore` und für Profiländerungen
auch um `accounts.MobileProfileStore`. Rufe in
OwnerSessions.Authenticate für Bearer `service.AuthenticateMobile(r)` auf.
Verwende das zugelassene Konto und die Sitzungs-UUID. Lehne Fehler ohne
weiteren Versuch mit Cookies ab. API-Schlüssel bleiben auf MCP beschränkt.
Erlaube fehlenden Origin nur bei aktivierten nativen Token-POSTs und
ausdrücklich erlaubten Bearer-Routen ohne Cookies. Prüfe in den Routen
des Produkts die Rechte am jeweiligen Objekt.
