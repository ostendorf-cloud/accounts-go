# Anmeldung mit Authenticator

1. Führe Migrate aus, bevor du die neue Version startest. Aktualisiere alle
   Server und Clients, bevor du die Einrichtung freigibst. Reserviere
   public.totp_enrollments, public.totp_recovery_codes, public.totp_challenges
   und accounts_go_totp_rollback für die Bibliothek.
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
5. Übergib DisableTOTP die Sitzung, den CSRF-Nachweis, das aktuelle Passwort
   und einen Code aus der App oder einen Wiederherstellungscode. Danach
   gelten die Codes und alle offenen Challenges der Einrichtung nicht mehr.

Nach fünf Fehlversuchen bleiben beide Verfahren für 15 Minuten gesperrt.
Die Sperre gilt über Sitzungen und Server hinweg. Nach Ablauf der Sperre
oder bei Erfolg beginnt die Zählung von vorn. Eine neue Einrichtung setzt
den Zähler einer offenen Einrichtung nicht zurück. Die Anwendung begrenzt
weiterhin die Passwortversuche.

Das Beispiel liest den Base64-Text aus ACCOUNTS_TOTP_KEY oder der Datei
ACCOUNTS_TOTP_KEY_FILE. Setze nur eine Variable. Ohne beide verwendet es
New und verweigert die Anmeldung für Konten mit aktivem TOTP.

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

Stoppe vor dem Rollback den Datenverkehr. Der erste Schritt verschiebt
die Passkey-Tabellen nach accounts_go_passkey_rollback, der zweite die
TOTP-Tabellen nach accounts_go_totp_rollback und der dritte die
Basistabellen. Führe Migrate aus und stelle die Schlüssel wieder her,
bevor du Anfragen zulässt. Ältere Versionen mit reiner Passwortprüfung
dürfen keine Konten mit aktivem TOTP bedienen.

## Passkeys

1. Führe Migrate aus. Reserviere public.passkey_credentials,
   public.passkey_ceremonies und accounts_go_passkey_rollback. Verwende
   pro Speicher eine feste RP-ID, damit die Geräte ihre Passkeys finden.
2. Rufe nach New oder NewWithTOTP die Methode WithPasskeys auf. Nur der
   zurückgegebene Dienst stellt die Passkey-Routen bereit. Setze wie im
   [Beispiel](../../examples/basic/main.go) alle Felder von PasskeyConfig.
   Für die RP-ID `example.org` eignen sich der Anzeigename `Example`, die
   Origin `https://app.example.org` und ein eigenes Cookie `__Host-passkey`.
   Binde für jede erlaubte HTTPS-Origin einen Handler ein. Begrenze die
   Versuche mit dem Schlüssel `passkey` pro Client bei beiden Anmeldeschritten.
3. Melde dich an. Sende bei beiden Registrierungsschritten das Sitzungscookie
   und den CSRF-Nachweis. Rufe BeginRegistration ohne Inhalt auf. Wandle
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
   Passwort oder weiteren Passkey bleibt er erhalten und du erhältst 409.
   TOTP und Wiederherstellungscodes zählen nicht. Nach dem Entfernen kannst
   du offene Anmeldungen mit diesem Passkey nicht mehr abschließen.

Schließe jeden Vorgang innerhalb von fünf Minuten im selben Browser und
unter derselben Origin ab. Bleibe bei der Registrierung in derselben Sitzung.
Ein neuer Start ersetzt das HttpOnly-Cookie. Der Abschluss verbraucht es
auch bei Fehlern und nimmt bis zu 64 KiB an. Beginne danach von vorn.

Implementiere für eigene Speicher PasskeyStore. Speichere nur den Hash
des Cookies. Verwende die 16 Bytes der Konto-UUID als Benutzerkennung.
Dekodiere IDs aus Base64url ohne Füllzeichen. Übernimm COSE-Schlüssel,
Transportwege, AAGUID (16 Bytes), Attestierungstyp, Zeitstempel und
Backup-Flags. Setze uv_initialized nur bei belegter Verifizierung während
der Einrichtung. Der Zähler muss steigen oder bei null bleiben. Sperre das
Konto, prüfe den aktuellen Schlüssel und speichere Zähler und Backup-Status
mit der Sitzung oder Challenge. Prüfe vor dem zweiten Faktor, ob die Bindung
in password_digest noch zu ID, Schlüssel und Erstellungszeit passt.
