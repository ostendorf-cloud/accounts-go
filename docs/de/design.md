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
nur die TOTP-Tabellen nach accounts_go_totp_rollback, der zweite die
Basistabellen. Führe Migrate aus und stelle die Schlüssel wieder her,
bevor du Anfragen zulässt. Ältere Versionen mit reiner Passwortprüfung
dürfen keine Konten mit aktivem TOTP bedienen.
