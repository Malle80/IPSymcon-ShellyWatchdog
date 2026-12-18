# Shelly Watchdog für IP-Symcon

Autor: **Malle**

Überwacht mehrere Shelly-Geräte über die jeweils ausgewählte IP-Symcon-Boolean-Variable **Erreichbar**. Bleibt diese Variable länger als die konfigurierte Wartezeit auf `false`, sendet das Modul einen lokalen HTTP-Neustartbefehl an den Shelly.

## Funktionen
- Mehrere Shelly-Geräte in einer Instanz verwalten
- Variable **Erreichbar** je Gerät auswählen
- Gen1 und Gen2/Gen3 API unterstützen
- Offline-Wartezeit, Prüfintervall und Wiederholungsversuche konfigurieren
- Begrenzung der Neustartversuche pro Offline-Phase

## Wichtiger Hinweis
Der Neustart per HTTP funktioniert nur, wenn der Shelly unter seiner IP-Adresse noch erreichbar ist. Ist das WLAN vollständig getrennt, kann ein Befehl über dasselbe WLAN nicht zugestellt werden. Bei Geräten mit aktivierter Geräteauthentifizierung müssen Benutzername und Passwort korrekt konfiguriert sein.

## Installation
Das Repository als IP-Symcon-Modul einbinden und eine Instanz von Shelly Watchdog erstellen.
