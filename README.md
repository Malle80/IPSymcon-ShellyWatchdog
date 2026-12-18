# IP-Symcon Shelly Watchdog

Autor: **Malle**

Das Modul überwacht mehrere Shelly-Geräte anhand der jeweiligen Boolean-Variable **Erreichbar** in IP-Symcon.

## Funktionen

- Mehrere Shelly-Geräte in einer Instanz verwalten
- IP-Adresse und Shelly-Generation je Gerät konfigurieren
- Die Boolean-Variable **Erreichbar** je Gerät auswählen
- Bei längerem Offline-Zustand automatisch einen Neustart versuchen
- Prüfintervall, Wartezeit, Wiederholungsabstand und maximale Versuche konfigurieren
- Optional HTTP-Authentifizierung verwenden

## Standardwerte

- Prüfintervall: 30 Sekunden
- Wartezeit bis zum ersten Neustart: 3 Minuten
- Abstand zwischen Neustartversuchen: 5 Minuten
- Maximale Neustartversuche je Offline-Phase: 3

Sobald **Erreichbar** wieder auf `true` wechselt, wird der Zähler zurückgesetzt.

## Neustart-Endpunkte

- Shelly Gen1: `/reboot`
- Shelly Gen2/Gen3/Plus/Pro: `/rpc/Shelly.Reboot`

## Wichtiger Hinweis

Ein Neustart per HTTP ist nur möglich, solange der Shelly unter seiner IP-Adresse im lokalen Netzwerk erreichbar ist. Ist die WLAN-Verbindung vollständig abgebrochen, kann der Befehl über dasselbe Netzwerk nicht zugestellt werden.

## Installation

In IP-Symcon unter Module Control das Repository hinzufügen:

`https://github.com/Malle80/IPSymcon-ShellyWatchdog`

Anschließend eine Instanz **Shelly Watchdog** erstellen und für jedes Gerät IP-Adresse, Generation und dessen Variable **Erreichbar** eintragen.
