<?php
/**
 * Shelly Watchdog für IP-Symcon
 *
 * Überwacht Shelly-Geräte anhand ihrer Boolean-Variable "Erreichbar".
 * Bleibt diese Variable länger als die konfigurierte Zeit auf false,
 * wird ein lokaler Neustartbefehl an den Shelly gesendet.
 *
 * Autor: Malle
 */
class ShellyWatchdog extends IPSModule
{
    public function Create()
    {
        parent::Create();

        $this->RegisterPropertyBoolean('Enabled', true);
        $this->RegisterPropertyInteger('CheckInterval', 30);
        $this->RegisterPropertyInteger('OfflineMinutes', 3);
        $this->RegisterPropertyInteger('RetryMinutes', 5);
        $this->RegisterPropertyInteger('MaxAttempts', 3);
        $this->RegisterPropertyBoolean('UseAuthentication', false);
        $this->RegisterPropertyString('Username', '');
        $this->RegisterPropertyString('Password', '');

        // Listen im Konfigurationsformular werden als JSON-String gespeichert.
        $this->RegisterPropertyString('Devices', '[]');

        $this->RegisterAttributeString('OfflineSince', '{}');
        $this->RegisterAttributeString('LastAttempt', '{}');
        $this->RegisterAttributeString('Attempts', '{}');

        $this->RegisterTimer(
            'WatchdogTimer',
            0,
            'IPS_RequestAction($_IPS[\'TARGET\'], \'RunCheck\', true);'
        );

        $this->RegisterVariableBoolean('EnabledStatus', 'Watchdog aktiv', '~Switch');
        $this->RegisterVariableInteger('MonitoredCount', 'Überwachte Geräte', '');
        $this->RegisterVariableInteger('OfflineCount', 'Nicht erreichbar', '');
        $this->RegisterVariableString('LastAction', 'Letzte Aktion', '');
    }

    public function ApplyChanges()
    {
        parent::ApplyChanges();

        $this->SetTimerInterval('WatchdogTimer', 0);

        if (!$this->ReadPropertyBoolean('Enabled')) {
            $this->SetValue('EnabledStatus', false);
            $this->SetValue('MonitoredCount', 0);
            $this->SetValue('OfflineCount', 0);
            $this->ResetTracking();
            return;
        }

        $this->SetValue('EnabledStatus', true);
        $interval = max(10, $this->ReadPropertyInteger('CheckInterval'));
        $this->SetTimerInterval('WatchdogTimer', $interval * 1000);

        // Direkt nach dem Übernehmen der Konfiguration einmal prüfen.
        $this->Check();
    }

    public function GetConfigurationForm()
    {
        return file_get_contents(__DIR__ . '/form.json');
    }

    public function RequestAction($Ident, $Value)
    {
        if ($Ident === 'RunCheck') {
            $this->Check();
            return;
        }

        throw new Exception('Invalid Ident: ' . $Ident);
    }

    public function Check()
    {
        if (!$this->ReadPropertyBoolean('Enabled')) {
            $this->SetValue('EnabledStatus', false);
            $this->SetValue('MonitoredCount', 0);
            $this->SetValue('OfflineCount', 0);
            $this->ResetTracking();
            return;
        }

        $devices = json_decode($this->ReadPropertyString('Devices'), true);
        if (!is_array($devices)) {
            $devices = [];
        }

        $offlineSince = json_decode($this->ReadAttributeString('OfflineSince'), true);
        $lastAttempt = json_decode($this->ReadAttributeString('LastAttempt'), true);
        $attempts = json_decode($this->ReadAttributeString('Attempts'), true);

        if (!is_array($offlineSince)) $offlineSince = [];
        if (!is_array($lastAttempt)) $lastAttempt = [];
        if (!is_array($attempts)) $attempts = [];

        $offlineCount = 0;
        $monitored = 0;
        $now = time();

        foreach ($devices as $device) {
            $ip = trim((string)($device['ip'] ?? ''));
            $onlineID = (int)($device['reachableID'] ?? 0);
            $generation = (string)($device['generation'] ?? 'gen2');
            $label = trim((string)($device['name'] ?? ''));

            if ($ip === '' || $onlineID <= 0 || !IPS_VariableExists($onlineID)) {
                continue;
            }

            // "Erreichbar" muss eine Boolean-Variable sein.
            $variable = IPS_GetVariable($onlineID);
            if ($variable['VariableType'] !== 0) {
                continue;
            }

            // Die IP-Adresse ist der stabile Schlüssel dieses Geräts.
            $key = $ip;
            $monitored++;

            if ((bool)GetValue($onlineID)) {
                // Gerät ist wieder erreichbar: Offline-Zeit und Versuche zurücksetzen.
                unset($offlineSince[$key], $lastAttempt[$key], $attempts[$key]);
                continue;
            }

            $offlineCount++;

            if (!isset($offlineSince[$key])) {
                $offlineSince[$key] = $now;
                $attempts[$key] = 0;
                continue;
            }

            $offlineFor = $now - (int)$offlineSince[$key];
            $requiredSeconds = max(1, $this->ReadPropertyInteger('OfflineMinutes')) * 60;

            if ($offlineFor < $requiredSeconds) {
                continue;
            }

            $maxAttempts = max(1, $this->ReadPropertyInteger('MaxAttempts'));
            $attemptCount = (int)($attempts[$key] ?? 0);

            if ($attemptCount >= $maxAttempts) {
                continue;
            }

            $retrySeconds = max(1, $this->ReadPropertyInteger('RetryMinutes')) * 60;
            if (isset($lastAttempt[$key]) && ($now - (int)$lastAttempt[$key]) < $retrySeconds) {
                continue;
            }

            $sent = $this->RebootShelly($ip, $generation);
            $attempts[$key] = $attemptCount + 1;
            $lastAttempt[$key] = $now;

            if ($label === '') {
                $label = $ip;
            }

            $resultText = $sent ? 'Befehl gesendet' : 'Befehl nicht bestätigt';
            $this->SetValue(
                'LastAction',
                date('d.m.Y H:i:s') . ' – ' . $resultText . ': ' . $label .
                ' (Versuch ' . $attempts[$key] . '/' . $maxAttempts . ')'
            );
        }

        $this->WriteAttributeString('OfflineSince', json_encode($offlineSince));
        $this->WriteAttributeString('LastAttempt', json_encode($lastAttempt));
        $this->WriteAttributeString('Attempts', json_encode($attempts));

        $this->SetValue('MonitoredCount', $monitored);
        $this->SetValue('OfflineCount', $offlineCount);
    }

    private function ResetTracking()
    {
        $this->WriteAttributeString('OfflineSince', '{}');
        $this->WriteAttributeString('LastAttempt', '{}');
        $this->WriteAttributeString('Attempts', '{}');
    }

    private function RebootShelly(string $ip, string $generation): bool
    {
        if (!function_exists('curl_init')) {
            return false;
        }

        // Shelly Gen1 verwendet /reboot, Gen2/Gen3 den RPC-Endpunkt.
        $path = ($generation === 'gen1') ? '/reboot' : '/rpc/Shelly.Reboot';
        $url = 'http://' . $ip . $path;

        $ch = curl_init($url);
        if ($ch === false) {
            return false;
        }

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 6,
            CURLOPT_FAILONERROR => false,
            CURLOPT_HTTPGET => true,
            CURLOPT_NOSIGNAL => true
        ]);

        if ($this->ReadPropertyBoolean('UseAuthentication')) {
            curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_ANY);
            curl_setopt(
                $ch,
                CURLOPT_USERPWD,
                $this->ReadPropertyString('Username') . ':' . $this->ReadPropertyString('Password')
            );
        }

        $response = curl_exec($ch);
        $errorNumber = curl_errno($ch);
        $httpStatus = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $connectTime = (float)curl_getinfo($ch, CURLINFO_CONNECT_TIME);
        curl_close($ch);

        // Ein Shelly kann die HTTP-Verbindung beim Start sofort schließen.
        // Ein Verbindungsabbruch nach erfolgreichem Verbindungsaufbau gilt deshalb
        // als gesendeter Neustartversuch; reine Verbindungsfehler dagegen nicht.
        if ($response !== false && $httpStatus >= 200 && $httpStatus < 300) {
            return true;
        }

        $rebootDisconnectErrors = [
            CURLE_RECV_ERROR,
            CURLE_GOT_NOTHING,
            CURLE_OPERATION_TIMEDOUT
        ];

        return ($connectTime > 0 && in_array($errorNumber, $rebootDisconnectErrors, true));
    }
}
