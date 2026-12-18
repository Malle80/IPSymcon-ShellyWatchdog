<?php
/**
 * Shelly Watchdog
 * Überwacht Shellys anhand ihrer IP-Symcon-Variable "Erreichbar".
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

        $this->RegisterAttributeString('Devices', '[]');
        $this->RegisterAttributeString('OfflineSince', '{}');
        $this->RegisterAttributeString('LastAttempt', '{}');
        $this->RegisterAttributeString('Attempts', '{}');

        $this->RegisterTimer('WatchdogTimer', 0, 'IPS_RequestAction($_IPS[\'TARGET\'], \'RunCheck\', true);');

        $this->RegisterVariableBoolean('EnabledStatus', 'Watchdog aktiv', '~Switch');
        $this->RegisterVariableInteger('MonitoredCount', 'Überwachte Geräte', '');
        $this->RegisterVariableInteger('OfflineCount', 'Nicht erreichbar', '');
        $this->RegisterVariableString('LastAction', 'Letzte Aktion', '');
    }

    public function ApplyChanges()
    {
        parent::ApplyChanges();
        $this->SetTimerInterval('WatchdogTimer', 0);
        $enabled = $this->ReadPropertyBoolean('Enabled');
        $this->SetValue('EnabledStatus', $enabled);
        if ($enabled) {
            $this->SetTimerInterval('WatchdogTimer', max(10, $this->ReadPropertyInteger('CheckInterval')) * 1000);
            $this->Check();
        }
    }

    public function RequestAction($Ident, $Value)
    {
        if ($Ident === 'RunCheck') { $this->Check(); return; }
        throw new Exception('Invalid Ident: ' . $Ident);
    }

    public function GetConfigurationForm()
    {
        return file_get_contents(__DIR__ . '/form.json');
    }

    public function Check()
    {
        if (!$this->ReadPropertyBoolean('Enabled')) {
            $this->SetValue('EnabledStatus', false);
            $this->SetValue('MonitoredCount', 0);
            $this->SetValue('OfflineCount', 0);
            return;
        }

        $devices = json_decode($this->ReadAttributeString('Devices'), true);
        if (!is_array($devices)) $devices = [];
        $offlineSince = json_decode($this->ReadAttributeString('OfflineSince'), true) ?: [];
        $lastAttempt = json_decode($this->ReadAttributeString('LastAttempt'), true) ?: [];
        $attempts = json_decode($this->ReadAttributeString('Attempts'), true) ?: [];
        $offlineCount = 0;
        $monitored = 0;
        $now = time();

        foreach ($devices as $device) {
            $key = (string)($device['id'] ?? '');
            if ($key === '') continue;
            $onlineID = (int)($device['reachableID'] ?? 0);
            $ip = trim((string)($device['ip'] ?? ''));
            $generation = (string)($device['generation'] ?? 'gen2');

            if ($onlineID <= 0 || !IPS_VariableExists($onlineID) || $ip === '') continue;
            $monitored++;
            if ((bool)GetValue($onlineID)) {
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
            $required = max(1, $this->ReadPropertyInteger('OfflineMinutes')) * 60;
            if ($offlineFor < $required) continue;

            $max = max(1, $this->ReadPropertyInteger('MaxAttempts'));
            $count = (int)($attempts[$key] ?? 0);
            if ($count >= $max) continue;

            $retry = max(1, $this->ReadPropertyInteger('RetryMinutes')) * 60;
            if (isset($lastAttempt[$key]) && ($now - (int)$lastAttempt[$key]) < $retry) continue;

            $success = $this->RebootShelly($ip, $generation);
            $attempts[$key] = $count + 1;
            $lastAttempt[$key] = $now;
            $label = (string)($device['name'] ?? $ip);
            $this->SetValue('LastAction', date('d.m.Y H:i:s') . ' – Neustart ' . ($success ? 'gesendet' : 'fehlgeschlagen') . ': ' . $label . ' (Versuch ' . $attempts[$key] . ')');
        }

        $this->WriteAttributeString('OfflineSince', json_encode($offlineSince));
        $this->WriteAttributeString('LastAttempt', json_encode($lastAttempt));
        $this->WriteAttributeString('Attempts', json_encode($attempts));
        $this->SetValue('MonitoredCount', $monitored);
        $this->SetValue('OfflineCount', $offlineCount);
    }

    private function RebootShelly(string $ip, string $generation): bool
    {
        $path = ($generation === 'gen1') ? '/reboot' : '/rpc/Shelly.Reboot';
        $scheme = 'http://';
        $url = $scheme . $ip . $path;

        $ch = curl_init($url);
        if ($ch === false) return false;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_TIMEOUT => 6,
            CURLOPT_FAILONERROR => false,
            CURLOPT_HTTPGET => true
        ]);

        if ($this->ReadPropertyBoolean('UseAuthentication')) {
            curl_setopt($ch, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
            curl_setopt($ch, CURLOPT_USERPWD, $this->ReadPropertyString('Username') . ':' . $this->ReadPropertyString('Password'));
        }

        $response = curl_exec($ch);
        $errno = curl_errno($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        // Shelly trennt die Verbindung während des Neustarts gelegentlich unmittelbar.
        // Ein HTTP-Status oder ein Verbindungsabbruch kann daher nicht sicher beweisen,
        // ob der Neustart angenommen wurde. Erfolg bedeutet hier: keine lokale cURL-Fehlermeldung
        // oder typischer Neustart-Verbindungsabbruch bei erreichbarem Host.
        return $response !== false || $errno === CURLE_OPERATION_TIMEDOUT || $errno === CURLE_RECV_ERROR || $status > 0;
    }
}

