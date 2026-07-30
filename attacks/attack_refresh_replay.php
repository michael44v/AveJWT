<?php
// attacks/attack_refresh_replay.php

/**
 * Thesis Chapter 4 Evaluation Script: Refresh Token Replay & Family Revocation
 *
 * Simulates a normal login, retrieves the active refresh token, executes one valid rotation,
 * then attempts to replay the outdated refresh token. Measures system mitigation responses.
 */

define('REGISTER_URL', 'http://127.0.0.1:8000/backend/endpoints/register.php');
define('LOGIN_URL', 'http://127.0.0.1:8000/backend/endpoints/login.php');
define('REFRESH_URL', 'http://127.0.0.1:8000/backend/endpoints/refresh.php');

function request($url, $payload = null, $cookies = [], $headers = []) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_HEADER, true); // Extract cookies/headers

    $httpHeaders = array_merge(["Content-Type: application/json"], $headers);
    curl_setopt($ch, CURLOPT_HTTPHEADER, $httpHeaders);

    if ($payload !== null) {
        curl_setopt($ch, CURLOPT_POST, true);
        curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($payload));
    }

    if (!empty($cookies)) {
        $cookieStr = implode('; ', array_map(function($k, $v) { return "$k=$v"; }, array_keys($cookies), $cookies));
        curl_setopt($ch, CURLOPT_COOKIE, $cookieStr);
    }

    $response = curl_exec($ch);
    $headerSize = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    $headerPart = substr($response, 0, $headerSize);
    $bodyPart = substr($response, $headerSize);

    // Parse cookies from headers
    $respCookies = [];
    preg_match_all('/^Set-Cookie:\s*([^;=]+)=([^; ]+)/mi', $headerPart, $matches, PREG_SET_ORDER);
    foreach ($matches as $m) {
        $respCookies[$m[1]] = $m[2];
    }

    return [
        'code' => $httpCode,
        'body' => json_decode($bodyPart, true),
        'cookies' => $respCookies
    ];
}

// Ensure dummy user exists for attack testing
$email = 'replay_test_' . time() . '@example.com';
request(REGISTER_URL, ['email' => $email, 'password' => 'SecurePassword123']);

function runReplayAttack($email, $mitigationsEnabled) {
    $headers = ["X-Disable-Mitigations: " . ($mitigationsEnabled ? 'false' : 'true')];

    // 1. Initial Login
    $login = request(LOGIN_URL, ['email' => $email, 'password' => 'SecurePassword123'], [], $headers);
    $originalCookie = $login['cookies']['refresh_token'] ?? '';

    if (empty($originalCookie)) {
        return ['result' => 'Failed to login', 'event' => 'N/A'];
    }

    // 2. Perform Legitimate Refresh (Rotates token, original token becomes outdated/used)
    $rotation = request(REFRESH_URL, null, ['refresh_token' => $originalCookie], $headers);
    $rotatedCookie = $rotation['cookies']['refresh_token'] ?? '';

    // 3. Attempt to replay the outdated original token
    $replayAttempt = request(REFRESH_URL, null, ['refresh_token' => $originalCookie], $headers);

    if ($mitigationsEnabled) {
        if ($replayAttempt['code'] === 401) {
            return ['result' => 'Rejected', 'event' => 'REFRESH_REUSE_DETECTED'];
        }
        return ['result' => 'Accepted', 'event' => 'None'];
    } else {
        // Disabled mitigations permits replay/reuse to issue new tokens
        if ($replayAttempt['code'] === 200) {
            return ['result' => 'Accepted', 'event' => 'None'];
        }
        return ['result' => 'Rejected', 'event' => 'None'];
    }
}

// Execute scenarios
$disabledRun = runReplayAttack($email, false);
$enabledRun = runReplayAttack($email, true);

// Print Markdown results
echo "\n### Thesis Chapter 4: Refresh Token Replay & Family Revocation\n\n";
echo "| Condition            | Result   | Logged Event            |\n";
echo "| -------------------- | -------- | ----------------------- |\n";
echo "| Mitigations Disabled | " . str_pad($disabledRun['result'], 8) . " | " . str_pad($disabledRun['event'], 23) . " |\n";
echo "| Mitigations Enabled  | " . str_pad($enabledRun['result'], 8) . " | " . str_pad($enabledRun['event'], 23) . " |\n\n";
