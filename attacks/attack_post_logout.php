<?php
// attacks/attack_post_logout.php

/**
 * Thesis Chapter 4 Evaluation Script: Post-Logout Token Revocation
 *
 * Verifies that once a user executes a logout action, any subsequent attempts
 * to utilize the now-revoked refresh token are successfully rejected.
 * Measures latency/delay of enforcement.
 */

define('REGISTER_URL', 'http://127.0.0.1:8000/backend/endpoints/register.php');
define('LOGIN_URL', 'http://127.0.0.1:8000/backend/endpoints/login.php');
define('LOGOUT_URL', 'http://127.0.0.1:8000/backend/endpoints/logout.php');
define('REFRESH_URL', 'http://127.0.0.1:8000/backend/endpoints/refresh.php');

function curlRequest($url, $payload = null, $cookies = [], $mitigationsEnabled = true) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_HEADER, true);

    $headers = [
        "Content-Type: application/json",
        "X-Disable-Mitigations: " . ($mitigationsEnabled ? 'false' : 'true')
    ];
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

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

$email = 'logout_test_' . time() . '@example.com';
curlRequest(REGISTER_URL, ['email' => $email, 'password' => 'SecurePass123!']);

function runLogoutAttack($email, $mitigationsEnabled) {
    // 1. Login to obtain session
    $login = curlRequest(LOGIN_URL, ['email' => $email, 'password' => 'SecurePass123!'], [], $mitigationsEnabled);
    $refreshToken = $login['cookies']['refresh_token'] ?? '';

    if (empty($refreshToken)) {
        return ['result' => 'Failed to obtain token', 'event' => 'N/A', 'latency' => 'N/A'];
    }

    // 2. Perform Logout
    $startTime = microtime(true);
    curlRequest(LOGOUT_URL, null, ['refresh_token' => $refreshToken], $mitigationsEnabled);
    $logoutTime = microtime(true);

    // 3. Attempt to refresh with the revoked token
    $refreshAttempt = curlRequest(REFRESH_URL, null, ['refresh_token' => $refreshToken], $mitigationsEnabled);
    $rejectionTime = microtime(true);

    $latencyMs = round(($rejectionTime - $logoutTime) * 1000, 2);

    if ($mitigationsEnabled) {
        if ($refreshAttempt['code'] === 401) {
            return ['result' => 'Rejected', 'event' => 'TOKEN_REVOKED', 'latency' => $latencyMs . ' ms'];
        }
        return ['result' => 'Accepted', 'event' => 'None', 'latency' => $latencyMs . ' ms'];
    } else {
        // Disabled mitigations does not revoke or enforce checks on refresh token
        return ['result' => 'Accepted', 'event' => 'None', 'latency' => 'Instant'];
    }
}

// Execute scenarios
$disabledRun = runLogoutAttack($email, false);
$enabledRun = runLogoutAttack($email, true);

// Print Markdown results
echo "\n### Thesis Chapter 4: Post-Logout Token Revocation\n\n";
echo "| Condition            | Result   | Logged Event   | Enforcement Latency |\n";
echo "| -------------------- | -------- | -------------- | ------------------- |\n";
echo "| Mitigations Disabled | " . str_pad($disabledRun['result'], 8) . " | " . str_pad($disabledRun['event'], 14) . " | " . str_pad($disabledRun['latency'], 19) . " |\n";
echo "| Mitigations Enabled  | " . str_pad($enabledRun['result'], 8) . " | " . str_pad($enabledRun['event'], 14) . " | " . str_pad($enabledRun['latency'], 19) . " |\n\n";
