<?php
// backend/endpoints/refresh.php

require_once __DIR__ . '/../config/config.php';

if (isset($_SERVER['HTTP_X_DISABLE_MITIGATIONS']) && $_SERVER['HTTP_X_DISABLE_MITIGATIONS'] === 'true') {
    $mitigationsEnabled = false;
} else {
    $mitigationsEnabled = ENABLE_MITIGATIONS;
}

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../middleware/cors.php';
require_once __DIR__ . '/../helpers/security_logger.php';
require_once __DIR__ . '/../helpers/jwt_helper.php';

handleCORS();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit();
}

$rawRefreshToken = $_COOKIE['refresh_token'] ?? '';

if (empty($rawRefreshToken)) {
    http_response_code(401);
    echo json_encode(['error' => 'Refresh token missing']);
    exit();
}

$refreshTokenHash = hash('sha256', $rawRefreshToken);

$stmt = $db->prepare("SELECT id, family_id, token_hash, user_id, used, revoked, expires_at FROM refresh_tokens WHERE token_hash = ? LIMIT 1");
if (!$stmt) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmt->bind_param("s", $refreshTokenHash);
$stmt->execute();
$result = $stmt->get_result();
$tokenRow = $result->fetch_assoc();
$stmt->close();

$useMitigations = $mitigationsEnabled;

if (!$tokenRow) {
    // Stop logging refresh token hashes
    SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, '/refresh.php', [
        'reason' => 'Refresh token hash not found in database'
    ]);
    http_response_code(401);
    echo json_encode(['error' => 'Invalid refresh token']);
    exit();
}

$isExpired = strtotime($tokenRow['expires_at']) < time();

if ($useMitigations) {
    if ($tokenRow['revoked'] == 1 || $isExpired) {
        $eventType = $isExpired ? 'TOKEN_EXPIRED' : 'TOKEN_REVOKED';
        // Stop logging refresh token hashes
        SecurityLogger::log($eventType, 'WARNING', $tokenRow['user_id'], '/refresh.php', [
            'family_id' => $tokenRow['family_id']
        ]);
        http_response_code(401);
        echo json_encode(['error' => 'Token has expired or been revoked']);
        exit();
    }
}

// Match found with used = 1 -> REUSE DETECTED!
if ($tokenRow['used'] == 1) {
    if ($useMitigations) {
        $familyId = $tokenRow['family_id'];
        $stmtRevoke = $db->prepare("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?");
        if ($stmtRevoke) {
            $stmtRevoke->bind_param("s", $familyId);
            $stmtRevoke->execute();
            $stmtRevoke->close();
        }

        // Stop logging refresh token hashes
        SecurityLogger::log('REFRESH_REUSE_DETECTED', 'CRITICAL', $tokenRow['user_id'], '/refresh.php', [
            'family_id' => $familyId
        ]);

        SecurityLogger::log('FAMILY_REVOKED', 'CRITICAL', $tokenRow['user_id'], '/refresh.php', [
            'family_id' => $familyId,
            'reason' => 'Refresh token replay detected'
        ]);

        // Consolidate clearing cookie at path '/'
        setcookie('refresh_token', '', time() - 3600, '/');

        http_response_code(401);
        echo json_encode(['error' => 'Security alert: Refresh token reuse detected. Please log in again.']);
        exit();
    }
}

// Mark old token as used
$stmtUse = $db->prepare("UPDATE refresh_tokens SET used = 1 WHERE id = ?");
if ($stmtUse) {
    $stmtUse->bind_param("i", $tokenRow['id']);
    $stmtUse->execute();
    $stmtUse->close();
}

$userId = $tokenRow['user_id'];
$stmtUser = $db->prepare("SELECT role, email FROM users WHERE id = ? LIMIT 1");
if (!$stmtUser) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmtUser->bind_param("i", $userId);
$stmtUser->execute();
$userRow = $stmtUser->get_result()->fetch_assoc();
$stmtUser->close();

if (!$userRow) {
    http_response_code(401);
    echo json_encode(['error' => 'User not found']);
    exit();
}

$iat = time();
$exp = $iat + ACCESS_TOKEN_LIFETIME;
$accessTokenPayload = [
    'sub' => $userId,
    'role' => $userRow['role'],
    'iat' => $iat,
    'exp' => $exp
];
$newAccessToken = JWTHelper::encode($accessTokenPayload);

$newRawRefreshToken = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$newRefreshTokenHash = hash('sha256', $newRawRefreshToken);

$newExpiresAtStr = date('Y-m-d H:i:s', time() + REFRESH_TOKEN_LIFETIME);

$familyId = $tokenRow['family_id'];
$stmtInsert = $db->prepare("INSERT INTO refresh_tokens (family_id, token_hash, user_id, used, revoked, issued_at, expires_at) VALUES (?, ?, ?, 0, 0, NOW(), ?)");
if ($stmtInsert) {
    $stmtInsert->bind_param("ssis", $familyId, $newRefreshTokenHash, $userId, $newExpiresAtStr);
    $stmtInsert->execute();
    $stmtInsert->close();
}

// Stop logging refresh token hashes
SecurityLogger::log('REFRESH_ROTATED', 'INFO', $userId, '/refresh.php', [
    'family_id' => $familyId
]);

// Consolidate single cookie mapping
setcookie('refresh_token', $newRawRefreshToken, [
    'expires' => time() + REFRESH_TOKEN_LIFETIME,
    'path' => '/',
    'httponly' => true,
    'secure' => COOKIE_SECURE,
    'samesite' => 'Strict'
]);

echo json_encode([
    'message' => 'Tokens refreshed successfully',
    'access_token' => $newAccessToken
]);
