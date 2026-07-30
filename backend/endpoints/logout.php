<?php
// backend/endpoints/logout.php

require_once __DIR__ . '/../config/config.php';

// Enable manual mitigation toggle override via header if passed (useful for tests)
if (isset($_SERVER['HTTP_X_DISABLE_MITIGATIONS']) && $_SERVER['HTTP_X_DISABLE_MITIGATIONS'] === 'true') {
    $mitigationsEnabled = false;
} else {
    $mitigationsEnabled = ENABLE_MITIGATIONS;
}

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../middleware/cors.php';
require_once __DIR__ . '/../helpers/security_logger.php';

handleCORS();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit();
}

// Retrieve refresh token from HttpOnly cookies
$rawRefreshToken = $_COOKIE['refresh_token'] ?? $_COOKIE['refresh_token_root'] ?? '';

if (empty($rawRefreshToken)) {
    // If no cookie was presented, we can check if they provided a custom header (e.g. for simulations)
    $headers = getallheaders();
    $rawRefreshToken = $headers['X-Refresh-Token'] ?? '';
}

if (empty($rawRefreshToken)) {
    http_response_code(400);
    echo json_encode(['error' => 'Refresh token missing']);
    exit();
}

$refreshTokenHash = hash('sha256', $rawRefreshToken);

// Find the token's family_id and user_id
$stmt = $db->prepare("SELECT family_id, user_id FROM refresh_tokens WHERE token_hash = ? LIMIT 1");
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

if ($tokenRow) {
    $familyId = $tokenRow['family_id'];
    $userId = $tokenRow['user_id'];

    // Revoke the presented token's entire family
    $stmtRevoke = $db->prepare("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?");
    if ($stmtRevoke) {
        $stmtRevoke->bind_param("s", $familyId);
        $stmtRevoke->execute();
        $stmtRevoke->close();
    }

    // Log LOGOUT and FAMILY_REVOKED
    SecurityLogger::log('LOGOUT', 'INFO', $userId, '/logout.php', [
        'family_id' => $familyId
    ]);

    SecurityLogger::log('FAMILY_REVOKED', 'INFO', $userId, '/logout.php', [
        'family_id' => $familyId,
        'reason' => 'User logged out'
    ]);
} else {
    // If token not found in database, still log a potential warning or just ignore
    SecurityLogger::log('LOGOUT_FAILED', 'WARNING', null, '/logout.php', [
        'reason' => 'Presented refresh token hash not found',
        'token_hash' => $refreshTokenHash
    ]);
}

// Clear cookies on client side
setcookie('refresh_token', '', time() - 3600, '/backend/endpoints/', '', true, true);
setcookie('refresh_token_root', '', time() - 3600, '/', '', true, true);

echo json_encode(['message' => 'Logged out successfully']);
