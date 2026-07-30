<?php
// backend/endpoints/login.php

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
require_once __DIR__ . '/../helpers/rate_limit_helper.php';
require_once __DIR__ . '/../helpers/jwt_helper.php';

handleCORS();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit();
}

$inputJSON = file_get_contents('php://input');
$input = json_decode($inputJSON, true);

$email = trim($input['email'] ?? '');
$password = $input['password'] ?? '';
$ipAddress = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

if (empty($email) || empty($password)) {
    http_response_code(400);
    echo json_encode(['error' => 'Email and password are required']);
    exit();
}

$useMitigations = $mitigationsEnabled;

if ($useMitigations) {
    $lockoutStatus = RateLimitHelper::checkLockout($ipAddress, $email);
    if ($lockoutStatus['locked']) {
        SecurityLogger::log('ACCOUNT_LOCKOUT_BLOCKED', 'CRITICAL', null, '/login.php', [
            'ip_address' => $ipAddress,
            'email' => $email,
            'locked_until' => $lockoutStatus['locked_until']
        ]);

        http_response_code(429);
        echo json_encode([
            'error' => $lockoutStatus['reason'],
            'locked_until' => $lockoutStatus['locked_until']
        ]);
        exit();
    }
}

// Fetch User
$stmt = $db->prepare("SELECT id, email, password_hash, role FROM users WHERE email = ? LIMIT 1");
if (!$stmt) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmt->bind_param("s", $email);
$stmt->execute();
$result = $stmt->get_result();
$user = $result->fetch_assoc();
$stmt->close();

$loginSuccess = false;

if ($user && password_verify($password, $user['password_hash'])) {
    $loginSuccess = true;
}

if ($loginSuccess) {
    if ($useMitigations) {
        RateLimitHelper::recordSuccess($ipAddress, $email);
    }

    // Replace mt_rand() with cryptographically secure random_bytes() for UUID generation
    $uuidBytes = random_bytes(16);
    $uuidBytes[6] = chr(ord($uuidBytes[6]) & 0x0f | 0x40); // set version to 4
    $uuidBytes[8] = chr(ord($uuidBytes[8]) & 0x3f | 0x80); // set variant to RFC 4122
    $familyId = vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($uuidBytes), 4));

    // Issue Access Token (JWT)
    $iat = time();
    $exp = $iat + ACCESS_TOKEN_LIFETIME;
    $accessTokenPayload = [
        'sub' => $user['id'],
        'role' => $user['role'],
        'iat' => $iat,
        'exp' => $exp
    ];
    $accessToken = JWTHelper::encode($accessTokenPayload);

    // Issue Refresh Token (Opaque base64url random bytes)
    $rawRefreshToken = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
    $refreshTokenHash = hash('sha256', $rawRefreshToken);

    $expiresAtStr = date('Y-m-d H:i:s', time() + REFRESH_TOKEN_LIFETIME);

    // Save refresh token to database
    $stmtRT = $db->prepare("INSERT INTO refresh_tokens (family_id, token_hash, user_id, used, revoked, issued_at, expires_at) VALUES (?, ?, ?, 0, 0, NOW(), ?)");
    if (!$stmtRT) {
        http_response_code(500);
        echo json_encode(['error' => 'Failed to save session']);
        exit();
    }
    $stmtRT->bind_param("ssis", $familyId, $refreshTokenHash, $user['id'], $expiresAtStr);
    $stmtRT->execute();
    $stmtRT->close();

    // Log success
    SecurityLogger::log('LOGIN_SUCCESS', 'INFO', $user['id'], '/login.php', [
        'email' => $email,
        'role' => $user['role']
    ]);

    // Consolidate to a single cookie at domain root '/' with configurable secure flag
    setcookie('refresh_token', $rawRefreshToken, [
        'expires' => time() + REFRESH_TOKEN_LIFETIME,
        'path' => '/',
        'httponly' => true,
        'secure' => COOKIE_SECURE,
        'samesite' => 'Strict'
    ]);

    echo json_encode([
        'message' => 'Login successful',
        'access_token' => $accessToken,
        'user' => [
            'id' => $user['id'],
            'email' => $user['email'],
            'role' => $user['role']
        ]
    ]);

} else {
    if ($useMitigations) {
        RateLimitHelper::recordFailure($ipAddress, $email);
    }

    SecurityLogger::log('LOGIN_FAILURE', 'WARNING', null, '/login.php', [
        'email' => $email,
        'ip_address' => $ipAddress
    ]);

    http_response_code(401);
    echo json_encode(['error' => 'Invalid email or password']);
}
