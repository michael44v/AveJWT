<?php
// backend/endpoints/me.php

require_once __DIR__ . '/../config/config.php';

// Enable manual mitigation toggle override via header if passed (useful for tests)
if (isset($_SERVER['HTTP_X_DISABLE_MITIGATIONS']) && $_SERVER['HTTP_X_DISABLE_MITIGATIONS'] === 'true') {
    // Redefine JWT behaviour dynamically by setting headers or bypassing
    $GLOBALS['OVERRIDE_MITIGATIONS_FOR_JWT'] = false;
}

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/../middleware/cors.php';
require_once __DIR__ . '/../middleware/auth_middleware.php';

handleCORS();

header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit();
}

// Apply authentication middleware pipeline
$claims = requireAuth();

$userId = $claims['sub'];

// Fetch non-sensitive user profile details from the database
$stmt = $db->prepare("SELECT id, email, role, created_at FROM users WHERE id = ? LIMIT 1");
if (!$stmt) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmt->bind_param("i", $userId);
$stmt->execute();
$result = $stmt->get_result();
$userProfile = $result->fetch_assoc();
$stmt->close();

if (!$userProfile) {
    http_response_code(404);
    echo json_encode(['error' => 'User profile not found']);
    exit();
}

echo json_encode([
    'message' => 'Protected profile retrieved successfully',
    'user' => $userProfile
]);
