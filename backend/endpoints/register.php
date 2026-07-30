<?php
// backend/endpoints/register.php

require_once __DIR__ . '/../config/config.php';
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

$inputJSON = file_get_contents('php://input');
$input = json_decode($inputJSON, true);

$email = trim($input['email'] ?? '');
$password = $input['password'] ?? '';

// Force all public registrations to default strictly to 'user' role
$role = 'user';

if (empty($email) || empty($password)) {
    http_response_code(400);
    echo json_encode(['error' => 'Email and password are required']);
    exit();
}

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    http_response_code(400);
    echo json_encode(['error' => 'Invalid email format']);
    exit();
}

if (strlen($password) < 8) {
    http_response_code(400);
    echo json_encode(['error' => 'Password must be at least 8 characters long']);
    exit();
}

// Check if user already exists
$stmt = $db->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
if (!$stmt) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmt->bind_param("s", $email);
$stmt->execute();
$stmt->store_result();

if ($stmt->num_rows > 0) {
    $stmt->close();
    http_response_code(409);
    echo json_encode(['error' => 'Email is already registered']);
    exit();
}
$stmt->close();

$passwordHash = password_hash($password, PASSWORD_BCRYPT);

$stmtInsert = $db->prepare("INSERT INTO users (email, password_hash, role, created_at) VALUES (?, ?, ?, NOW())");
if (!$stmtInsert) {
    http_response_code(500);
    echo json_encode(['error' => 'Database error']);
    exit();
}
$stmtInsert->bind_param("sss", $email, $passwordHash, $role);

if ($stmtInsert->execute()) {
    $newUserId = $stmtInsert->insert_id;
    $stmtInsert->close();

    SecurityLogger::log('USER_REGISTERED', 'INFO', $newUserId, '/register.php', [
        'email' => $email,
        'role' => $role
    ]);

    http_response_code(201);
    echo json_encode([
        'message' => 'User registered successfully',
        'user_id' => $newUserId
    ]);
} else {
    $stmtInsert->close();
    http_response_code(500);
    echo json_encode(['error' => 'Failed to create user']);
}
