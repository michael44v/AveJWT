<?php
// backend/middleware/auth_middleware.php

require_once __DIR__ . '/../helpers/jwt_helper.php';

/**
 * Requires a valid JWT access token in the Authorization header.
 *
 * Pipeline: Extract -> Decode -> Validate -> Inject User Context
 *
 * @return array Decoded payload claims
 */
function requireAuth() {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? '';

    if (empty($authHeader)) {
        header('Content-Type: application/json');
        http_response_code(401);
        echo json_encode(['error' => 'Authorization token missing']);
        exit();
    }

    // Expected format: Bearer <JWT>
    if (!preg_match('/Bearer\s(\S+)/i', $authHeader, $matches)) {
        header('Content-Type: application/json');
        http_response_code(401);
        echo json_encode(['error' => 'Invalid Authorization header format']);
        exit();
    }

    $jwt = $matches[1];
    $payload = JWTHelper::decode($jwt);

    if (!$payload) {
        header('Content-Type: application/json');
        http_response_code(401);
        echo json_encode(['error' => 'Unauthorized: Invalid or expired token']);
        exit();
    }

    return $payload;
}
