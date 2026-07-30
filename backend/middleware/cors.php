<?php
// backend/middleware/cors.php

require_once __DIR__ . '/../config/config.php';

function handleCORS() {
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';

    // Allow configured origin
    if ($origin === ALLOWED_ORIGIN) {
        header("Access-Control-Allow-Origin: " . ALLOWED_ORIGIN);
    }

    header("Access-Control-Allow-Credentials: true");
    header("Access-Control-Allow-Methods: GET, POST, OPTIONS, PUT, DELETE");
    header("Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With, X-Disable-Mitigations");
    header("Access-Control-Max-Age: 86400"); // 24 hours cache

    // Handle preflight OPTIONS requests
    if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
        http_response_code(204);
        exit();
    }
}
