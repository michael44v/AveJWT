<?php
// backend/config/db.php

require_once __DIR__ . '/config.php';

// Disable error display in production, but let's configure standard reporting.
mysqli_report(MYSQLI_REPORT_OFF);

// Establish database connection using mysqli
$db = @new mysqli(DB_HOST, DB_USER, DB_PASS, DB_NAME);

if ($db->connect_error) {
    // Return structured JSON error on failure, avoiding sensitive leak
    header('Content-Type: application/json');
    http_response_code(500);
    echo json_encode([
        'error' => 'Database connection failed',
        'details' => ENABLE_MITIGATIONS ? 'Internal server error' : $db->connect_error
    ]);
    exit();
}

// Set character set to utf8mb4
$db->set_charset('utf8mb4');
