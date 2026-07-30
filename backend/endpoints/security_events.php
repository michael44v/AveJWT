<?php
// backend/endpoints/security_events.php

require_once __DIR__ . '/../config/config.php';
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

// Authenticate user
$claims = requireAuth();

// Authorization: Ensure the requester has the 'admin' role
if (($claims['role'] ?? '') !== 'admin') {
    http_response_code(403);
    echo json_encode(['error' => 'Forbidden: Admins only']);
    exit();
}

// 1. Fetch live table of security logs
$logs = [];
$resultLogs = $db->query("SELECT id, event_type, severity, user_id, ip_address, user_agent, endpoint, detail, created_at FROM security_logs ORDER BY created_at DESC LIMIT 100");
if ($resultLogs) {
    while ($row = $resultLogs->fetch_assoc()) {
        // Decode detail JSON safely
        $row['detail'] = json_decode($row['detail'], true);
        $logs[] = $row;
    }
}

// 2. Fetch current active lockouts (login_attempts where locked_until > NOW)
$lockouts = [];
$nowStr = date('Y-m-d H:i:s');
$stmtLockouts = $db->prepare("SELECT id, ip_address, account_identifier, attempt_count, window_start, locked_until FROM login_attempts WHERE locked_until > ?");
if ($stmtLockouts) {
    $stmtLockouts->bind_param("s", $nowStr);
    $stmtLockouts->execute();
    $res = $stmtLockouts->get_result();
    while ($row = $res->fetch_assoc()) {
        $lockouts[] = $row;
    }
    $stmtLockouts->close();
}

// 3. Fetch failed logins grouped by day/time for charts (to populate Recharts)
$failedLoginsOverTime = [];
$queryFailed = "SELECT DATE_FORMAT(created_at, '%Y-%m-%d %H:00:00') as hour_bucket, COUNT(*) as failure_count
                FROM security_logs
                WHERE event_type = 'LOGIN_FAILURE'
                GROUP BY hour_bucket
                ORDER BY hour_bucket ASC
                LIMIT 50";
$resFailed = $db->query($queryFailed);
if ($resFailed) {
    while ($row = $resFailed->fetch_assoc()) {
        $failedLoginsOverTime[] = [
            'time' => $row['hour_bucket'],
            'count' => intval($row['failure_count'])
        ];
    }
}

echo json_encode([
    'logs' => $logs,
    'lockouts' => $lockouts,
    'failed_logins_over_time' => $failedLoginsOverTime
]);
