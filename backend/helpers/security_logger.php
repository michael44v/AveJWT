<?php
// backend/helpers/security_logger.php

require_once __DIR__ . '/../config/db.php';

class SecurityLogger {
    /**
     * Log a security event into the security_logs table
     *
     * @param string $eventType e.g. LOGIN_SUCCESS, LOGIN_FAILURE, etc.
     * @param string $severity e.g. INFO, WARNING, CRITICAL
     * @param int|null $userId User ID associated with the event
     * @param string $endpoint The endpoint path where the event occurred
     * @param array $detail Contextual metadata for logs
     * @return bool Success or failure of the logging operation
     */
    public static function log($eventType, $severity, $userId = null, $endpoint = '', $detail = []) {
        global $db;

        $ipAddress = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
        $userAgent = $_SERVER['HTTP_USER_AGENT'] ?? null;

        // Remove any potentially sensitive fields from details before logging
        $sanitizedDetail = self::sanitizeDetails($detail);
        $detailJson = json_encode($sanitizedDetail);

        $stmt = $db->prepare("INSERT INTO security_logs (event_type, severity, user_id, ip_address, user_agent, endpoint, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, NOW())");
        if (!$stmt) {
            error_log("Failed to prepare statement for logging security event: " . $db->error);
            return false;
        }

        $stmt->bind_param("ssissss", $eventType, $severity, $userId, $ipAddress, $userAgent, $endpoint, $detailJson);
        $result = $stmt->execute();
        $stmt->close();

        return $result;
    }

    /**
     * Ensure we do not log any raw tokens, passwords, or other secrets
     */
    private static function sanitizeDetails($details) {
        if (!is_array($details)) {
            return $details;
        }

        $sensitiveKeys = ['password', 'token', 'refresh_token', 'raw_token', 'access_token', 'secret', 'password_hash'];
        foreach ($details as $key => $value) {
            if (in_array(strtolower($key), $sensitiveKeys)) {
                $details[$key] = '[REDACTED]';
            } elseif (is_array($value)) {
                $details[$key] = self::sanitizeDetails($value);
            }
        }
        return $details;
    }
}
