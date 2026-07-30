<?php
// backend/helpers/rate_limit_helper.php

require_once __DIR__ . '/../config/db.php';
require_once __DIR__ . '/security_logger.php';

class RateLimitHelper {

    /**
     * Checks if the IP or account identifier is currently locked out.
     * Implements rate limiting sliding window with a lockout boundary check.
     *
     * @param string $ipAddress Client IP address
     * @param string|null $accountIdentifier Email/Username input (nullable)
     * @return array Array indicating ['locked' => bool, 'reason' => string|null, 'locked_until' => timestamp|null]
     */
    public static function checkLockout($ipAddress, $accountIdentifier = null) {
        global $db;

        if (!ENABLE_MITIGATIONS) {
            return ['locked' => false, 'reason' => null, 'locked_until' => null];
        }

        $now = date('Y-m-d H:i:s');

        // Check IP-based lockout
        $stmt = $db->prepare("SELECT locked_until FROM login_attempts WHERE ip_address = ? AND locked_until > ? LIMIT 1");
        if ($stmt) {
            $stmt->bind_param("ss", $ipAddress, $now);
            $stmt->execute();
            $result = $stmt->get_result();
            if ($row = $result->fetch_assoc()) {
                $stmt->close();
                return [
                    'locked' => true,
                    'reason' => 'IP address temporary lockout due to repeated login failures',
                    'locked_until' => $row['locked_until']
                ];
            }
            $stmt->close();
        }

        // Check Account-based lockout (if accountIdentifier is provided)
        if ($accountIdentifier) {
            $stmt = $db->prepare("SELECT locked_until FROM login_attempts WHERE account_identifier = ? AND locked_until > ? LIMIT 1");
            if ($stmt) {
                $stmt->bind_param("ss", $accountIdentifier, $now);
                $stmt->execute();
                $result = $stmt->get_result();
                if ($row = $result->fetch_assoc()) {
                    $stmt->close();
                    return [
                        'locked' => true,
                        'reason' => 'Account temporary lockout due to repeated login failures',
                        'locked_until' => $row['locked_until']
                    ];
                }
                $stmt->close();
            }
        }

        return ['locked' => false, 'reason' => null, 'locked_until' => null];
    }

    /**
     * Increments the login attempt counters for IP and Account within the sliding window.
     * Locks out if attempts exceed maximum configured.
     *
     * @param string $ipAddress Client IP address
     * @param string|null $accountIdentifier Email/Username (nullable)
     */
    public static function recordFailure($ipAddress, $accountIdentifier = null) {
        global $db;

        if (!ENABLE_MITIGATIONS) {
            return;
        }

        $nowTime = time();
        $windowStartStr = date('Y-m-d H:i:s', $nowTime - RATE_LIMIT_WINDOW);
        $nowStr = date('Y-m-d H:i:s', $nowTime);
        $lockoutUntilStr = date('Y-m-d H:i:s', $nowTime + RATE_LIMIT_LOCKOUT_DURATION);

        // 1. IP-based increment/lockout
        self::updateAttemptRecord('ip', $ipAddress, $windowStartStr, $nowStr, $lockoutUntilStr);

        // 2. Account-based increment/lockout (if accountIdentifier is provided)
        if ($accountIdentifier) {
            self::updateAttemptRecord('account', $accountIdentifier, $windowStartStr, $nowStr, $lockoutUntilStr);
        }
    }

    /**
     * Resets/clears failed-attempt counters for IP and Account.
     *
     * @param string $ipAddress Client IP address
     * @param string|null $accountIdentifier Email/Username (nullable)
     */
    public static function recordSuccess($ipAddress, $accountIdentifier = null) {
        global $db;

        // If mitigations disabled, nothing to reset
        if (!ENABLE_MITIGATIONS) {
            return;
        }

        // Hard reset - completely remove attempt counters or set to 0.
        // Doing a complete delete or UPDATE attempt_count = 0 ensures successful login immediately clears history.
        $stmt = $db->prepare("DELETE FROM login_attempts WHERE ip_address = ?");
        if ($stmt) {
            $stmt->bind_param("s", $ipAddress);
            $stmt->execute();
            $stmt->close();
        }

        if ($accountIdentifier) {
            $stmt = $db->prepare("DELETE FROM login_attempts WHERE account_identifier = ?");
            if ($stmt) {
                $stmt->bind_param("s", $accountIdentifier);
                $stmt->execute();
                $stmt->close();
            }
        }
    }

    /**
     * Internal function to handle the sliding-window update for login_attempts.
     */
    private static function updateAttemptRecord($type, $key, $windowStartStr, $nowStr, $lockoutUntilStr) {
        global $db;

        $field = ($type === 'ip') ? 'ip_address' : 'account_identifier';

        // Check if an existing row exists for this key
        $stmt = $db->prepare("SELECT id, attempt_count, window_start, locked_until FROM login_attempts WHERE $field = ? LIMIT 1");
        if (!$stmt) {
            return;
        }
        $stmt->bind_param("s", $key);
        $stmt->execute();
        $res = $stmt->get_result();
        $row = $res->fetch_assoc();
        $stmt->close();

        if ($row) {
            $id = $row['id'];
            $attemptCount = $row['attempt_count'];
            $windowStart = $row['window_start'];
            $lockedUntil = $row['locked_until'];

            // Check if existing record's window has already expired (older than 15 minutes)
            if (strtotime($windowStart) < (time() - RATE_LIMIT_WINDOW)) {
                // If the previous window expired, reset window and set attempt_count = 1
                $stmtUpdate = $db->prepare("UPDATE login_attempts SET attempt_count = 1, window_start = ?, locked_until = NULL WHERE id = ?");
                if ($stmtUpdate) {
                    $stmtUpdate->bind_param("si", $nowStr, $id);
                    $stmtUpdate->execute();
                    $stmtUpdate->close();
                }
            } else {
                // Within window, increment attempt count
                $newAttemptCount = $attemptCount + 1;

                if ($newAttemptCount >= RATE_LIMIT_MAX_ATTEMPTS) {
                    // Lock out!
                    $stmtUpdate = $db->prepare("UPDATE login_attempts SET attempt_count = ?, locked_until = ? WHERE id = ?");
                    if ($stmtUpdate) {
                        $stmtUpdate->bind_param("isi", $newAttemptCount, $lockoutUntilStr, $id);
                        $stmtUpdate->execute();
                        $stmtUpdate->close();
                    }

                    // Log Account/IP Lockout
                    SecurityLogger::log('ACCOUNT_LOCKOUT', 'CRITICAL', null, $_SERVER['REQUEST_URI'] ?? '', [
                        'type' => $type,
                        'identifier' => $key,
                        'locked_until' => $lockoutUntilStr
                    ]);
                } else {
                    // Simple increment within window
                    $stmtUpdate = $db->prepare("UPDATE login_attempts SET attempt_count = ? WHERE id = ?");
                    if ($stmtUpdate) {
                        $stmtUpdate->bind_param("ii", $newAttemptCount, $id);
                        $stmtUpdate->execute();
                        $stmtUpdate->close();
                    }
                }
            }
        } else {
            // No record, create a new one
            $initialAttemptCount = 1;
            $stmtInsert = $db->prepare("INSERT INTO login_attempts ($field, attempt_count, window_start, locked_until) VALUES (?, ?, ?, NULL)");
            if ($stmtInsert) {
                $stmtInsert->bind_param("sis", $key, $initialAttemptCount, $nowStr);
                $stmtInsert->execute();
                $stmtInsert->close();
            }
        }
    }
}
