<?php
// backend/config/config.php

// Mitigation Toggle (set to true to enable all security mitigations, false to disable for evaluation)
define('ENABLE_MITIGATIONS', true);

// Database Credentials
define('DB_HOST', '127.0.0.1');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'auth_system');

// Security Configuration
define('ACCESS_TOKEN_LIFETIME', 900); // 15 minutes (900 seconds)
define('REFRESH_TOKEN_LIFETIME', 1209600); // 14 days (1209600 seconds)

// JWT Claims
define('JWT_ISSUER', 'SecureAuthSystem');
define('JWT_AUDIENCE', 'SecureAuthClient');

// Rate Limiting Configuration
define('RATE_LIMIT_WINDOW', 900); // 15 minutes in seconds
define('RATE_LIMIT_MAX_ATTEMPTS', 5);
define('RATE_LIMIT_LOCKOUT_DURATION', 900); // 15 minutes lockout

// Path to cryptographic keys
define('JWT_PRIVATE_KEY_PATH', __DIR__ . '/keys/private.pem');
define('JWT_PUBLIC_KEY_PATH', __DIR__ . '/keys/public.pem');

// Allowed CORS origins
define('ALLOWED_ORIGIN', 'http://localhost:5173');

// Cookie security flag: set to false for local HTTP development, true for HTTPS production
define('COOKIE_SECURE', false);
