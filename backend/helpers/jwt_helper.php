<?php
// backend/helpers/jwt_helper.php

require_once __DIR__ . '/../config/config.php';
require_once __DIR__ . '/security_logger.php';

class JWTHelper {

    private static function base64UrlEncode($data) {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode($data) {
        return base64_decode(strtr($data, '-_', '+/'));
    }

    /**
     * Generates a signed JWT with RS256 using the pre-configured private key
     *
     * @param array $payload Claims to include in the token (e.g. sub, role)
     * @return string Signed JWT
     */
    public static function encode($payload) {
        $header = [
            'typ' => 'JWT',
            'alg' => 'RS256'
        ];

        // Inject standard registered claims
        $payload['iss'] = JWT_ISSUER;
        $payload['aud'] = JWT_AUDIENCE;

        $encodedHeader = self::base64UrlEncode(json_encode($header));
        $encodedPayload = self::base64UrlEncode(json_encode($payload));

        $signatureInput = $encodedHeader . '.' . $encodedPayload;

        $privateKeyContent = file_get_contents(JWT_PRIVATE_KEY_PATH);
        if (!$privateKeyContent) {
            throw new Exception("Private key not found at path: " . JWT_PRIVATE_KEY_PATH);
        }

        $privateKey = openssl_pkey_get_private($privateKeyContent);
        if (!$privateKey) {
            throw new Exception("Invalid private key format.");
        }

        $signature = '';
        openssl_sign($signatureInput, $signature, $privateKey, OPENSSL_ALGO_SHA256);
        openssl_free_key($privateKey);

        $encodedSignature = self::base64UrlEncode($signature);

        return $signatureInput . '.' . $encodedSignature;
    }

    /**
     * Decodes and validates a JWT.
     * Implements Algorithm Confusion mitigation or vulnerability depending on ENABLE_MITIGATIONS or X-Disable-Mitigations headers.
     *
     * @param string $jwt Raw JWT token string
     * @return array|null Decoded payload, or null if invalid
     */
    public static function decode($jwt) {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => 'Invalid JWT format']);
            return null;
        }

        list($encodedHeader, $encodedPayload, $encodedSignature) = $parts;

        $header = json_decode(self::base64UrlDecode($encodedHeader), true);
        $payload = json_decode(self::base64UrlDecode($encodedPayload), true);
        $signature = self::base64UrlDecode($encodedSignature);

        if (!$header || !$payload) {
            SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => 'Failed to parse JSON header/payload']);
            return null;
        }

        $signatureInput = $encodedHeader . '.' . $encodedPayload;
        $publicKeyContent = file_get_contents(JWT_PUBLIC_KEY_PATH);
        if (!$publicKeyContent) {
            throw new Exception("Public key not found at path: " . JWT_PUBLIC_KEY_PATH);
        }

        // Enable dynamic mitigation bypass via header for standalone simulator scripts
        $useMitigations = ENABLE_MITIGATIONS;
        if (isset($_SERVER['HTTP_X_DISABLE_MITIGATIONS']) && $_SERVER['HTTP_X_DISABLE_MITIGATIONS'] === 'true') {
            $useMitigations = false;
        }

        // --- MITIGATION CHECK ---
        if ($useMitigations) {
            // Check for potential algorithm mismatch (such as HS256/HMAC instead of RS256)
            if (isset($header['alg']) && strtoupper($header['alg']) !== 'RS256') {
                SecurityLogger::log('TOKEN_ALG_MISMATCH', 'CRITICAL', null, $_SERVER['REQUEST_URI'] ?? '', [
                    'claimed_alg' => $header['alg'],
                    'expected_alg' => 'RS256'
                ]);
                return null;
            }

            $publicKey = openssl_pkey_get_public($publicKeyContent);
            if (!$publicKey) {
                throw new Exception("Invalid public key.");
            }

            $verifyResult = openssl_verify($signatureInput, $signature, $publicKey, OPENSSL_ALGO_SHA256);
            openssl_free_key($publicKey);

            if ($verifyResult !== 1) {
                SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => 'RS256 Signature verification failed']);
                return null;
            }

        } else {
            // VULNERABLE MODE (ENABLE_MITIGATIONS = false or header bypass)
            $alg = isset($header['alg']) ? strtoupper($header['alg']) : 'RS256';

            if ($alg === 'HS256') {
                $hmacKey = trim($publicKeyContent);
                $expectedSignature = hash_hmac('sha256', $signatureInput, $hmacKey, true);
                if (!hash_equals($signature, $expectedSignature)) {
                    SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => 'Vulnerable HS256 signature mismatch']);
                    return null;
                }
            } else if ($alg === 'RS256') {
                $publicKey = openssl_pkey_get_public($publicKeyContent);
                if (!$publicKey) {
                    throw new Exception("Invalid public key.");
                }
                $verifyResult = openssl_verify($signatureInput, $signature, $publicKey, OPENSSL_ALGO_SHA256);
                openssl_free_key($publicKey);

                if ($verifyResult !== 1) {
                    SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => 'Vulnerable RS256 signature mismatch']);
                    return null;
                }
            } else {
                SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', null, $_SERVER['REQUEST_URI'] ?? '', ['reason' => "Unsupported vulnerable algorithm: $alg"]);
                return null;
            }
        }

        // Validate iss (issuer) and aud (audience) claims
        if (isset($payload['iss']) && $payload['iss'] !== JWT_ISSUER) {
            SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', $payload['sub'] ?? null, $_SERVER['REQUEST_URI'] ?? '', [
                'reason' => 'Issuer mismatch',
                'expected' => JWT_ISSUER,
                'received' => $payload['iss']
            ]);
            return null;
        }

        if (isset($payload['aud']) && $payload['aud'] !== JWT_AUDIENCE) {
            SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', $payload['sub'] ?? null, $_SERVER['REQUEST_URI'] ?? '', [
                'reason' => 'Audience mismatch',
                'expected' => JWT_AUDIENCE,
                'received' => $payload['aud']
            ]);
            return null;
        }

        // Validate iat claim (must not be in the future, with a small 2-second clock skew tolerance)
        $currentTime = time();
        if (isset($payload['iat']) && $payload['iat'] > ($currentTime + 2)) {
            SecurityLogger::log('TOKEN_INVALID_SIGNATURE', 'WARNING', $payload['sub'] ?? null, $_SERVER['REQUEST_URI'] ?? '', [
                'reason' => 'Issued-at claim is in the future',
                'iat' => $payload['iat'],
                'current_time' => $currentTime
            ]);
            return null;
        }

        // Validate expiry claim
        if (isset($payload['exp']) && $payload['exp'] < $currentTime) {
            SecurityLogger::log('TOKEN_EXPIRED', 'WARNING', $payload['sub'] ?? null, $_SERVER['REQUEST_URI'] ?? '', [
                'expired_at' => $payload['exp'],
                'current_time' => $currentTime
            ]);
            return null;
        }

        return $payload;
    }
}
