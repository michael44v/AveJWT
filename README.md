# Secure JWT Authentication System with Threat Mitigation

This repository implements the complete reference system for the thesis **"Design and Implementation of a Secure JWT Authentication System with Threat Mitigation."**

The backend is built using **pure PHP with the `mysqli` extension** (no frameworks, no composer libraries, no Redis, no Node). The frontend is a single-page application built using **React and Vite**.

---

## Repository Structure

```text
├── backend/
│   ├── config/
│   │   ├── keys/
│   │   │   ├── private.pem
│   │   │   └── public.pem
│   │   ├── config.php
│   │   └── db.php
│   ├── helpers/
│   │   ├── jwt_helper.php
│   │   ├── rate_limit_helper.php
│   │   └── security_logger.php
│   ├── middleware/
│   │   ├── auth_middleware.php
│   │   └── cors.php
│   └── endpoints/
│       ├── login.php
│       ├── logout.php
│       ├── me.php
│       ├── refresh.php
│       ├── register.php
│       └── security_events.php
│
├── frontend/ (React Vite client)
├── attacks/ (Standalone threat simulation scripts)
│   ├── attack_alg_confusion.php
│   ├── attack_refresh_replay.php
│   ├── attack_bruteforce.php
│   └── attack_post_logout.php
│
├── schema.sql
└── README.md
```

---

## 1. Local Database and Key Setup

### A. Create the Database Schema
Import the included `schema.sql` into your local MySQL database (running on `localhost:3306`):
```bash
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS auth_system;"
mysql -u root -p auth_system < schema.sql
```

### B. Configure Environment
Update credentials inside `backend/config/config.php` if your local MySQL database has a specific password or host configuration:
```php
define('DB_HOST', '127.0.0.1');
define('DB_USER', 'root');
define('DB_PASS', '');
define('DB_NAME', 'auth_system');
```

---

## 2. Start Development Servers

### Start the PHP Backend Server
Execute PHP's built-in web server from the repository root, pointing to the backend endpoints folder:
```bash
php -S localhost:8000
```
This serves our plain REST endpoints on `http://localhost:8000/backend/endpoints/<endpoint>.php`.

### Start the React Frontend Dev Server
In a separate terminal window, launch the React client:
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## 3. Run Attack Simulations (Thesis Chapter 4 Evaluator)

To populate the thesis evaluation tables, run the corresponding simulation scripts located in the `attacks/` folder. Make sure the PHP server is running on `localhost:8000` before starting:

### A. Algorithm Confusion Attack
Launches an RS256 -> HS256 signature forgery attack.
```bash
php attacks/attack_alg_confusion.php
```

### B. Refresh Token Replay
Performs user login, rotates the refresh token once, and attempts to replay the previous used token.
```bash
php attacks/attack_refresh_replay.php
```

### C. Brute Force & Rate Limit Lockout
Simulates multiple failed logins to trigger sliding-window lockouts.
```bash
php attacks/attack_bruteforce.php
```

### D. Post-Logout Revocation
Ensures a token is revoked upon logout and measures the exact enforcement delay in milliseconds.
```bash
php attacks/attack_post_logout.php
```
