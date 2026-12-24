# Login Attempt Control System

A beginner-friendly Python project that demonstrates account lockout and rate limiting to reduce brute-force login attempts.

## Features

- Tracks consecutive failed logins for each username.
- Locks an account for **15 minutes after 5 consecutive failures**.
- Uses progressive delays after the 2nd, 3rd and 4th failed attempts.
- Tracks failures by IP address and blocks an IP after 10 failures.
- Resets an account's failed counter after a successful login.
- Writes security events to a JSON Lines audit log.
- Includes 25 demo accounts, sample sign-in activity, automated checks and local attack simulations.

## Requirements

- Python 3.9 or newer
- No third-party packages required

## Project structure

```text
login_attempt_control_system/
├── login_control.py
├── check.py
├── simulate_attack.py
├── generate_signins.py
├── data/
│   ├── accounts.csv
│   └── sample_signins.csv
├── logs/
├── tests/
└── README.md
```

## Run the project

Open a terminal in this folder:

```bash
python login_control.py
```

Demo account:
- Username: `student01`
- Password: `Welcome@123`

Other demo passwords follow the pattern `Student@02Pass`, `Student@03Pass`, etc.

Try entering a wrong password five times for the same account. The account will be locked for 15 minutes. The correct password will not work until the lock expires.

## Run automated checks

```bash
python check.py
```

Expected result: `6/6 checks passed.`

## Simulate brute-force and password-spraying attempts

```bash
python simulate_attack.py
```

The simulation runs only against local in-memory demo accounts. It does not send traffic to any website or server.

## Generate sample sign-in data

```bash
python generate_signins.py
```

The sample dataset is also included at `data/sample_signins.csv`.

## Audit logs

The application writes one JSON object per line to `logs/audit.log`. Events include successful logins, failed logins, account lockouts, blocked attempts and IP rate limiting.

## Design notes

1. **Account counter:** Each known account has its own consecutive-failure counter.
2. **Lockout:** On the fifth consecutive failure, `locked_until` is set to the current time plus 900 seconds.
3. **Progressive delay:** Failed attempts 2, 3 and 4 trigger delays of 1, 2 and 4 seconds.
4. **IP limit:** Each source IP is limited to 10 failed attempts in this demo.
5. **Audit:** Security events are recorded with UTC timestamps.

## Security note

This is an educational command-line simulation, not a production authentication service. For real deployments, use a slow password-hashing algorithm such as Argon2id/bcrypt/scrypt, persistent shared storage, secure session handling, TLS, monitoring, and carefully designed recovery flows. Avoid permanent lockouts because attackers could intentionally lock out other users. Consider combining account-based controls with IP/device risk signals and multi-factor authentication.
