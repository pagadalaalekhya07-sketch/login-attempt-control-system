"""Login Attempt Control System.

A small, dependency-free authentication demo with:
- per-account and per-IP failed-attempt counters
- a 15-minute account lock after 5 consecutive failures
- progressive delay before the lockout threshold
- JSONL audit logging
- successful-login counter reset

This is an educational simulation. Passwords are stored as SHA-256 hashes only
for demo purposes; production systems should use Argon2id, bcrypt, or scrypt.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional


@dataclass
class Account:
    username: str
    password_hash: str
    failed_attempts: int = 0
    locked_until: float = 0.0


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


class LoginController:
    def __init__(
        self,
        accounts: dict[str, str],
        *,
        max_failures: int = 5,
        lockout_seconds: int = 15 * 60,
        ip_limit: int = 10,
        audit_file: str | Path = "logs/audit.log",
        clock: Callable[[], float] = time.time,
        sleeper: Callable[[float], None] = time.sleep,
        delay_schedule: Optional[dict[int, int]] = None,
    ):
        if max_failures < 1 or lockout_seconds < 1 or ip_limit < 1:
            raise ValueError("Limits must be positive integers.")
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self.ip_limit = ip_limit
        self.clock = clock
        self.sleeper = sleeper
        self.delay_schedule = delay_schedule or {2: 1, 3: 2, 4: 4}
        self.accounts = {
            name: Account(name, hash_password(password))
            for name, password in accounts.items()
        }
        self.ip_failures: dict[str, int] = {}
        self.audit_file = Path(audit_file)
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)

    def _audit(self, event: str, username: str, ip: str, **details) -> None:
        record = {
            "timestamp": datetime.fromtimestamp(self.clock(), timezone.utc).isoformat(),
            "event": event,
            "username": username,
            "ip": ip,
            **details,
        }
        with self.audit_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, sort_keys=True) + "\n")

    def status(self, username: str) -> dict:
        account = self.accounts.get(username)
        if account is None:
            return {"exists": False, "locked": False, "failed_attempts": 0}
        remaining = max(0, int(account.locked_until - self.clock()))
        return {
            "exists": True,
            "locked": remaining > 0,
            "lockout_seconds_remaining": remaining,
            "failed_attempts": account.failed_attempts,
        }

    def authenticate(self, username: str, password: str, ip: str) -> tuple[bool, str]:
        """Return (success, readable message). Never reveal whether username exists."""
        now = self.clock()
        account = self.accounts.get(username)

        # Apply IP rate limiting before password verification.
        ip_count = self.ip_failures.get(ip, 0)
        if ip_count >= self.ip_limit:
            self._audit("ip_rate_limited", username, ip, ip_failures=ip_count)
            return False, "Too many attempts from this network. Try again later."

        if account and account.locked_until > now:
            remaining = int(account.locked_until - now)
            self._audit("login_blocked_locked_account", username, ip,
                        seconds_remaining=remaining)
            return False, f"Account temporarily locked. Try again in about {remaining} seconds."

        # Unknown accounts are handled like wrong passwords to reduce username discovery.
        valid = bool(account and account.password_hash == hash_password(password))
        if valid:
            account.failed_attempts = 0
            account.locked_until = 0.0
            self.ip_failures[ip] = 0
            self._audit("login_success", username, ip)
            return True, "Login successful."

        self.ip_failures[ip] = ip_count + 1
        if account:
            account.failed_attempts += 1
            failures = account.failed_attempts
            if failures >= self.max_failures:
                account.locked_until = now + self.lockout_seconds
                self._audit("account_locked", username, ip,
                            failed_attempts=failures,
                            lockout_seconds=self.lockout_seconds)
                return False, f"Too many failed attempts. Account locked for {self.lockout_seconds // 60} minutes."

            delay = self.delay_schedule.get(failures, 0)
            self._audit("login_failed", username, ip,
                        failed_attempts=failures, delay_seconds=delay)
            if delay:
                self.sleeper(delay)
            return False, "Invalid username or password."

        self._audit("login_failed_unknown_user", username, ip)
        return False, "Invalid username or password."


def load_accounts(path: str | Path) -> dict[str, str]:
    """Read demo accounts from a CSV file containing username,password."""
    import csv
    result = {}
    with Path(path).open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            result[row["username"]] = row["password"]
    return result


def main() -> None:
    accounts = load_accounts("data/accounts.csv")
    controller = LoginController(accounts)
    print("Login Attempt Control System — demo")
    print("Type 'quit' as username to exit.")
    while True:
        username = input("Username: ").strip()
        if username.lower() == "quit":
            break
        password = input("Password: ")
        ip = input("IP address (example 192.0.2.10): ").strip() or "127.0.0.1"
        ok, message = controller.authenticate(username, password, ip)
        print(message)
        if ok:
            print("Welcome!")


if __name__ == "__main__":
    main()
