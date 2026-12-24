"""Replay safe, local brute-force and password-spraying simulations.

Only targets the in-memory demo accounts. It does not make network requests.
"""
import tempfile
from pathlib import Path
from login_control import LoginController, load_accounts


def main():
    accounts = load_accounts("data/accounts.csv")
    with tempfile.TemporaryDirectory() as tmp:
        system = LoginController(accounts, audit_file=Path(tmp) / "attack-audit.log",
                                 sleeper=lambda _: None)
        print("SIMULATION 1: repeated guesses against one account")
        for guess in ["guess1", "guess2", "guess3", "guess4", "guess5", "Welcome@123"]:
            ok, message = system.authenticate("student01", guess, "203.0.113.10")
            print(f"  guess={guess:<16} success={ok} -> {message}")
        print("\nSIMULATION 2: password spraying across multiple accounts")
        spray_ip = "203.0.113.20"
        for username in ["student01", "student02", "student03", "student04", "student05"]:
            ok, message = system.authenticate(username, "Summer2026!", spray_ip)
            print(f"  user={username:<10} success={ok} -> {message}")
        print("\nThe demo keeps all activity local; no real service is contacted.")


if __name__ == "__main__":
    main()
