"""Quick acceptance checks for the Login Attempt Control System."""
import tempfile
from pathlib import Path
from login_control import LoginController


class FakeClock:
    def __init__(self):
        self.value = 1_800_000_000.0
    def __call__(self):
        return self.value
    def advance(self, seconds):
        self.value += seconds


def run_checks():
    passed = 0
    with tempfile.TemporaryDirectory() as tmp:
        clock = FakeClock()
        controller = LoginController(
            {"alice": "Correct#123", "bob": "BlueSky#45"},
            audit_file=Path(tmp) / "audit.log",
            clock=clock,
            sleeper=lambda _: None,
        )

        assert controller.authenticate("alice", "Correct#123", "192.0.2.1")[0]
        print("PASS  Correct password allows login")
        passed += 1

        for _ in range(4):
            assert not controller.authenticate("alice", "wrong", "192.0.2.2")[0]
        assert controller.status("alice")["locked"] is False
        assert not controller.authenticate("alice", "wrong", "192.0.2.2")[0]
        assert controller.status("alice")["locked"] is True
        print("PASS  Five consecutive failures trigger account lockout")
        passed += 1

        assert not controller.authenticate("alice", "Correct#123", "192.0.2.3")[0]
        print("PASS  Locked account rejects even the correct password")
        passed += 1

        clock.advance(15 * 60 + 1)
        assert controller.authenticate("alice", "Correct#123", "192.0.2.3")[0]
        print("PASS  Account unlocks after the 15-minute period")
        passed += 1

        limited = LoginController(
            {"bob": "BlueSky#45"}, ip_limit=2,
            audit_file=Path(tmp) / "ip-audit.log",
            clock=clock, sleeper=lambda _: None,
        )
        limited.authenticate("bob", "bad", "198.51.100.7")
        limited.authenticate("bob", "bad", "198.51.100.7")
        assert "network" in limited.authenticate("bob", "BlueSky#45", "198.51.100.7")[1]
        print("PASS  IP rate limit blocks repeated attempts")
        passed += 1

        log_text = (Path(tmp) / "audit.log").read_text(encoding="utf-8")
        assert '"event": "account_locked"' in log_text
        assert '"event": "login_success"' in log_text
        print("PASS  Security events are written to audit log")
        passed += 1

    print(f"\n{passed}/6 checks passed.")


if __name__ == "__main__":
    run_checks()
