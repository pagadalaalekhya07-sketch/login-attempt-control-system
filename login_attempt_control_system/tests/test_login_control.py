import tempfile
import unittest
from pathlib import Path
from login_control import LoginController


class Clock:
    def __init__(self):
        self.now = 1000.0
    def __call__(self):
        return self.now
    def advance(self, seconds):
        self.now += seconds


class LoginControllerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.app = LoginController(
            {"alex": "Pass@123"}, audit_file=Path(self.temp.name) / "audit.log",
            clock=self.clock, sleeper=lambda _: None
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_success(self):
        self.assertTrue(self.app.authenticate("alex", "Pass@123", "192.0.2.1")[0])

    def test_lockout_after_five_failures(self):
        for _ in range(5):
            self.app.authenticate("alex", "bad", "192.0.2.2")
        self.assertTrue(self.app.status("alex")["locked"])

    def test_unlock_after_timeout(self):
        for _ in range(5):
            self.app.authenticate("alex", "bad", "192.0.2.2")
        self.clock.advance(901)
        self.assertTrue(self.app.authenticate("alex", "Pass@123", "192.0.2.2")[0])

    def test_success_resets_counter(self):
        self.app.authenticate("alex", "bad", "192.0.2.2")
        self.app.authenticate("alex", "Pass@123", "192.0.2.2")
        self.assertEqual(self.app.status("alex")["failed_attempts"], 0)


if __name__ == "__main__":
    unittest.main()
