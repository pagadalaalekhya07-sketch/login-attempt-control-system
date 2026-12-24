"""Generate a sample day of sign-in activity with five attack patterns."""
import csv
from pathlib import Path

rows = [
    ("08:00", "student01", "192.0.2.10", "success", "normal sign-in"),
    ("08:04", "student02", "192.0.2.11", "success", "normal sign-in"),
    ("09:10", "student03", "203.0.113.10", "failed", "five guesses against one account"),
    ("09:11", "student03", "203.0.113.10", "failed", "brute-force continuation"),
    ("09:12", "student04", "203.0.113.20", "failed", "password spray"),
    ("09:13", "student05", "203.0.113.20", "failed", "password spray"),
    ("10:20", "student06", "198.51.100.8", "failed", "distributed source"),
    ("10:21", "student07", "198.51.100.9", "failed", "distributed source"),
    ("11:30", "student08", "192.0.2.18", "success", "normal sign-in"),
    ("12:15", "student09", "198.51.100.30", "failed", "repeated IP activity"),
    ("12:16", "student10", "198.51.100.30", "failed", "repeated IP activity"),
    ("14:00", "student11", "192.0.2.21", "success", "normal sign-in"),
]
out = Path("data/sample_signins.csv")
out.parent.mkdir(exist_ok=True)
with out.open("w", newline="", encoding="utf-8") as f:
    writer = csv.writer(f)
    writer.writerow(["time", "username", "ip", "result", "notes"])
    writer.writerows(rows)
print(f"Created {out} with {len(rows)} sample events.")
