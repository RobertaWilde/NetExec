import subprocess
import sys
from pathlib import Path

SCENARIOS = ["s0-deny", "s1-reuse", "s2-map", "s3-files"]


def main():
    script = Path(__file__).resolve().parent / "verify_batch_credentials.py"
    failures = []
    for scenario in SCENARIOS:
        print(f"\n===== {scenario} =====", flush=True)
        result = subprocess.run([sys.executable, str(script), scenario])
        if result.returncode != 0:
            failures.append(scenario)
    if failures:
        print(f"Batch credential acceptance failed for: {', '.join(failures)}")
        return 1
    print("All batch credential acceptance scenarios passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
