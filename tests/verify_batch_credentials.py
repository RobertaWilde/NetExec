import json
import importlib.util
import os
import re
import shutil
import sys
import tempfile
import traceback
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
WORK_ROOT = Path(tempfile.gettempdir()) / "nxc-batch-accept"
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "batchmock"
META_DIR = WORK_ROOT / "meta"

SCENARIOS = {
    "s1-reuse": {
        "targets": [f"10.77.0.{index}" for index in range(1, 25)],
        "markers": ["S1-Marker-Pass-7f3a9c21"],
        "cli_args": ["--isolate-credentials", "--allow-cred-reuse", "-u", "batchadmin", "-p", "S1-Marker-Pass-7f3a9c21", "--debug", "--no-progress"],
        "success_suffix": "7f3a9c21",
        "raise_target": "10.77.0.7",
        "expect": {"policy": "isolated", "reuse": True, "scope_events": 24, "attempts": 24},
        "console_contains": ["Cross-target credential reuse explicitly enabled", "mock transport failure"],
    },
    "s2-map": {
        "targets": [f"10.88.1.{index}" for index in range(1, 13)] + [f"10.88.2.{index}" for index in range(1, 13)],
        "markers": ["MapSecret-One-aa11", "MapSecret-Two-bb22", "MapSecret-Exact-cc33"],
        "map_rows": [
            ["target", "username", "secret", "domain"],
            ["10.88.1.0/24", "alice", "MapSecret-One-aa11", "LAB"],
            ["10.88.2.0/24", "bob", "MapSecret-Two-bb22", "LAB"],
            ["10.88.1.5", "carol", "MapSecret-Exact-cc33"],
        ],
        "cli_args": ["--isolate-credentials", "--debug", "--no-progress"],
        "success_suffix": "cc33",
        "expect": {"policy": "isolated", "reuse": False, "map_bindings": 3, "scope_events": 24},
        "partition": True,
        "console_contains": ["Credential isolation enabled"],
    },
    "s3-files": {
        "targets": [f"10.99.0.{index}" for index in range(1, 17)],
        "users": ["fileuser1", "fileuser2", "fileuser3"],
        "passwords": ["FilePass-X-111", "FilePass-Y-222"],
        "markers": ["FilePass-X-111", "FilePass-Y-222"],
        "cli_args": ["--isolate-credentials", "--allow-cred-reuse", "-u", "@USERS_FILE", "-p", "@PASSWORDS_FILE", "--debug", "--no-progress"],
        "success_suffix": "Y-222",
        "expect": {"policy": "isolated", "reuse": True, "scope_events": 16},
        "console_contains": ["Cross-target credential reuse explicitly enabled"],
    },
    "s0-deny": {
        "targets": ["10.77.9.1"],
        "markers": [],
        "cli_args": ["--isolate-credentials", "--no-progress"],
        "expect": {"policy": "isolated", "reuse": False, "skip_events": 1, "attempts": 0},
        "console_contains": ["No isolated credential binding"],
    },
}


def ensure_runtime_stubs():
    sys.path.insert(0, str(REPO_ROOT))
    META_DIR.mkdir(parents=True, exist_ok=True)
    dist_info = META_DIR / "netexec-0.0.0+accept.1.dist-info"
    dist_info.mkdir(parents=True, exist_ok=True)
    metadata = dist_info / "METADATA"
    if not metadata.exists():
        metadata.write_text("Name: netexec\nVersion: 0.0.0+accept.1\n", encoding="utf-8")
    sys.path.insert(0, str(META_DIR))
    if importlib.util.find_spec("libnmap") is None:
        libnmap_module = ModuleType("libnmap")
        parser_module = ModuleType("libnmap.parser")

        class NmapParser:
            @staticmethod
            def parse_fromfile(path):
                raise RuntimeError("libnmap stub: nmap parsing is not used by the batch acceptance harness")

        parser_module.NmapParser = NmapParser
        libnmap_module.parser = parser_module
        sys.modules["libnmap"] = libnmap_module
        sys.modules["libnmap.parser"] = parser_module


def write_scenario_files(name, spec, work_dir):
    nxc_home = work_dir / "nxc"
    (nxc_home / "logs").mkdir(parents=True, exist_ok=True)
    (nxc_home / "nxc.conf").write_text("[nxc]\nworkspace = default\nlog_mode = True\n", encoding="utf-8")
    targets_file = work_dir / "targets.txt"
    targets_file.write_text("\n".join(spec["targets"]) + "\n", encoding="utf-8")

    cli_args = list(spec["cli_args"])
    if "map_rows" in spec:
        map_file = work_dir / "target_cred_map.tsv"
        map_file.write_text("\n".join("\t".join(row) for row in spec["map_rows"]) + "\n", encoding="utf-8")
        cli_args = ["--cred-map", str(map_file), *cli_args]
    if "users" in spec:
        users_file = work_dir / "users.txt"
        users_file.write_text("\n".join(spec["users"]) + "\n", encoding="utf-8")
        passwords_file = work_dir / "passwords.txt"
        passwords_file.write_text("\n".join(spec["passwords"]) + "\n", encoding="utf-8")
        cli_args = [str(users_file) if arg == "@USERS_FILE" else arg for arg in cli_args]
        cli_args = [str(passwords_file) if arg == "@PASSWORDS_FILE" else arg for arg in cli_args]

    custom_log = work_dir / "custom-run.log"
    cli_args = [*cli_args, "--log", str(custom_log)]
    argv = ["nxc", "batchmock", str(targets_file), *cli_args]
    return nxc_home, custom_log, argv


def patch_protocol_loader():
    from nxc.loaders.protocolloader import ProtocolLoader

    original_get_protocols = ProtocolLoader.get_protocols

    def get_protocols(self):
        protocols = original_get_protocols(self)
        protocols["batchmock"] = {
            "path": str(FIXTURE_DIR / "batchmock.py"),
            "argspath": str(FIXTURE_DIR / "proto_args.py"),
            "dbpath": str(FIXTURE_DIR / "database.py"),
        }
        return protocols

    ProtocolLoader.get_protocols = get_protocols


def collect_artifact_files(work_dir, custom_log):
    files = [work_dir / "console.txt", custom_log]
    logs_root = work_dir / "nxc" / "logs"
    if logs_root.exists():
        files.extend(path for path in logs_root.rglob("*") if path.is_file())
    return [path for path in files if path.is_file()]


def load_audit_events(work_dir):
    events = []
    for audit_file in sorted((work_dir / "nxc" / "logs").glob("credential_audit_*.jsonl")):
        events.extend(
            json.loads(line)
            for line in audit_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    return events


def check_scenario(name, spec, work_dir, console_text, custom_log):
    checks = []

    def record(check_name, passed, detail=""):
        checks.append((check_name, bool(passed), detail))

    artifact_text = ""
    for path in collect_artifact_files(work_dir, custom_log):
        artifact_text += f"\n@@FILE:{path}\n" + path.read_text(encoding="utf-8", errors="ignore")

    for marker_index, marker in enumerate(spec["markers"], start=1):
        leaked_in_console = marker in console_text
        leaked_in_artifacts = marker in artifact_text
        record(f"no-plaintext:marker-{marker_index}", not leaked_in_console and not leaked_in_artifacts,
               f"marker-{marker_index} found in console/log artifacts" if leaked_in_console or leaked_in_artifacts else "masked everywhere")

    # Debug-mode Rich log rows inject the caller location (file.py:line) between wrapped segments.
    console_without_locations = re.sub(r"[\w./-]+\.py:\d+", "", console_text)
    normalized_console = "".join(console_without_locations.split())
    for fragment in spec.get("console_contains", []):
        record(f"console:{fragment[:40]}", "".join(fragment.split()) in normalized_console, fragment)

    events = load_audit_events(work_dir)
    record("audit-trail-exists", bool(events), f"{len(events)} audit events")
    policy_events = [event for event in events if event.get("event") == "run_policy"]
    expectation = spec["expect"]
    if policy_events:
        policy = policy_events[0]
        record("audit-policy-mode", policy.get("mode") == expectation["policy"], str(policy.get("mode")))
        record("audit-reuse-explicit", bool(policy.get("reuse_explicit")) == expectation["reuse"],
               f"reuse_explicit={policy.get('reuse_explicit')}")
        if "map_bindings" in expectation:
            record("audit-map-bindings", policy.get("map_binding_count") == expectation["map_bindings"],
                   f"count={policy.get('map_binding_count')}")
        audit_text = json.dumps(events)
        record("audit-no-plaintext-secrets", all(marker not in audit_text for marker in spec["markers"]))
    else:
        record("audit-policy-event", False, "no run_policy event")

    scope_events = [event for event in events if event.get("event") == "target_scope"]
    skip_events = [event for event in events if event.get("event") == "target_skip"]
    attempt_events = [event for event in events if event.get("event") == "credential_attempt"]
    if "scope_events" in expectation:
        record("target-scope-count", len(scope_events) == expectation["scope_events"],
               f"scope={len(scope_events)} expected={expectation['scope_events']}")
    if "skip_events" in expectation:
        record("target-skip-count", len(skip_events) == expectation["skip_events"], f"skip={len(skip_events)}")
    if "attempts" in expectation:
        record("attempt-count", len(attempt_events) == expectation["attempts"],
               f"attempts={len(attempt_events)} expected={expectation['attempts']}")

    attempts_file = work_dir / "attempts.jsonl"
    attempts = []
    if attempts_file.exists():
        attempts = [json.loads(line) for line in attempts_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    if "attempts_min" in expectation:
        record("attempt-count-min", len(attempts) >= expectation["attempts_min"], f"attempts={len(attempts)}")
    if expectation.get("attempts") == 0:
        record("no-attempts-without-binding", not attempts, f"{len(attempts)} mock auth attempts")

    if spec.get("partition"):
        allowed = {}
        for row in spec["map_rows"][1:]:
            selector, _user, secret = row[0], row[1], row[2]
            if "/" in selector:
                prefix = selector.split("/")[0].rsplit(".", 1)[0] + "."
                allowed.setdefault(prefix, set()).add(secret)
            else:
                allowed.setdefault(selector, set()).add(secret)
        partition_ok = True
        details = []
        for attempt in attempts:
            target = attempt["target"]
            secret = attempt["secret"]
            permitted = set()
            for key, secrets in allowed.items():
                if key.endswith("."):
                    if target.startswith(key):
                        permitted.update(secrets)
                elif target == key:
                    permitted.update(secrets)
            if secret not in permitted:
                partition_ok = False
                details.append(f"{target} used {secret} outside its mapped bindings")
        record("per-target-credential-partition", partition_ok, "; ".join(details[:3]))

    return checks


def run_scenario(name):
    spec = SCENARIOS[name]
    work_dir = WORK_ROOT / name
    shutil.rmtree(work_dir, ignore_errors=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    nxc_home, custom_log, argv = write_scenario_files(name, spec, work_dir)
    os.environ["NXC_PATH"] = str(nxc_home)
    os.environ["BATCHMOCK_ATTEMPTS"] = str(work_dir / "attempts.jsonl")
    os.environ["BATCHMOCK_SUCCESS_SUFFIX"] = spec.get("success_suffix", "")
    os.environ["BATCHMOCK_RAISE_TARGET"] = spec.get("raise_target", "")
    sys.argv = argv

    patch_protocol_loader()

    console_path = work_dir / "console.txt"
    with open(console_path, "w", encoding="utf-8") as console_handle:
        real_stdout = sys.stdout
        sys.stdout = console_handle
        exit_code = 0
        fatal_error = None
        try:
            from nxc.netexec import main
            main()
        except SystemExit as exc:
            exit_code = int(exc.code or 0)
        except Exception:
            fatal_error = traceback.format_exc()
            exit_code = 1
        finally:
            sys.stdout = real_stdout

    console_text = console_path.read_text(encoding="utf-8", errors="ignore")
    checks = check_scenario(name, spec, work_dir, console_text, custom_log)
    if fatal_error:
        checks.append(("main-completed", False, fatal_error[-2000:]))
    else:
        checks.append(("main-completed", exit_code == 0, f"exit={exit_code}"))

    passed = sum(1 for _, ok, _ in checks if ok)
    total = len(checks)
    report_lines = [f"SCENARIO {name}: {'PASS' if passed == total else 'FAIL'} ({passed}/{total} checks)"]
    for check_name, ok, detail in checks:
        report_lines.append(f"  [{'OK' if ok else 'FAIL'}] {check_name}" + (f" -- {detail}" if detail and not ok else ""))
    report = "\n".join(report_lines)
    (work_dir / "REPORT.txt").write_text(report + "\n", encoding="utf-8")
    print(report)
    if fatal_error:
        print(fatal_error, file=sys.stderr)
    return passed == total and exit_code == 0


def main_entry():
    ensure_runtime_stubs()
    if len(sys.argv) != 2 or sys.argv[1] not in SCENARIOS:
        print(f"Usage: python {Path(__file__).name} <{'|'.join(SCENARIOS)}>")
        return 2
    return 0 if run_scenario(sys.argv[1]) else 1


if __name__ == "__main__":
    sys.exit(main_entry())
