import logging
from types import SimpleNamespace

import pytest

from nxc.credential_guard import CredentialConfigError, CredentialGuard, selector_matches_target
from nxc.redaction import RedactionFilter, Redactor


@pytest.fixture(autouse=True)
def reset_redactor():
    from nxc.redaction import redactor_singleton

    redactor_singleton.enabled = True
    yield
    redactor_singleton.enabled = True


def make_args(**overrides):
    args = {
        "isolate_credentials": False,
        "cred_map": None,
        "allow_cred_reuse": False,
        "reveal_credentials": False,
        "password": [],
        "hash": [],
        "aesKey": [],
        "pfx_pass": None,
        "pfx_base64": None,
        "ignore_pw_decoding": False,
    }
    args.update(overrides)
    return SimpleNamespace(**args)


def write_map(path, rows):
    path.write_text("\n".join("\t".join(row) for row in rows) + "\n", encoding="utf-8")
    return path


def test_redactor_replaces_registered_secrets_longest_first():
    redactor = Redactor()
    short_token = redactor.register("secret", "password")
    long_token = redactor.register("secret-value-2026", "password")
    assert redactor.register("secret", "password") == short_token
    redacted = redactor.redact("auth with secret-value-2026 and secret")
    assert "secret-value-2026" not in redacted
    assert redacted.count("[REDACTED:password#") == 2
    assert short_token in redacted
    assert long_token in redacted


def test_redactor_assignment_pattern_fallback():
    redactor = Redactor()
    redacted = redactor.redact("login password=Hunter2026! and Password: LAPS-Runtime-9")
    assert "Hunter2026!" not in redacted
    assert "LAPS-Runtime-9" not in redacted
    assert redactor.redact("Password policy enforced") == "Password policy enforced"


def test_redact_argv_masks_inline_values_but_keeps_file_paths(tmp_path):
    redactor = Redactor()
    secret_file = tmp_path / "passwords.txt"
    secret_file.write_text("file-pass\n", encoding="utf-8")
    argv = ["nxc", "smb", "hosts.txt", "-p", "InlinePass-1", "--password", str(secret_file), "--aesKey=AesKey-xyz"]
    redacted = redactor.redact_argv(argv)
    assert "InlinePass-1" not in redacted
    assert "AesKey-xyz" not in redacted
    assert str(secret_file) in redacted


@pytest.mark.parametrize(
    ("selector", "target", "resolved", "expected"),
    [
        ("10.88.1.0/24", "10.88.1.5", "10.88.1.5", True),
        ("10.88.1.5", "10.88.1.5", "10.88.1.5", True),
        ("WEB01", "web01", "10.0.0.1", True),
        ("10.0.0.1-10.0.0.10", "10.0.0.7", "10.0.0.7", True),
        ("10.88.2.0/24", "10.88.1.5", "10.88.1.5", False),
        ("10.0.0.1-10.0.0.10", "10.0.0.11", "10.0.0.11", False),
        ("web02", "web01", "10.0.0.1", False),
    ],
)
def test_selector_matching(selector, target, resolved, expected):
    assert selector_matches_target(selector, target, resolved) is expected


def test_classic_mode_passes_credential_arrays_through(tmp_path, monkeypatch):
    monkeypatch.setattr("nxc.credential_guard.NXC_PATH", str(tmp_path))
    guard = CredentialGuard(make_args())
    try:
        arrays = (["DOM"], ["alice"], [False], ["ClassicPass-1"], ["plaintext"], [None])
        result = guard.scope_for_target("10.1.1.1", "10.1.1.1", *arrays)
        domain, username, owned, secret, cred_type, data, decision = result
        assert (domain, username, owned, secret, cred_type, data) == arrays
        assert decision["mode"] == "classic"
        assert decision["global_allowed"] is True
        assert guard.audit is None
    finally:
        guard.close()


def test_isolated_map_only_excludes_global_pool_and_skips_unbound_target(tmp_path, monkeypatch):
    monkeypatch.setattr("nxc.credential_guard.NXC_PATH", str(tmp_path))
    map_file = write_map(tmp_path / "map.tsv", [
        ["target", "username", "secret", "domain"],
        ["10.88.1.0/24", "alice", "MapSecret-One-aa11", "LAB"],
    ])
    guard = CredentialGuard(make_args(isolate_credentials=True, cred_map=str(map_file)))
    try:
        pool = (["DOM"], ["globaluser"], [False], ["GlobalPool-Secret-zz"], ["plaintext"], [None])
        scoped = guard.scope_for_target("10.88.1.5", "10.88.1.5", *pool)
        domain, username, _owned, secret, cred_type, _data, decision = scoped
        assert username == ["alice"]
        assert secret == ["MapSecret-One-aa11"]
        assert domain == ["LAB"]
        assert decision["skipped"] is False
        assert decision["reused_pool"] is False

        skipped = guard.scope_for_target("10.88.2.9", "10.88.2.9", *pool)
        _d, _u, _o, secret_empty, _t, _data, skip_decision = skipped
        assert secret_empty == []
        assert skip_decision["skipped"] is True

        audit_text = "".join(path.read_text(encoding="utf-8") for path in tmp_path.rglob("credential_audit_*.jsonl"))
        assert "MapSecret-One-aa11" not in audit_text
        assert "GlobalPool-Secret-zz" not in audit_text
        assert "target_skip" in audit_text
        assert "target_scope" in audit_text
    finally:
        guard.close()


def test_isolated_with_explicit_reuse_includes_pool_and_audits(tmp_path, monkeypatch):
    monkeypatch.setattr("nxc.credential_guard.NXC_PATH", str(tmp_path))
    map_file = write_map(tmp_path / "map.tsv", [["10.88.1.0/24", "alice", "MapSecret-One-aa11"]])
    guard = CredentialGuard(make_args(
        isolate_credentials=True,
        cred_map=str(map_file),
        allow_cred_reuse=True,
        password=["GlobalPool-Pass-qq"],
    ))
    try:
        pool = (["DOM"], ["globaluser"], [False], ["GlobalPool-Pass-qq"], ["plaintext"], [None])
        scoped = guard.scope_for_target("10.88.1.5", "10.88.1.5", *pool)
        _domain, username, _owned, secret, _type, _data, decision = scoped
        assert "alice" in username
        assert "globaluser" in username
        assert "MapSecret-One-aa11" in secret
        assert "GlobalPool-Pass-qq" in secret
        assert decision["reused_pool"] is True
        assert decision["global_allowed"] is True
        guard.record_attempt("10.88.1.5", "globaluser", "GlobalPool-Pass-qq", "plaintext", True)
        audit_files = list(tmp_path.rglob("credential_audit_*.jsonl"))
        assert len(audit_files) == 1
        audit_text = audit_files[0].read_text(encoding="utf-8")
        assert '"reuse_explicit": true' in audit_text
        assert "GlobalPool-Pass-qq" not in audit_text
        assert "credential_attempt" in audit_text
    finally:
        guard.close()


def test_cred_map_file_secrets_are_registered_for_redaction(tmp_path, monkeypatch):
    from nxc.redaction import redactor_singleton

    monkeypatch.setattr("nxc.credential_guard.NXC_PATH", str(tmp_path))
    password_file = tmp_path / "passwords.txt"
    password_file.write_text("FileSecret-111\nFileSecret-222\n", encoding="utf-8")
    guard = CredentialGuard(make_args(password=[str(password_file)]))
    try:
        assert redactor_singleton.token_for("FileSecret-111") is not None
        assert redactor_singleton.token_for("FileSecret-222") is not None
        assert redactor_singleton.redact("leak FileSecret-222") != "leak FileSecret-222"
    finally:
        guard.close()


def test_malformed_cred_map_raises(tmp_path, monkeypatch):
    monkeypatch.setattr("nxc.credential_guard.NXC_PATH", str(tmp_path))
    bad_map = tmp_path / "bad.tsv"
    bad_map.write_text("only-two\tfields\n", encoding="utf-8")
    with pytest.raises(CredentialConfigError):
        CredentialGuard(make_args(cred_map=str(bad_map)))

    missing_map = tmp_path / "missing.tsv"
    with pytest.raises(CredentialConfigError):
        CredentialGuard(make_args(cred_map=str(missing_map)))


def test_redaction_filter_sanitizes_record_message_and_exception():
    redactor = Redactor()
    redactor.register("FilterSecret-zz", "password")
    filt = RedactionFilter(redactor)
    try:
        raise RuntimeError("boom with FilterSecret-zz")
    except RuntimeError:
        record = logging.LogRecord(
            "nxc", logging.ERROR, __file__, 1,
            "failure: FilterSecret-zz", None, sys_exc_info(),
        )
    assert filt.filter(record) is True
    assert "FilterSecret-zz" not in record.getMessage()
    assert "FilterSecret-zz" not in str(record.exc_info[1].args)
    assert filt.filter(record) is True


def sys_exc_info():
    import sys

    return sys.exc_info()
