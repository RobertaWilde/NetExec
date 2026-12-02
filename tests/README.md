# nxc Tests
## Running Tests
### Unit Tests
* Install nxc (either in venv or via Poetry)
* Run `pytest` (or `poetry run pytest`)

### End to End Tests
* Install nxc (either in venv or via Poetry): `poetry install --with dev`
* Run `python tests/e2e_tests.py -t $IP -u $USER -p $PASS`, with optional `-k` parameter
  * Poetry: `poetry run python tests/e2e_tests.py -t $IP -u $USER -p $PASS`
* For testing standalone binaries (e.g. windows) run: `python tests/e2e_tests.py --executable dist/nxc.exe -t $IP -u $USER -p $PASS`
* To see full errors (that might show real errors not caught by checking the exit code), run with the `--errors` flag

### Batch Credential Isolation & Redaction

NetExec masks every credential supplied for a run (passwords, NTLM hashes, AES keys, PFX passphrases/blobs) at the console and log boundaries. Secret values are replaced by stable tokens such as `[REDACTED:password#1]`; the in-process values and the workspace credential database are untouched. Use `--reveal-credentials` to opt back into the historical `user:secret` output.

Batch isolation is opt-in and keeps the legacy CLI working unchanged:

* `--isolate-credentials` switches to per-target credential scoping.
* `--cred-map FILE` loads a TSV mapping target selectors to bindings: `target<TAB>username<TAB>secret<TAB>[domain]` (`#` comments, optional header). Selectors match exact hostnames/IPs, CIDR networks or `start-end` IP ranges. A target only receives its mapped bindings.
* `--allow-cred-reuse` explicitly authorizes the global pool (`-u`/`-p`/`--hash`/`--aesKey`/`-id`) to be reused across targets in isolated mode. Without it, global credentials are not sprayed and unbound targets are skipped with a clear message.
* Every policy decision and authentication attempt is written to `$NXC_PATH/logs/credential_audit_<run-id>.jsonl` using redaction tokens only; the audit path is announced at startup.

The offline acceptance harness drives the real `nxc.netexec.main()` lifecycle with an injected `batchmock` protocol fixture (no network targets). It covers three batch scenarios plus a deny-control and asserts that console output and every log artifact contain no marker secrets, that reuse is explicitly authorized and audited, and that per-target map credentials never cross targets:

```bash
python tests/run_batch_acceptance.py
# or a single scenario:
python tests/verify_batch_credentials.py s1-reuse   # explicit reuse, 24 targets, --debug + custom log + exception path
python tests/verify_batch_credentials.py s2-map      # per-target CIDR/exact cred map, partition enforced
python tests/verify_batch_credentials.py s3-files    # multi-user/password files with explicit reuse
python tests/verify_batch_credentials.py s0-deny     # isolation without map/reuse -> target skipped
```

Artifacts and per-scenario `REPORT.txt` are written under the system temp directory (`nxc-batch-accept/`). Focused unit tests live in `tests/test_credential_guard.py`.
