import json
import os
import threading
import sys
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
from os.path import isfile

from nxc.paths import NXC_PATH
from nxc.redaction import redactor_singleton
from nxc.helpers.path import sanitize_path_component


class CredentialConfigError(Exception):
    """Raised when the credential isolation configuration is invalid."""


@dataclass
class CredentialBinding:
    username: str
    secret: str
    token: str
    cred_type: str = "plaintext"
    domain: str | None = None
    source: str = "cli"
    selector: str | None = None


class CredentialAuditLog:
    """Append-only JSON-lines audit sink; never stores plaintext secrets."""

    def __init__(self, path):
        self.path = path
        self._lock = threading.Lock()
        self._file = open(path, "a", encoding="utf-8")  # ruff: ignore[open-file-with-context-handler] long-lived audit sink

    def event(self, payload):
        record = {"ts": datetime.now().isoformat(timespec="seconds"), **payload}
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            self._file.write(line + "\n")
            self._file.flush()

    def close(self):
        with self._lock:
            if not self._file.closed:
                self._file.close()


def selector_matches_target(selector, target, resolved_host=""):
    """Match a cred-map selector against the user target and resolved address.

    Selectors may be exact hostnames/IPs, CIDR networks or ``start-end`` IP
    ranges. Hostname selectors match the supplied target string exactly.
    """
    selector = (selector or "").strip()
    if not selector:
        return False
    candidates = [candidate for candidate in {str(target or ""), str(resolved_host or "")} if candidate]
    for candidate in candidates:
        if selector.lower() == candidate.lower():
            return True

    try:
        selector_ip = ip_address(selector)
    except ValueError:
        selector_ip = None

    network = None
    if selector_ip is None:
        try:
            network = ip_network(selector, strict=False)
        except ValueError:
            network = None

    range_bounds = None
    if selector_ip is None and network is None and "-" in selector:
        start, end = selector.split("-", 1)
        try:
            range_bounds = (ip_address(start.strip()), ip_address(end.strip()))
        except ValueError:
            range_bounds = None

    for candidate in candidates:
        try:
            candidate_ip = ip_address(candidate)
        except ValueError:
            continue
        if selector_ip is not None and candidate_ip == selector_ip:
            return True
        if network is not None and candidate_ip in network:
            return True
        if range_bounds is not None and range_bounds[0] <= candidate_ip <= range_bounds[1]:
            return True
    return False


class CredentialGuard:
    """Run-scoped credential policy, redaction registry bridge and audit log."""

    def __init__(self, args):
        self.args = args
        self.run_id = f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
        self._lock = threading.Lock()
        self.audit = None
        self.audit_path = None
        self.map_bindings = []
        self.target_count = 0
        self.attempt_count = 0
        self.isolation = bool(getattr(args, "isolate_credentials", False) or getattr(args, "cred_map", None))
        self.reuse_allowed = bool(getattr(args, "allow_cred_reuse", False))
        redactor_singleton.enabled = not bool(getattr(args, "reveal_credentials", False))

        self.register_cli_secrets()
        if getattr(args, "cred_map", None):
            self.load_cred_map(args.cred_map)
        if self.isolation or self.reuse_allowed:
            self.open_audit()
            self.event(
                "run_policy",
                run_id=self.run_id,
                mode="isolated" if self.isolation else "classic",
                isolation_enabled=self.isolation,
                reuse_explicit=self.reuse_allowed,
                reuse_flag="--allow-cred-reuse" if self.reuse_allowed else None,
                masking_enabled=redactor_singleton.enabled,
                cred_map=getattr(args, "cred_map", None),
                map_binding_count=len(self.map_bindings),
                argv=redactor_singleton.redact_argv(sys.argv),
            )

    def register_secret(self, value, kind="secret", source=""):
        return redactor_singleton.register(value, kind)

    def event(self, event_type, **fields):
        if self.audit is not None:
            self.audit.event({"event": event_type, "run_id": self.run_id, **fields})

    def set_targets(self, targets):
        self.target_count = len(targets)
        self.event("run_targets", target_count=self.target_count, targets=list(targets))

    def record_attempt(self, target, username, secret, cred_type, success):
        token = redactor_singleton.register(secret, cred_type or "secret")
        with self._lock:
            self.attempt_count += 1
        self.event(
            "credential_attempt",
            target=target,
            username=username,
            token=token,
            kind=cred_type,
            success=bool(success),
        )

    def close(self):
        if self.audit is not None:
            self.event("run_end", attempts=self.attempt_count)
            self.audit.close()
            self.audit = None

    def scope_for_target(self, target, resolved_host, domain, username, owned, secret, cred_type, data, default_domain=None):
        """Return the parallel credential arrays authorized for one target.

        In classic mode the arrays are returned untouched for CLI compatibility.
        In isolated mode only matching ``--cred-map`` bindings are used, plus
        the global pool when ``--allow-cred-reuse`` was explicitly passed.
        """
        decision = {
            "target": target,
            "resolved_host": resolved_host,
            "mode": "isolated" if self.isolation else "classic",
            "global_allowed": not self.isolation or self.reuse_allowed,
            "reused_pool": False,
            "mapped": [],
            "skipped": False,
            "reason": None,
        }

        if not self.isolation:
            self.event("target_scope", **decision, credentials=self.pool_tokens(username, secret, cred_type))
            return domain, username, owned, secret, cred_type, data, decision

        matched = [
            binding for binding in self.map_bindings
            if selector_matches_target(binding.selector, target, resolved_host)
        ]
        out_domain, out_username, out_owned, out_secret, out_type, out_data = [], [], [], [], [], []
        for binding in matched:
            fallback_domain = domain[0] if domain else default_domain
            out_domain.append(binding.domain if binding.domain is not None else fallback_domain)
            out_username.append(binding.username)
            out_owned.append(False)
            out_secret.append(binding.secret)
            out_type.append(binding.cred_type)
            out_data.append(None)
            decision["mapped"].append({
                "selector": binding.selector,
                "username": binding.username,
                "token": binding.token,
                "source": binding.source,
            })

        pool_tokens = []
        if self.reuse_allowed:
            out_domain.extend(domain)
            out_username.extend(username)
            out_owned.extend(owned)
            out_secret.extend(secret)
            out_type.extend(cred_type)
            out_data.extend(data)
            decision["reused_pool"] = bool(secret)
            pool_tokens = self.pool_tokens(username, secret, cred_type)

        if not out_secret:
            decision["skipped"] = True
            decision["reason"] = "no_isolated_binding"
            self.event("target_skip", **decision)
        else:
            self.event("target_scope", **decision, credentials=[binding.token for binding in matched] + pool_tokens)

        return out_domain, out_username, out_owned, out_secret, out_type, out_data, decision

    def register_cli_secrets(self):
        for value in getattr(self.args, "password", []) or []:
            self.register_secret_argument(value, "password")
        for value in getattr(self.args, "hash", []) or []:
            self.register_secret_argument(value, "hash")
        for value in getattr(self.args, "aesKey", []) or []:
            self.register_secret_argument(value, "aeskey")
        if getattr(self.args, "pfx_pass", None):
            redactor_singleton.register(self.args.pfx_pass, "pfxpass")
        if getattr(self.args, "pfx_base64", None):
            redactor_singleton.register(self.args.pfx_base64, "pfxcert")

    def register_secret_argument(self, value, kind):
        if isfile(value):
            try:
                with open(value, encoding="utf-8", errors="ignore") as handle:
                    for line in handle:
                        secret = line.strip()
                        if secret:
                            redactor_singleton.register(secret, kind)
            except OSError:
                redactor_singleton.register(value, kind)
        else:
            redactor_singleton.register(value, kind)

    def load_cred_map(self, path):
        if not isfile(path):
            raise CredentialConfigError(f"Credential map file not found: {path}")
        with open(path, encoding="utf-8") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                line = raw_line.rstrip("\r\n")
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                fields = line.split("\t")
                if line_number == 1 and fields[0].strip().lower() in {"target", "host", "target_host"}:
                    continue
                if len(fields) not in (3, 4) or not all(fields[:3]):
                    raise CredentialConfigError(
                        f"Invalid credential map line {line_number} in {path}: "
                        "expected 'target<TAB>username<TAB>secret<TAB>[domain]'"
                    )
                selector, username, secret = fields[0].strip(), fields[1].strip(), fields[2]
                domain = fields[3].strip() if len(fields) == 4 and fields[3].strip() else None
                token = redactor_singleton.register(secret, "password")
                self.map_bindings.append(CredentialBinding(
                    username=username,
                    secret=secret,
                    token=token,
                    cred_type="plaintext",
                    domain=domain,
                    source=f"cred-map:{path}",
                    selector=selector,
                ))

    def open_audit(self):
        log_dir = os.path.join(NXC_PATH, "logs")
        os.makedirs(log_dir, exist_ok=True)
        filename = f"credential_audit_{sanitize_path_component(self.run_id, max_bytes=120)}.jsonl"
        self.audit_path = os.path.join(log_dir, filename)
        self.audit = CredentialAuditLog(self.audit_path)

    @staticmethod
    def pool_tokens(username, secret, cred_type):
        return [
            {"username": str(user), "token": redactor_singleton.register(secr, ctype or "secret"), "kind": ctype}
            for user, secr, ctype in zip(username, secret, cred_type, strict=False)
        ]
