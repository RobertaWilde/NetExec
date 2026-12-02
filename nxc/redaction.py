import logging
import os.path
import re
import threading


REDACTED_TOKEN = "[REDACTED]"

# Options whose following value is a secret rather than a username/path/id.
SECRET_VALUE_OPTIONS = {"-p", "--password", "-H", "--hash", "--aesKey", "--pfx-pass", "--pfx-base64"}

SECRET_ASSIGNMENT_RE = re.compile(
    r"(?P<key>password|passwd|pwd|secret|aes[-_]?key|pfx[-_]?pass(?:word)?|krb[-_]?pass|ntlm(?:[-_]?hash)?|hash)"
    r"(?P<sep>[ \t]*[:=][ \t]*)"
    r"(?P<quote>[\"']?)"
    r"(?P<value>[^\s\"',;)}\]\[]+)",
    re.IGNORECASE,
)


def mask_assignment(match):
    return f"{match.group('key')}{match.group('sep')}{match.group('quote')}{REDACTED_TOKEN}"


class Redactor:
    """Thread-safe secret registry and text redactor."""

    def __init__(self):
        self._lock = threading.RLock()
        self._values_to_tokens = {}
        self._counter = 0
        self.enabled = True

    def register(self, value, kind="secret"):
        """Register a secret value and return its stable redaction token."""
        if value is None:
            return None
        value = str(value)
        if not value:
            return ""
        with self._lock:
            token = self._values_to_tokens.get(value)
            if token is None:
                self._counter += 1
                token = f"[REDACTED:{kind}#{self._counter}]"
                self._values_to_tokens[value] = token
            return token

    def token_for(self, value):
        with self._lock:
            return self._values_to_tokens.get(str(value)) if value is not None else None

    def redact(self, text):
        """Return ``text`` with every registered secret and credential assignment masked."""
        if not self.enabled or text is None:
            return text
        if not isinstance(text, str):
            text = str(text)
        with self._lock:
            for value in sorted(self._values_to_tokens, key=len, reverse=True):
                if value in text:
                    text = text.replace(value, self._values_to_tokens[value])
        return SECRET_ASSIGNMENT_RE.sub(mask_assignment, text)

    def redact_argv(self, argv):
        """Redact a ``sys.argv``-style list, preserving credential file paths."""
        parts = [str(part) for part in argv]
        index = 0
        while index < len(parts):
            argument = parts[index]
            option, separator, _inline_value = argument.partition("=")
            if separator and option in SECRET_VALUE_OPTIONS:
                parts[index] = f"{option}={REDACTED_TOKEN}"
            elif argument in SECRET_VALUE_OPTIONS and index + 1 < len(parts):
                value = parts[index + 1]
                if not os.path.isfile(value):
                    parts[index + 1] = REDACTED_TOKEN
                index += 1
            index += 1
        return self.redact(" ".join(parts))


class RedactionFilter(logging.Filter):
    """Logging filter that redacts record messages, args and exception text."""

    def __init__(self, redactor=None):
        super().__init__()
        self.redactor = redactor or redactor_singleton

    def filter(self, record):
        # The same record passes logger and handler filters along the propagation chain.
        if getattr(record, "_nxc_redaction_applied", False):
            return True
        record._nxc_redaction_applied = True
        try:
            if record.msg is not None:
                record.msg = self.redactor.redact(record.msg if isinstance(record.msg, str) else str(record.msg))
            if record.args:
                if isinstance(record.args, dict):
                    record.args = {
                        key: self.redactor.redact(value) if isinstance(value, str) else value
                        for key, value in record.args.items()
                    }
                else:
                    record.args = tuple(
                        self.redactor.redact(arg) if isinstance(arg, str) else arg
                        for arg in record.args
                    )
            if record.exc_info:
                self.redact_exception(record.exc_info[1])
            if record.exc_text:
                record.exc_text = self.redactor.redact(record.exc_text)
        except Exception:
            # Redaction must never break logging itself.
            pass
        return True

    def redact_exception(self, exc):
        seen = set()
        while exc is not None and id(exc) not in seen:
            seen.add(id(exc))
            if getattr(exc, "args", None):
                exc.args = tuple(
                    self.redactor.redact(arg) if isinstance(arg, str) else arg
                    for arg in exc.args
                )
            exc = getattr(exc, "__cause__", None) or getattr(exc, "__context__", None)


redactor_singleton = Redactor()
redaction_filter = RedactionFilter(redactor_singleton)
