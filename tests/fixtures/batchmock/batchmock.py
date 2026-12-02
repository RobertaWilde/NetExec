import json
import os
import threading

from nxc.config import process_secret
from nxc.connection import connection
from nxc.logger import NXCAdapter


_attempts_lock = threading.Lock()


class batchmock(connection):
    def proto_logger(self):
        self.logger = NXCAdapter(
            extra={
                "protocol": "BATCHMOCK",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            },
        )

    def create_conn_obj(self):
        return True

    def record_attempt_file(self, username, password, domain):
        attempts_path = os.environ.get("BATCHMOCK_ATTEMPTS")
        if not attempts_path:
            return
        record = {"target": self.hostname, "resolved": self.host, "domain": domain, "username": username, "secret": password}
        with _attempts_lock, open(attempts_path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def plaintext_login(self, *args):
        if len(args) == 2:
            username, password = args
            domain = None
        else:
            domain, username, password = args[:3]

        self.record_attempt_file(username, password, domain)

        raise_target = os.environ.get("BATCHMOCK_RAISE_TARGET")
        if raise_target and self.hostname == raise_target:
            raise RuntimeError(f"mock transport failure for {domain}\\{username}:{password}")

        module_logger = NXCAdapter(
            extra={
                "module_name": "BATCHMOCK",
                "host": self.host,
                "port": self.port,
                "hostname": self.hostname,
            },
        )
        self.logger.debug(f"Adding credential: {domain}/{username}:{password}")
        if os.environ.get("BATCHMOCK_SUCCESS_SUFFIX") and password.endswith(os.environ["BATCHMOCK_SUCCESS_SUFFIX"]):
            self.logger.success(f"{domain}\\{username}:{process_secret(password)} [batchmock] login succeeded")
            module_logger.success(f"module result for {username}:{process_secret(password)}")
            return True
        self.logger.fail(f"{domain}\\{username}:{process_secret(password)} STATUS_LOGON_FAILURE")
        module_logger.fail(f"module result for {username}:{process_secret(password)}")
        return False
