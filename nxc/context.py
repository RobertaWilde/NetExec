import configparser
import os

from nxc.paths import NXC_PATH, CONFIG_PATH


class Context:
    def __init__(self, db, logger, args):
        for key, value in vars(args).items():
            setattr(self, key, value)

        self.db = db
        self.log_folder_path = os.path.join(NXC_PATH, "logs")
        self.localip = None

        self.conf = configparser.ConfigParser()
        self.conf.read(CONFIG_PATH)

        self.log = logger

    def result(self, subject=None, resource=None, result=None, evidence=None, *, source=None, field_mapping=None, **metadata):
        """Emit a validated module result using the shared schema."""
        return self.log.result(
            subject=subject,
            resource=resource,
            result=result,
            evidence=evidence,
            source=source,
            field_mapping=field_mapping,
            **metadata,
        )

    def result_from(self, source, field_mapping, subject=None, resource=None, result=None, evidence=None, **metadata):
        """Map module-specific fields onto the shared schema before emitting."""
        return self.log.result_from(
            source,
            field_mapping,
            subject=subject,
            resource=resource,
            result=result,
            evidence=evidence,
            **metadata,
        )

    def emit(self, output, **metadata):
        """Publish a ModuleResult or canonical mapping returned by a module."""
        return self.log.publish(output, **metadata)
