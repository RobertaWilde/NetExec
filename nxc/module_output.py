import atexit
import json
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime
from threading import Lock

SCHEMA_VERSION = "nxc.module-output/v1"
MISSING = "<missing>"
OUTPUT_FORMATS = ("text", "json", "jsonl")

SECTION_FIELDS = {
    "subject": ("type", "id", "name"),
    "resource": ("type", "id", "name"),
    "result": ("status", "message", "data"),
    "evidence": ("type", "source", "data"),
}

METADATA_FIELDS = ("module", "protocol", "host")

output_lock = Lock()
output_format = "text"
json_output_records = []
json_output_flushed = False
atexit_registered = False


class ModuleOutputValidationError(ValueError):
    def __init__(self, errors):
        self.errors = errors
        super().__init__("; ".join(errors))


@dataclass
class ModuleResult:
    subject: Mapping | None = None
    resource: Mapping | None = None
    result: Mapping | None = None
    evidence: Mapping | None = None
    module: str | None = None
    protocol: str | None = None
    host: str | None = None
    field_mapping: Mapping | None = None
    source: Mapping | None = None
    extra: Mapping = field(default_factory=dict)

    def to_dict(self):
        values = {
            "subject": self.subject,
            "resource": self.resource,
            "result": self.result,
            "evidence": self.evidence,
            "module": self.module,
            "protocol": self.protocol,
            "host": self.host,
        }
        values.update(self.extra)
        return normalize_module_output(values, field_mapping=self.field_mapping, source=self.source)


def coerce_json_value(value):
    if isinstance(value, Mapping):
        return {str(key): coerce_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [coerce_json_value(item) for item in value]
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def get_path_value(source, path):
    value = source
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return MISSING
        value = value[part]
    return value


def set_path_value(target, path, value):
    parts = path.split(".")
    for part in parts[:-1]:
        target = target.setdefault(part, {})
    target[parts[-1]] = value


def normalize_section(name, value):
    fields = dict.fromkeys(SECTION_FIELDS[name], MISSING)
    if value is None:
        return fields
    if not isinstance(value, Mapping):
        raise ModuleOutputValidationError([f"{name} must be a mapping"])

    for field_name, field_value in value.items():
        normalized = MISSING if field_value is None else coerce_json_value(field_value)
        fields[str(field_name)] = normalized
    return fields


def apply_field_mapping(source, field_mapping):
    if not isinstance(source, Mapping):
        raise ModuleOutputValidationError(["field mapping source must be a mapping"])

    mapped = {}
    for target_path, source_path in field_mapping.items():
        target_path = str(target_path)
        source_path = str(source_path)
        if target_path.split(".")[0] not in SECTION_FIELDS:
            raise ModuleOutputValidationError([f"invalid field mapping target: {target_path}"])
        set_path_value(mapped, target_path, get_path_value(source, source_path))
    return mapped


def compute_missing_fields(record):
    missing = [metadata for metadata in METADATA_FIELDS if record.get(metadata) == MISSING]
    for section, fields in SECTION_FIELDS.items():
        missing.extend(f"{section}.{field_name}" for field_name in fields if record[section].get(field_name) == MISSING)
    return missing


def normalize_module_output(output, field_mapping=None, source=None, **metadata):
    if isinstance(output, ModuleResult):
        record = output.to_dict()
        for metadata_name, value in metadata.items():
            if value is not None:
                record[metadata_name] = coerce_json_value(value)
        for metadata_name in METADATA_FIELDS:
            record[metadata_name] = MISSING if record.get(metadata_name) is None else coerce_json_value(record[metadata_name])
        record["missing_fields"] = compute_missing_fields(record)
        return record
    if not isinstance(output, Mapping):
        raise ModuleOutputValidationError(["module output must be a mapping or ModuleResult"])

    if field_mapping:
        mapped = apply_field_mapping(source if source is not None else output, field_mapping)
        for section in SECTION_FIELDS:
            if section in output and output[section] is not None:
                mapped[section] = output[section]
        for metadata_name in ("schema", *METADATA_FIELDS):
            if metadata_name in output and output[metadata_name] is not None:
                mapped[metadata_name] = output[metadata_name]
        output = mapped

    allowed_fields = {"schema", "missing_fields", *SECTION_FIELDS, *METADATA_FIELDS}
    unexpected = [key for key in output if key not in allowed_fields]
    if unexpected:
        raise ModuleOutputValidationError([f"unexpected field: {key}" for key in unexpected])

    record = {}
    for key, value in output.items():
        record[key] = coerce_json_value(value)

    for section in SECTION_FIELDS:
        record[section] = normalize_section(section, record.get(section))

    record["schema"] = record.get("schema", SCHEMA_VERSION)
    for metadata_name, value in metadata.items():
        if metadata_name not in METADATA_FIELDS:
            raise ModuleOutputValidationError([f"unexpected metadata field: {metadata_name}"])
        if value is not None:
            record[metadata_name] = coerce_json_value(value)
    for metadata_name in METADATA_FIELDS:
        record[metadata_name] = MISSING if record.get(metadata_name) is None else coerce_json_value(record[metadata_name])

    record["missing_fields"] = compute_missing_fields(record)
    return {
        "schema": record["schema"],
        "module": record["module"],
        "protocol": record["protocol"],
        "host": record["host"],
        "subject": record["subject"],
        "resource": record["resource"],
        "result": record["result"],
        "evidence": record["evidence"],
        "missing_fields": record["missing_fields"],
    }


def validate_module_output(output):
    errors = []
    sections_valid = True
    if not isinstance(output, Mapping):
        return ["module output must be a mapping"]
    if output.get("schema") != SCHEMA_VERSION:
        errors.append(f"schema must be {SCHEMA_VERSION}")

    for metadata in METADATA_FIELDS:
        if metadata not in output:
            errors.append(f"missing metadata field: {metadata}")
        elif output[metadata] is None:
            errors.append(f"{metadata} must be explicitly marked as {MISSING}")
        elif not isinstance(output[metadata], str):
            errors.append(f"{metadata} must be a string or {MISSING}")

    for section, fields in SECTION_FIELDS.items():
        if section not in output:
            errors.append(f"missing section: {section}")
            sections_valid = False
            continue
        if not isinstance(output[section], Mapping):
            errors.append(f"{section} must be a mapping")
            sections_valid = False
            continue
        for field_name in fields:
            if field_name not in output[section]:
                errors.append(f"missing field: {section}.{field_name}")
            elif output[section][field_name] is None:
                errors.append(f"{section}.{field_name} must be explicitly marked as {MISSING}")

    missing_fields = output.get("missing_fields")
    if not isinstance(missing_fields, list):
        errors.append("missing_fields must be a list")
    elif sections_valid:
        expected = compute_missing_fields(output)
        if missing_fields != expected:
            errors.append(f"missing_fields must be {expected}")

    allowed_fields = {"schema", *SECTION_FIELDS, *METADATA_FIELDS, "missing_fields"}
    errors.extend(f"unexpected field: {key}" for key in output if key not in allowed_fields)
    return errors


def parse_json_document(data):
    try:
        return json.loads(data)
    except json.JSONDecodeError:
        records = []
        for line_number, line in enumerate(data.splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ModuleOutputValidationError([f"line {line_number} is not valid JSON: {e}"]) from e
        return records


def output_items(data):
    if hasattr(data, "read"):
        data = data.read()
    if isinstance(data, bytes):
        data = data.decode("utf-8")
    parsed = parse_json_document(data) if isinstance(data, str) else data

    if isinstance(parsed, Mapping):
        for key in ("results", "events", "records"):
            if isinstance(parsed.get(key), list):
                return parsed[key]
        return [parsed]
    if isinstance(parsed, Iterable):
        return list(parsed)
    return [parsed]


def parse_module_output(data, field_mapping=None, strict=True):
    records = []
    errors = []
    try:
        items = output_items(data)
    except ModuleOutputValidationError as e:
        if strict:
            raise
        return [{"schema": SCHEMA_VERSION, "validation_errors": e.errors}]

    for index, item in enumerate(items, 1):
        try:
            record = normalize_module_output(item, field_mapping=field_mapping)
        except ModuleOutputValidationError as e:
            errors.extend(f"record {index}: {error}" for error in e.errors)
            if not strict:
                records.append({"schema": SCHEMA_VERSION, "validation_errors": e.errors})
            continue
        record_errors = validate_module_output(record)
        if record_errors:
            errors.extend(f"record {index}: {error}" for error in record_errors)
            if strict:
                continue
            record["validation_errors"] = record_errors
        records.append(record)

    if strict and errors:
        raise ModuleOutputValidationError(errors)
    return records


def to_json_lines(records):
    return "\n".join(json.dumps(record, ensure_ascii=False, sort_keys=False) for record in records)


def structured_output_enabled():
    return output_format in ("json", "jsonl")


def configure_module_output(value):
    global output_format, json_output_records, json_output_flushed, atexit_registered
    if value not in OUTPUT_FORMATS:
        raise ModuleOutputValidationError([f"output format must be one of {', '.join(OUTPUT_FORMATS)}"])
    output_format = value
    json_output_records = []
    json_output_flushed = False
    if value == "json" and not atexit_registered:
        atexit.register(flush_module_output)
        atexit_registered = True


def emit_module_output(output, field_mapping=None, source=None, stream=None, **metadata):
    record = normalize_module_output(output, field_mapping=field_mapping, source=source, **metadata)
    errors = validate_module_output(record)
    if errors:
        raise ModuleOutputValidationError(errors)
    if not structured_output_enabled():
        return record

    output_stream = stream if stream is not None else sys.stdout
    with output_lock:
        if output_format == "json":
            json_output_records.append(record)
        else:
            print(json.dumps(record, ensure_ascii=False), file=output_stream, flush=True)
    return record


def flush_module_output(stream=None):
    global json_output_flushed
    with output_lock:
        if output_format != "json" or json_output_flushed:
            return
        output_stream = stream if stream is not None else sys.stdout
        if not output_stream.closed:
            print(json.dumps(json_output_records, ensure_ascii=False), file=output_stream, flush=True)
        json_output_flushed = True


def map_module_output(source, field_mapping, **metadata):
    return normalize_module_output(source, field_mapping=field_mapping, **metadata)


ModuleOutput = ModuleResult
