import json
from io import StringIO

import pytest

from nxc.module_output import MISSING, ModuleOutputValidationError, configure_module_output, emit_module_output, normalize_module_output, parse_module_output, validate_module_output


def module_records():
    return [
        normalize_module_output({
            "module": "ms17-010",
            "protocol": "smb",
            "host": "192.0.2.10",
            "subject": {"type": "principal", "id": "alice", "name": "alice"},
            "resource": {"type": "smb_service", "id": "192.0.2.10:445", "name": "dc01"},
            "result": {"status": "vulnerable", "message": "likely vulnerable", "data": {"cve": "CVE-2017-0144"}},
            "evidence": {"type": "smb_probe", "source": "ms17-010", "data": {"vulnerable": True}},
        }),
        normalize_module_output({
            "module": "groupmembership",
            "protocol": "ldap",
            "host": "192.0.2.10",
            "subject": {"type": "account", "id": "alice", "name": "alice"},
            "resource": {"type": "ldap_group", "id": "CN=Admins,DC=example,DC=com", "name": "Admins"},
            "result": {"status": "found", "message": "member", "data": {"distinguished_name": "CN=Admins,DC=example,DC=com"}},
            "evidence": {"type": "ldap_search", "source": "(sAMAccountName=alice)", "data": {"memberOf": ["CN=Admins,DC=example,DC=com"]}},
        }),
        normalize_module_output({
            "module": "enum_links",
            "protocol": "mssql",
            "host": "192.0.2.10",
            "subject": {"type": "sql_login", "id": "sa", "name": "sa"},
            "resource": {"type": "mssql_linked_server", "id": "SQL02", "name": "SQL02"},
            "result": {"status": "found", "message": "linked", "data": {"linked_server": "SQL02"}},
            "evidence": {"type": "sql_query", "source": "EXEC sp_linkedservers", "data": {"linked_servers": ["SQL02"]}},
        }),
    ]


def test_three_protocol_modules_use_one_parser():
    records = parse_module_output(json.dumps(module_records()))

    assert len(records) == 3
    assert {record["protocol"] for record in records} == {"smb", "ldap", "mssql"}
    assert all(record["schema"] == "nxc.module-output/v1" for record in records)
    assert all(record["missing_fields"] == [] for record in records)


def test_missing_fields_are_explicit():
    record = normalize_module_output({
        "module": "partial",
        "protocol": "ldap",
        "host": "192.0.2.10",
        "subject": {"name": "alice"},
        "result": {"status": "not_found"},
    })

    assert record["resource"]["type"] == MISSING
    assert "resource.type" in record["missing_fields"]
    assert "evidence.data" in record["missing_fields"]
    assert validate_module_output(record) == []


def test_field_mapping_produces_canonical_record():
    record = normalize_module_output(
        {"user": "alice", "group": "Admins", "dn": "CN=Admins,DC=example,DC=com", "filter": "(sAMAccountName=alice)"},
        field_mapping={
            "subject.name": "user",
            "resource.name": "group",
            "result.data": "dn",
            "evidence.source": "filter",
        },
        module="groupmembership",
        protocol="ldap",
        host="192.0.2.10",
    )

    assert record["subject"]["name"] == "alice"
    assert record["resource"]["name"] == "Admins"
    assert record["result"]["data"] == "CN=Admins,DC=example,DC=com"
    assert record["evidence"]["source"] == "(sAMAccountName=alice)"
    assert "subject.type" in record["missing_fields"]


def test_invalid_output_is_rejected():
    with pytest.raises(ModuleOutputValidationError):
        parse_module_output("not json", strict=True)


def test_nonconforming_module_output_is_rejected():
    with pytest.raises(ModuleOutputValidationError):
        normalize_module_output({"module": "bad", "protocol": "smb", "host": "192.0.2.10", "subject": "alice"})
    with pytest.raises(ModuleOutputValidationError):
        normalize_module_output({"module": "bad", "protocol": "smb", "host": "192.0.2.10", "raw": "unmapped"})


def test_jsonl_emission_uses_shared_schema():
    stream = StringIO()
    configure_module_output("jsonl")
    try:
        emit_module_output(module_records()[0], stream=stream)
        record = parse_module_output(stream.getvalue())[0]
        assert record["schema"] == "nxc.module-output/v1"
        assert record["module"] == "ms17-010"
    finally:
        configure_module_output("text")
