from nxc.helpers.misc import CATEGORY


class NXCModule:
    """
    Enumerate SQL Server linked servers
    Module by deathflamingo, NeffIsBack
    """

    name = "enum_links"
    description = "Enumerate linked SQL Servers and their login configurations."
    supported_protocols = ["mssql"]
    category = CATEGORY.ENUMERATION

    def __init__(self):
        self.mssql_conn = None
        self.context = None

    def options(self, context, module_options):
        pass

    def on_login(self, context, connection):
        self.context = context
        self.mssql_conn = connection.conn
        linked_servers = self.get_linked_servers()
        if linked_servers:
            self.context.log.success("Linked servers found:")
            for server in linked_servers:
                self.context.log.display(f"  - {server}")
            for server in linked_servers:
                fields = {
                    "subject_type": "sql_login",
                    "subject_id": connection.username,
                    "subject_name": connection.username,
                    "resource_type": "mssql_linked_server",
                    "resource_id": server,
                    "resource_name": server,
                    "result_status": "found",
                    "result_message": f"Linked SQL Server {server} found",
                    "result_data": {"linked_server": server},
                    "evidence_type": "sql_query",
                    "evidence_source": "EXEC sp_linkedservers",
                    "evidence_data": {"linked_servers": linked_servers},
                }
                self.context.log.result_from(
                    fields,
                    {
                        "subject.type": "subject_type",
                        "subject.id": "subject_id",
                        "subject.name": "subject_name",
                        "resource.type": "resource_type",
                        "resource.id": "resource_id",
                        "resource.name": "resource_name",
                        "result.status": "result_status",
                        "result.message": "result_message",
                        "result.data": "result_data",
                        "evidence.type": "evidence_type",
                        "evidence.source": "evidence_source",
                        "evidence.data": "evidence_data",
                    },
                )
        else:
            self.context.log.fail("No linked servers found.")
            self.context.log.result(
                subject={"type": "sql_login", "id": connection.username, "name": connection.username},
                result={"status": "not_found", "message": "No linked SQL Servers found", "data": {"linked_servers": []}},
                evidence={"type": "sql_query", "source": "EXEC sp_linkedservers", "data": {"linked_servers": []}},
            )

        if connection.admin_privs:
            res = self.mssql_conn.sql_query("EXEC sp_helplinkedsrvlogin")
            srvs = [srv for srv in res if srv["Local Login"] is not None]
            if not srvs:
                self.context.log.fail("No linked servers found.")
                self.context.log.result(
                    subject={"type": "sql_login", "id": connection.username, "name": connection.username},
                    result={"status": "not_found", "message": "No linked server login configuration found", "data": {"login_configs": []}},
                    evidence={"type": "sql_query", "source": "EXEC sp_helplinkedsrvlogin", "data": {"login_configs": []}},
                )
                return
            self.context.log.success("Linked servers found:")
            for srv in srvs:
                self.context.log.display(f"Linked server: {srv['Linked Server']}")
                self.context.log.display(f"  - Local login: {srv['Local Login']}")
                self.context.log.display(f"  - Remote login: {srv['Remote Login']}")
                self.context.log.result(
                    subject={"type": "sql_login", "id": connection.username, "name": connection.username},
                    resource={"type": "mssql_linked_server", "id": srv["Linked Server"], "name": srv["Linked Server"]},
                    result={
                        "status": "found",
                        "message": f"Linked server login configuration found for {srv['Linked Server']}",
                        "data": {"local_login": srv["Local Login"], "remote_login": srv["Remote Login"]},
                    },
                    evidence={"type": "sql_query", "source": "EXEC sp_helplinkedsrvlogin", "data": srv},
                )

    def get_linked_servers(self) -> list:
        """
        Fetches a list of linked servers.

        Returns
        -------
        list: List of linked server names.
        """
        query = "EXEC sp_linkedservers;"
        res = self.mssql_conn.sql_query(query)
        return [server["SRV_NAME"] for server in res] if res else []
