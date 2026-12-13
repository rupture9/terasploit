import socket
from collections.abc import Sequence

from terasploit.module.auxiliary import Auxiliary
from terasploit.module.intel import HostRecord, ServiceRecord


class TerasploitModule(Auxiliary):
    """Enumerates the version of MySQL servers."""

    NAME: str = "MySQL Server Version Enumeration"
    DESCRIPTION: str = "Enumerates the version and protocol of MySQL servers through the initial server handshake."
    AUTHOR: Sequence = [
        "Kris Katterjohn",
        "4steroth - Terasploit module",
    ]
    LICENSE: str = "BSD-3-CLAUSE"
    VERSION: str = "1.0"
    RANK: str = "normal"
    REFERENCES: Sequence = [
        ["MSF", "modules/auxiliary/scanner/mysql/mysql_version.rb"],
    ]
    AUXILIARY_MODE: Sequence = [(0, "Enumerate MySQL server version")]
    OPTIONS: Sequence = ["RHOST", ("RPORT", {"default": 3306}), "TIMEOUT"]

    def receive_packet(self, connection):
        """Receive a complete MySQL initial handshake packet."""
        header = bytearray()

        while len(header) < 4:
            chunk = connection.recv(4 - len(header))
            if not chunk:
                raise ConnectionError("Connection closed during packet header")

            header.extend(chunk)

        length = int.from_bytes(header[:3], "little")
        sequence = header[3]
        if length == 0:
            raise ValueError("Received an empty MySQL packet")

        payload = bytearray()
        while len(payload) < length:
            chunk = connection.recv(length - len(payload))
            if not chunk:
                raise ConnectionError("Connection closed during packet payload")

            payload.extend(chunk)
        return sequence, bytes(payload)

    def parse_handshake(self, payload):
        """Extract the MySQL protocol and server version."""
        if not payload:
            raise ValueError("Empty MySQL handshake payload")

        protocol = payload[0]
        if protocol == 255:
            if len(payload) < 3:
                raise ValueError("Incomplete MySQL error packet")

            error_code = int.from_bytes(
                payload[1:3],
                "little",
            )
            message = payload[3:].decode(
                "utf-8",
                errors="replace",
            )

            return protocol, None, error_code, message
        if protocol == 0:
            raise ValueError("Unexpected OK packet")

        version_data = payload[1:]
        version_end = version_data.find(b"\x00")
        if version_end == -1:
            raise ValueError("Invalid MySQL server version string")

        version = version_data[:version_end].decode("ascii", errors="replace")
        if not version:
            raise ValueError("Empty MySQL server version")

        return protocol, version, None, None

    def run(self, ctx):
        """Enumerate the remote MySQL server version."""
        host = ctx.get_option("RHOST")
        port = ctx.get_option("RPORT")

        timeout = ctx.get_option("TIMEOUT")

        authority = f"{host}:{port}"
        try:
            with socket.create_connection((host, port), timeout=timeout) as connection:
                connection.settimeout(timeout)
                _, payload = self.receive_packet(connection)

            protocol, version, error_code, error_message = self.parse_handshake(payload)
        except (OSError, RuntimeError, TimeoutError, ValueError) as exc:
            ctx.error(f"{authority} - Connection failed: {exc}")
            return
        if protocol == 255:
            ctx.warning(f"{authority} is running MySQL, but responds with an error: {error_code} - {error_message}")
            self.record_host(
                ctx,
                HostRecord(
                    address=host,
                    hostname=None,
                    services=[
                        ServiceRecord(
                            port=port,
                            protocol="tcp",
                            name="mysql",
                            product="MySQL",
                            version=f"Error: {error_code} - {error_message} - Unknown version",
                        ),
                    ],
                ),
            )
            return

        ctx.success(f"{authority} is running MySQL {version} (protocol {protocol})")
        self.record_host(
            ctx,
            HostRecord(
                address=host,
                hostname=None,
                services=[
                    ServiceRecord(
                        port=port,
                        protocol="tcp",
                        name="mysql",
                        product="MySQL",
                        version=version,
                    ),
                ],
            ),
        )
