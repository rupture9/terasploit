import re
import socket


class FtpClient:
    """Mixin providing FTP control and data channel communication."""

    ftpbuff: str
    banner: str | None
    sock: socket.socket | None
    datasocket: socket.socket | None

    def ftp_timeout(self) -> int:
        """Return FTP command timeout."""
        raise NotImplementedError

    def ftp_data_timeout(self) -> int:
        """Return FTP data channel timeout."""
        raise NotImplementedError

    def passive_mode(self) -> bool:
        """Return whether EPSV mode is enabled."""
        raise NotImplementedError

    def connect(self, host: str, port: int) -> socket.socket:
        """Establish FTP control connection and read banner."""
        self.ftpbuff = ""
        self.datasocket = None
        self.banner = None

        self.sock = socket.create_connection(
            (host, port),
            timeout=self.ftp_timeout(),
        )
        self.banner = self.recv_ftp_resp(self.sock)
        return self.sock

    def disconnect(self) -> None:
        """Close control connection."""
        if self.sock:
            self.sock.close()
            self.sock = None

    def data_connect(
        self,
        mode: str | None = None,
        nsock: socket.socket | None = None,
    ) -> socket.socket | None:
        """Establish PASV or EPSV data channel, optionally setting transfer mode."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")
        if mode:
            res = self.send_cmd(["TYPE", mode], recv=True, nsock=nsock)
            if not res or not res.startswith("200"):
                return None
        if self.datasocket:
            self.datasocket.shutdown(socket.SHUT_RDWR)
            self.datasocket.close()
            self.datasocket = None

        peer_host = nsock.getpeername()[0]

        if self.passive_mode():
            res = self.send_cmd(["EPSV"], recv=True, nsock=nsock)
            if not res or not res.startswith("229"):
                return None

            match = re.search(r"\(\|\|\|(\d+)\|\)", res)
            if not match:
                return None

            dataport = int(match.group(1))
            if not 1 <= dataport <= 65535:
                return None
        else:
            res = self.send_cmd(["PASV"], recv=True, nsock=nsock)
            if not res or not res.startswith("227"):
                return None

            match = re.search(
                r"\((\d{1,3}),(\d{1,3}),(\d{1,3}),"
                r"(\d{1,3}),(\d{1,3}),(\d{1,3})\)",
                res,
            )
            if not match:
                return None

            values = [int(x) for x in match.groups()]
            if not all(0 <= v <= 255 for v in values):
                return None

            dataport = (values[4] * 256) + values[5]
            if dataport == 0:
                return None

        self.datasocket = socket.create_connection(
            (peer_host, dataport),
            timeout=self.ftp_timeout(),
        )
        return self.datasocket

    def data_disconnect(self) -> None:
        """Close data channel, swallowing IO errors."""
        try:
            if self.datasocket:
                self.datasocket.shutdown(socket.SHUT_RDWR)
                self.datasocket.close()
        except OSError:
            pass

        self.datasocket = None

    def connect_login(
        self,
        host: str,
        port: int,
        user: str,
        password: str,
    ) -> bool:
        """Connect and authenticate with the FTP server."""
        self.connect(host, port)

        res = self.send_user(user)
        if not res:
            return False

        if res.startswith("2"):
            return True

        if not res.startswith("331"):
            return False

        res = self.send_pass(password)
        return bool(res and res.startswith("2"))

    def send_user(
        self,
        user: str,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Send FTP USER command."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        self.raw_send(f"USER {user}\r\n", nsock)
        return self.recv_ftp_resp(nsock)

    def send_pass(
        self,
        password: str,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Send FTP PASS command."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        self.raw_send(f"PASS {password}\r\n", nsock)
        return self.recv_ftp_resp(nsock)

    def send_quit(
        self,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Send FTP QUIT command."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        self.raw_send(b"QUIT\r\n", nsock)
        return self.recv_ftp_resp(nsock)

    def send_cmd(
        self,
        args: list[str | bytes],
        recv: bool = True,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Send an FTP command and optionally receive the response."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        data = b" ".join(arg.encode("latin-1") if isinstance(arg, str) else arg for arg in args)
        self.raw_send(data + b"\r\n", nsock)
        if recv:
            return self.recv_ftp_resp(nsock)

        return None

    def send_cmd_data(
        self,
        args: list[str | bytes],
        data: bytes | str | None = None,
        mode: str = "a",
        nsock: socket.socket | None = None,
    ) -> str | list[str | bytes] | None:
        """Send an FTP command and transfer data over the data channel."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        transfer_type = None
        cmd = args[0].decode("latin-1").upper() if isinstance(args[0], bytes) else args[0].upper()
        if cmd in ("DIR", "LS"):
            args[0] = "LIST"
            transfer_type = "get"
        elif cmd == "GET":
            args[0] = "RETR"
            transfer_type = "get"
        elif cmd == "PUT":
            args[0] = "STOR"
            transfer_type = "put"
        if not transfer_type:
            return self.send_cmd(args, recv=True, nsock=nsock)
        if isinstance(data, str):
            data = data.encode("latin-1")
        if not self.data_connect(mode, nsock):
            return None

        res = self.send_cmd(args, recv=True, nsock=nsock)
        if not res or not re.match(r"^(150|125) ", res):
            return None
        if transfer_type == "get":
            try:
                if not self.datasocket:
                    raise ValueError("Data socket lost after connect")

                self.datasocket.settimeout(self.ftp_data_timeout())
                data = self.datasocket.recv(65536)
            except EOFError, TimeoutError:
                data = None
        else:
            if not self.datasocket:
                raise ValueError("Data socket lost after connect")

            if not data:
                raise ValueError("No data to send")

            self.datasocket.sendall(data)

        self.data_disconnect()
        if transfer_type == "get":
            res = self.recv_ftp_resp(nsock)
            if res is None:
                return None

            return [res, data] if data is not None else [res]
        return self.recv_ftp_resp(nsock)

    def raw_send_recv(
        self,
        cmd: str | bytes,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Send raw bytes and return the FTP response."""
        nsock = nsock or self.sock
        self.raw_send(cmd, nsock)
        return self.recv_ftp_resp(nsock)

    def raw_send(
        self,
        cmd: str | bytes,
        nsock: socket.socket | None = None,
    ) -> None:
        """Send raw bytes over the control socket."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        data = cmd.encode("latin-1") if isinstance(cmd, str) else cmd
        nsock.sendall(data)

    def recv_ftp_resp(
        self,
        nsock: socket.socket | None = None,
    ) -> str | None:
        """Read a complete FTP response, handling multi-line continuation."""
        nsock = nsock or self.sock
        if not nsock:
            raise ValueError("No valid ftp socket available")

        found_end = False
        resp = ""
        left = ""
        if self.ftpbuff:
            left = self.ftpbuff
            self.ftpbuff = ""

        while True:
            raw = nsock.recv(4096)
            if not raw:
                self.ftpbuff = resp + left
                return None

            data = raw.decode("latin-1")
            got = left + data
            left = ""

            enlidx = got.rfind("\n")
            if enlidx != len(got) - 1:
                if enlidx == -1:
                    left = got
                    continue

                left = got[enlidx + 1 :]
                got = got[: enlidx + 1]

            for line in got.splitlines():
                if not found_end:
                    resp += line + "\r\n"
                    if len(line) > 3 and line[3] == " ":
                        found_end = True
                else:
                    left += line + "\r\n"

            if found_end:
                self.ftpbuff = left
                return resp
