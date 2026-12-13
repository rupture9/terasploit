import sys
from pathlib import Path

from extension.exploit.remote.mysql import MySQLClientError
from terasploit.ui.printf import (
    error,
    info,
    print_line,
)


class MySQLConsole:
    """Interactive SQL console for an authenticated MySQL session."""

    PLATFORM_LABEL: str = "MySQL"

    def __init__(self, session, session_registry_fn=None):
        self.session = session
        self._registry_fn = session_registry_fn or (lambda: {})
        self._running = False
        self.local_path = Path.cwd()

    def execute_sql_query(self, query):
        """Execute a SQL query and display its result."""
        try:
            result = self.session.query(query)
            if result is None:
                info("Query OK.")
                return
            if hasattr(result, "as_text"):
                print_line(f"\n{result.as_text()}\n")
            else:
                print_line(f"\n{result!s}\n")
        except (MySQLClientError, OSError, TimeoutError) as exc:
            error(f"MySQL query failed: {exc}")

    def interact(self):
        """Start the interactive MySQL console."""
        if not self.session.runtime.alive:
            error(f"MySQL session {self.session.session_id} is not alive.")
            return

        host, port = self.session.transport.addr

        info(f"Session {self.session.session_id} opened ({self.PLATFORM_LABEL}) -> target {host}:{port}")
        info("Type 'help' for available commands. Use 'background' to detach.\n")

        self._running = True
        try:
            while self._running and self.session.runtime.alive:
                command = self.read_command(host, port)

                if command is None:
                    break

                if not command:
                    continue

                self.dispatch_command(command)
        finally:
            self._running = False

    def read_command(self, host, port):
        """Read a command from the terminal."""
        try:
            prompt = f"\001\033[4m\002mysql@{host}:{port}\001\033[0m\002 > "
            return input(prompt).strip()
        except EOFError, KeyboardInterrupt:
            print()
            return None

    def dispatch_command(self, command):
        """Dispatch a MySQL console command."""
        parts = command.split(None, 1)

        action = parts[0].lower()
        arguments = parts[1].strip() if len(parts) > 1 else ""
        if action in {"background", "bg"}:
            info(f"Backgrounding session {self.session.session_id}.")
            self._running = False
            return
        if action in {"exit", "quit"}:
            info(f"Closing session {self.session.session_id}.")
            self.session.close()
            self._running = False
            return
        if action == "query":
            if not arguments:
                error("Usage: query <SQL statement>")
                return
            self.execute_sql_query(arguments)
            return

        commands = {
            "?": self.cmd_help,
            "help": self.cmd_help,
            "clear": self.cmd_clear,
            "sessions": self.cmd_sessions,
            "lpwd": self.cmd_lpwd,
            "getlwd": self.cmd_lpwd,
            "lls": self.cmd_lls,
            "ldir": self.cmd_lls,
            "lcd": self.cmd_lcd,
            "lcat": self.cmd_lcat,
            "lmkdir": self.cmd_lmkdir,
            "upload": self.cmd_upload,
        }

        handler = commands.get(action)
        if handler is None:
            error(f"Unknown command: {action}. Type 'help' for available commands.")
            return

        handler(arguments)

    def cmd_clear(self, _):
        """Clear the terminal."""
        sys.stdout.write("\x1b[2J\x1b[H")
        sys.stdout.flush()

    def cmd_lpwd(self, _):
        """Print the local working directory."""
        print_line(str(self.local_path))

    def cmd_lcd(self, arguments):
        """Change the local working directory."""
        if not arguments:
            error("Usage: lcd <directory>")
            return

        path = Path(arguments).expanduser()
        if not path.is_absolute():
            path = self.local_path / path

        try:
            path = path.resolve(strict=True)
            if not path.is_dir():
                error(f"Not a directory: {path}")
                return
        except OSError as exc:
            error(f"Unable to change local directory: {exc}")
            return

        self.local_path = path

    def cmd_lls(self, arguments=""):
        """List local files."""
        path = Path(arguments).expanduser() if arguments else self.local_path

        if not path.is_absolute():
            path = self.local_path / path

        try:
            entries = sorted(
                path.iterdir(),
                key=lambda entry: (not entry.is_dir(), entry.name.lower()),
            )
        except OSError as exc:
            error(f"Unable to list local directory: {exc}")
            return

        print_line(f"\nDirectory: {path.resolve()}\n")

        for entry in entries:
            suffix = "/" if entry.is_dir() else ""
            print_line(f"  {entry.name}{suffix}")

        print_line()

    def cmd_lcat(self, arguments):
        """Read a local file to the screen."""
        if not arguments:
            error("Usage: lcat <file>")
            return

        path = Path(arguments).expanduser()
        if not path.is_absolute():
            path = self.local_path / path

        try:
            if not path.is_file():
                error(f"Not a file: {path}")
                return

            print_line(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            error(f"Unable to read local file: {exc}")

    def cmd_lmkdir(self, arguments):
        """Create a local directory."""
        if not arguments:
            error("Usage: lmkdir <directory>")
            return

        path = Path(arguments).expanduser()
        if not path.is_absolute():
            path = self.local_path / path

        try:
            path.mkdir()
        except FileExistsError:
            error(f"Directory already exists: {path}")
        except OSError as exc:
            error(f"Unable to create local directory: {exc}")

    def cmd_upload(self, arguments):
        """Read a local file and write its contents to a server-side file via INTO OUTFILE."""
        # SELECT '<contents>' INTO OUTFILE '<path>' FIELDS TERMINATED BY '' LINES TERMINATED BY '';
        if not arguments or not arguments.strip():
            error("Usage: upload <local_path> <server_path>")
            return

        parts = arguments.strip().split(None, 1)
        if len(parts) != 2:
            error("Usage: upload <local_path> <server_path>")
            return

        local_path_str, server_path_str = parts[0].strip(), parts[1].strip()

        # Strip optional matching outer quotes around either path
        for wrapper in ("'", '"'):
            if len(local_path_str) >= 2 and local_path_str.startswith(wrapper) and local_path_str.endswith(wrapper):
                local_path_str = local_path_str[1:-1]
            if len(server_path_str) >= 2 and server_path_str.startswith(wrapper) and server_path_str.endswith(wrapper):
                server_path_str = server_path_str[1:-1]

        local_file = Path(local_path_str)
        if not local_file.is_file():
            error(f"Local file not found: {local_path_str}")
            return

        try:
            raw_bytes = local_file.read_bytes()
            contents = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            error(f"Local file is not valid UTF-8 text: {local_path_str}")
            return
        except OSError as exc:
            error(f"Failed to read local file: {exc}")
            return

        escaped_contents = contents.replace("\\", "\\\\").replace("'", "\\'")
        escaped_server_path = server_path_str.replace("\\", "\\\\").replace("'", "\\'")

        statement = f"SELECT '{escaped_contents}' INTO OUTFILE '{escaped_server_path}' FIELDS TERMINATED BY '' LINES TERMINATED BY ''"

        self.execute_sql_query(statement)

    def cmd_sessions(self, _):
        """List all active sessions."""
        sessions = self._registry_fn()

        print_line("\nActive Sessions:")

        if not sessions:
            print_line("  No active sessions.")
            print_line()
            return

        for sid, session in sessions.items():
            addr = session.transport.addr
            print_line(f"  {sid} -> {addr[0]}:{addr[1]}")

        print_line()

    def cmd_help(self, _):
        """Display MySQL console commands."""
        print_line()
        print_line("MySQL Console Commands\n")
        print_line("   Command                       Description")
        print_line("   -------                       -----------")
        print_line("   upload <path> <query>         Upload file to server-side file via INTO OUTFILE")
        print_line("   query <SQL statement>         Execute an SQL query")
        print_line("   sessions                      List active sessions")
        print_line("   background / bg               Detach from the session")
        print_line("   exit / quit                   Close the MySQL session")
        print_line("   clear                         Clear the terminal")
        print_line("   help / ?                      Show this help menu")
        print_line()
        print_line("Local File System Commands\n")
        print_line("   Command                       Description")
        print_line("   -------                       -----------")
        print_line("   getlwd                        Print local working directory")
        print_line("   lpwd                          Print local working directory")
        print_line("   lcat <file>                   Read local file contents")
        print_line("   lcd <directory>               Change local working directory")
        print_line("   ldir [directory]              List local files")
        print_line("   lls [directory]               List local files")
        print_line("   lmkdir <directory>            Create local directory")
        print_line()
