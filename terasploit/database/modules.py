import hashlib
import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from terasploit.ui.printf import info, print_line


class ModuleDatabase:
    """Persist statically extracted module metadata in SQLite."""

    # By api design, we will disable these pylint rules to avoid more complication.
    # pylint: disable=R0913,R0917

    def __init__(self, path=None):
        """Initialize the module database."""
        project_root = Path(__file__).resolve().parents[2]
        self.path = Path(path) if path else project_root / "data" / "modules.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize_database()

    def _open_database(self):
        """Open a configured SQLite connection."""
        connection = sqlite3.connect(self.path, timeout=10.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def _initialize_database(self):
        """Create the database schema and required indexes."""
        with self._open_database() as db:
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA synchronous = NORMAL")
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS modules (
                    fullname TEXT PRIMARY KEY,
                    module_id INTEGER,
                    file_path TEXT NOT NULL,
                    class_name TEXT,
                    metadata TEXT NOT NULL DEFAULT '{}',
                    unresolved TEXT NOT NULL DEFAULT '{}',
                    file_size INTEGER NOT NULL,
                    file_mtime_ns INTEGER NOT NULL,
                    source_hash TEXT NOT NULL,
                    extractor_version TEXT NOT NULL DEFAULT '',
                    parse_error TEXT,
                    registered_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )

            columns = {row["name"] for row in db.execute("PRAGMA table_info(modules)")}
            if "module_id" not in columns:
                db.execute("ALTER TABLE modules ADD COLUMN module_id INTEGER")
            if "extractor_version" not in columns:
                db.execute(
                    """
                    ALTER TABLE modules
                    ADD COLUMN extractor_version TEXT NOT NULL DEFAULT ''
                    """
                )

            db.execute("CREATE INDEX IF NOT EXISTS idx_modules_class ON modules(class_name)")
            db.execute("CREATE INDEX IF NOT EXISTS idx_modules_path ON modules(file_path)")
            db.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_modules_module_id
                ON modules(module_id)
                """
            )

            self._reindex_module_ids(db)

    @staticmethod
    def _reindex_module_ids(db):
        """Assign stable zero-based IDs in canonical module-name order."""
        rows = db.execute("SELECT fullname FROM modules ORDER BY fullname").fetchall()

        db.execute("UPDATE modules SET module_id = NULL")
        db.executemany(
            "UPDATE modules SET module_id = ? WHERE fullname = ?",
            ((module_id, row["fullname"]) for module_id, row in enumerate(rows)),
        )

    @staticmethod
    def _current_timestamp():
        """Return the current UTC timestamp."""
        return datetime.now(UTC).isoformat(timespec="seconds")

    def get_module_record(self, fullname):
        """Return one module record, or None when it is not registered."""
        with self._open_database() as db:
            row = db.execute(
                "SELECT * FROM modules WHERE fullname = ?",
                (fullname,),
            ).fetchone()

        return self._decode_module_record(row) if row else None

    def get_module_record_by_id(self, module_id):
        """Return one module record by its zero-based database identifier."""
        with self._open_database() as db:
            row = db.execute(
                "SELECT * FROM modules WHERE module_id = ?",
                (module_id,),
            ).fetchone()

        return self._decode_module_record(row) if row else None

    def list_module_records(self, category=None):
        """Return registered module records ordered by canonical name."""
        with self._open_database() as db:
            if category is None:
                rows = db.execute("SELECT * FROM modules ORDER BY module_id").fetchall()
            else:
                rows = db.execute(
                    """
                    SELECT * FROM modules
                    WHERE fullname LIKE ?
                    ORDER BY module_id
                    """,
                    (f"{category}.%",),
                ).fetchall()

        return [self._decode_module_record(row) for row in rows]

    def search_module_records(self, query, fuzzy=False):
        """Search registered module names and metadata text."""
        terms = query.lower().split() if fuzzy else [query.lower()]
        if not terms:
            return []

        clauses = []
        parameters = []

        for term in terms:
            pattern = f"%{term}%"
            clauses.append(
                """
                (
                    lower(fullname) LIKE ?
                    OR lower(metadata) LIKE ?
                    OR lower(unresolved) LIKE ?
                )
                """
            )
            parameters.extend((pattern, pattern, pattern))

        with self._open_database() as db:
            rows = db.execute(
                "SELECT * FROM modules WHERE " + " AND ".join(clauses) + " ORDER BY module_id",
                parameters,
            ).fetchall()

        return [self._decode_module_record(row) for row in rows]

    @staticmethod
    def _decode_module_record(row):
        """Decode serialized metadata from a SQLite record."""
        record = dict(row)
        record["metadata"] = json.loads(record["metadata"])
        record["unresolved"] = json.loads(record["unresolved"])
        return record

    @staticmethod
    def _collect_current_modules(modules):
        """Collect file metadata for modules that currently exist."""
        current = {}

        for fullname, raw_path in modules.items():
            path = Path(raw_path)
            try:
                stat = path.stat()
            except OSError:
                continue

            current[fullname] = (
                path,
                stat.st_size,
                stat.st_mtime_ns,
            )

        return current

    @staticmethod
    def _get_existing_modules(db):
        """Load registered module fingerprints from SQLite."""
        return {
            row["fullname"]: (
                row["file_size"],
                row["file_mtime_ns"],
                row["extractor_version"],
            )
            for row in db.execute(
                """
                SELECT fullname, file_size, file_mtime_ns, extractor_version
                FROM modules
                """
            )
        }

    @staticmethod
    def _find_changed_modules(current, existing, extractor_version):
        """Identify new or modified modules requiring extraction."""
        return [
            (fullname, *details)
            for fullname, details in current.items()
            if existing.get(fullname)
            != (
                details[1],
                details[2],
                extractor_version,
            )
        ]

    def _extract_module_record(self, path, extractor):
        """Read a module and extract its metadata safely."""
        try:
            source = path.read_text(encoding="utf-8")
            source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()

            extracted = extractor.extract_module_metadata(
                source,
                str(path),
            )

            return source_hash, extracted, None
        except (OSError, UnicodeError, SyntaxError, ValueError) as exc:
            return (
                "",
                {
                    "class_name": None,
                    "metadata": {},
                    "unresolved": {},
                },
                f"{type(exc).__name__}: {exc}",
            )

    @staticmethod
    def _upsert_module_record(
        db,
        fullname,
        path,
        extracted,
        file_size,
        file_mtime_ns,
        source_hash,
        extractor_version,
        parse_error,
        timestamp,
    ):
        """Insert or update a module metadata record."""
        db.execute(
            """
            INSERT INTO modules (
                fullname,
                file_path,
                class_name,
                metadata,
                unresolved,
                file_size,
                file_mtime_ns,
                source_hash,
                extractor_version,
                parse_error,
                registered_at,
                updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fullname) DO UPDATE SET
                file_path = excluded.file_path,
                class_name = excluded.class_name,
                metadata = excluded.metadata,
                unresolved = excluded.unresolved,
                file_size = excluded.file_size,
                file_mtime_ns = excluded.file_mtime_ns,
                source_hash = excluded.source_hash,
                extractor_version = excluded.extractor_version,
                parse_error = excluded.parse_error,
                updated_at = excluded.updated_at
            """,
            (
                fullname,
                str(path),
                extracted["class_name"],
                json.dumps(extracted["metadata"], default=str),
                json.dumps(extracted["unresolved"], default=str),
                file_size,
                file_mtime_ns,
                source_hash,
                extractor_version,
                parse_error,
                timestamp,
                timestamp,
            ),
        )

    def _synchronize_module(
        self,
        db,
        module,
        extractor,
        extractor_version,
        timestamp,
        registered,
    ):
        """Extract and persist one changed module."""
        fullname, path, file_size, file_mtime_ns = module

        source_hash, extracted, parse_error = self._extract_module_record(
            path,
            extractor,
        )

        self._upsert_module_record(
            db,
            fullname,
            path,
            extracted,
            file_size,
            file_mtime_ns,
            source_hash,
            extractor_version,
            parse_error,
            timestamp,
        )
        if parse_error is not None:
            return "failed"

        return "updated" if registered else "registered"

    def synchronize_module_records(self, modules, extractor, progress=True):
        """Register changed files and remove records for missing modules."""
        current = self._collect_current_modules(modules)
        extractor_version = getattr(extractor, "version", "1")
        stats = {
            "registered": 0,
            "updated": 0,
            "failed": 0,
        }

        with self._open_database() as db:
            existing = self._get_existing_modules(db)
            removed = set(existing).difference(current)
            changed = self._find_changed_modules(
                current,
                existing,
                extractor_version,
            )
            if progress and changed:
                info(f"Synchronizing module database ({len(changed)} changed)...")

            timestamp = self._current_timestamp()

            for index, module in enumerate(changed, start=1):
                status = self._synchronize_module(
                    db,
                    module,
                    extractor,
                    extractor_version,
                    timestamp,
                    module[0] in existing,
                )
                if status:
                    stats[status] += 1
                if progress:
                    info(
                        f"Module metadata: {index}/{len(changed)}",
                        end="\r",
                        flush=True,
                    )
            if removed:
                db.executemany(
                    "DELETE FROM modules WHERE fullname = ?",
                    ((fullname,) for fullname in removed),
                )

            self._reindex_module_ids(db)
            if progress and changed:
                print_line()

        return {
            "total": len(current),
            **stats,
            "removed": len(removed),
            "unchanged": len(current) - len(changed),
        }
