"""Exercise the legacy Python backup with a verified process-local SQLite."""
from contextlib import closing
import importlib.util
import sqlite3
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SOURCE_ID = ("2024-08-13 09:16:08 "
             "c9c2ab54ba1f5f46360f1b4f35d849cd3f080e6fc2b6c60e91b16c63f69a1e33")


def read_only(path):
    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    connection.execute("PRAGMA trusted_schema=OFF")
    assert connection.execute("PRAGMA trusted_schema").fetchone() == (0,)
    return connection


def main():
    spec = importlib.util.spec_from_file_location("recovery_base", ROOT / "scripts/recovery-base.py")
    base = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(base)
    with closing(sqlite3.connect(":memory:")) as check:
        assert check.execute("SELECT sqlite_source_id()").fetchone() == (SOURCE_ID,)
        assert check.execute("PRAGMA trusted_schema").fetchone() == (0,)

    with tempfile.TemporaryDirectory(prefix="box-sqlite-lab-") as directory:
        work = Path(directory).resolve()
        source, target, corrupt = (work / name for name in ("source.db", "target.db", "corrupt.db"))
        with closing(sqlite3.connect(source)) as writer:
            assert writer.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            writer.execute("CREATE TABLE events(payload TEXT)")
            writer.execute("CREATE INDEX by_kind ON events(json_extract(payload, '$.kind'))")
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.execute("INSERT INTO events VALUES (?)", ('{"kind": "from-wal"}',))
            writer.commit()
            wal = Path(str(source) + "-wal")
            before = source.read_bytes(), wal.read_bytes()
            assert len(before[1]) > 32
            base._sqlite(source, target, lambda: True, time.monotonic() + 30)
            assert before == (source.read_bytes(), wal.read_bytes())

        with closing(read_only(target)) as restored:
            assert restored.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",)
            assert restored.execute(
                "SELECT count(*) FROM events INDEXED BY by_kind WHERE json_extract(payload, '$.kind') = ?",
                ("from-wal",),
            ).fetchone() == (1,)
        assert not Path(str(target) + "-wal").exists()

        # Replace the b-tree page-one type with an invalid tag.
        contents = bytearray(target.read_bytes())
        contents[100] = 0
        corrupt.write_bytes(contents)
        rejected = work / "invalid-output.db"
        try:
            base._sqlite(corrupt, rejected, lambda: True, time.monotonic() + 30)
        except sqlite3.DatabaseError as error:
            assert error.sqlite_errorcode == sqlite3.SQLITE_CORRUPT
        else:
            raise AssertionError("Damaged page passed SQLite validation")
        assert not rejected.exists()

    print("SQLite 3.46.1: JSON expression index, committed WAL and genuine damage controls passed.")


if __name__ == "__main__":
    main()
