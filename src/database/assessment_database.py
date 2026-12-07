import sqlite3
import tempfile
from pathlib import Path

from src.database.assessment_schema import initialize_assessment_schema

with tempfile.TemporaryDirectory() as temp_dir:
    db_path = Path(temp_dir) / "schema_review.db"

    initialize_assessment_schema(db_path)

    conn = sqlite3.connect(db_path)

    print("=" * 60)
    print("ASSESSMENT DATABASE SCHEMA REVIEW")
    print("=" * 60)

    tables = conn.execute("""
        SELECT name, sql
        FROM sqlite_master
        WHERE type = 'table'
          AND name NOT LIKE 'sqlite_%'
        ORDER BY name
    """).fetchall()

    for table_name, create_sql in tables:
        print(f"\nTABLE: {table_name}")
        print("-" * 60)

        columns = conn.execute(
            f'PRAGMA table_info("{table_name}")'
        ).fetchall()

        for column in columns:
            print(
                f"{column[1]} | "
                f"type={column[2]} | "
                f"not_null={column[3]} | "
                f"primary_key={column[5]}"
            )

    print("\nFOREIGN KEY CHECK")
    print(conn.execute("PRAGMA foreign_key_check").fetchall())

    print("\nSCHEMA REVIEW COMPLETE")
    conn.close()

print("Temporary database removed.")