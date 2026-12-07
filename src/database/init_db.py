
import sqlite3
from pathlib import Path

# Project root directory
PROJECT_ROOT = Path(__file__).resolve().parents[2]

# Default database (existing development/testing database)
DB_PATH = PROJECT_ROOT / "data" / "processed" / "evidence.db"

def initialize_database(db_path=DB_PATH):
    """
    Initialize the six core evidence tables.

    By default, this uses evidence.db.
    A different path can be supplied for production initialization.
    """

    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)

    try:
        connection.execute("PRAGMA foreign_keys = ON")

        # 1. Assets table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS assets (
                asset_id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT,
                mac_address TEXT,
                hostname TEXT,
                asset_type TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            )
        """)

        # 2. Evidence sources table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS evidence_sources (
                source_id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_name TEXT NOT NULL,
                source_type TEXT NOT NULL,
                description TEXT,
                created_at TEXT NOT NULL
            )
        """)

        # 3. Observations table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS observations (
                observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_id INTEGER,
                source_id INTEGER NOT NULL,
                observation_type TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                collected_at TEXT NOT NULL,
                confidence REAL NOT NULL
                    CHECK (confidence >= 0 AND confidence <= 1),
                validation_status TEXT NOT NULL
                    CHECK (
                        validation_status IN (
                            'unverified',
                            'validated',
                            'rejected',
                            'stale'
                        )
                    ),
                raw_file_path TEXT,
                raw_file_sha256 TEXT,
                notes TEXT,
                FOREIGN KEY (asset_id) REFERENCES assets(asset_id),
                FOREIGN KEY (source_id) REFERENCES evidence_sources(source_id)
            )
        """)

        # 4. Services table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS services (
                service_id INTEGER PRIMARY KEY AUTOINCREMENT,
                observation_id INTEGER NOT NULL,
                port INTEGER NOT NULL
                    CHECK (port BETWEEN 1 AND 65535),
                protocol TEXT NOT NULL,
                state TEXT,
                service_name TEXT,
                version TEXT,
                FOREIGN KEY (observation_id)
                    REFERENCES observations(observation_id)
                    ON DELETE CASCADE
            )
        """)

        # 5. Vulnerabilities table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                vulnerability_id INTEGER PRIMARY KEY AUTOINCREMENT,
                observation_id INTEGER NOT NULL,
                vulnerability_code TEXT,
                severity TEXT,
                cvss_score REAL,
                description TEXT,
                finding_status TEXT,
                FOREIGN KEY (observation_id)
                    REFERENCES observations(observation_id)
                    ON DELETE CASCADE
            )
        """)

        # 6. Monitoring events table
        connection.execute("""
            CREATE TABLE IF NOT EXISTS monitoring_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                observation_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT,
                message TEXT,
                event_status TEXT,
                FOREIGN KEY (observation_id)
                    REFERENCES observations(observation_id)
                    ON DELETE CASCADE
            )
        """)

        # Indexes
        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_assets_ip
            ON assets(ip_address)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_observations_asset
            ON observations(asset_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_observations_time
            ON observations(observed_at)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_services_observation
            ON services(observation_id)
        """)

        connection.commit()

        print("Core evidence database initialized successfully!")
        print(f"Database location: {db_path.resolve()}")

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()

if __name__ == "__main__":
    initialize_database()