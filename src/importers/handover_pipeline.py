def batch_exists(db_path, batch_id):
    """
    Check batch existence using a read-only connection.
    """

    path = Path(db_path).resolve()

    if not path.is_file():
        return False

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=30,
    )

    try:
        row = connection.execute(
            """
            SELECT 1
            FROM assessment_batches
            WHERE batch_id = ?
            """,
            (batch_id,),
        ).fetchone()

        return row is not None

    finally:
        connection.close()