from pathlib import Path
from threading import Lock
import relate

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = DATA_DIR / "architecture.rl"

db_lock = Lock()


def query(cypher, params=None):
    with db_lock:
        conn = relate.connect(str(DB_PATH))

        try:
            cursor = conn.execute(cypher, params or {})
            rows = cursor.fetchall()
            conn.commit()

            return [dict(row) for row in rows]

        finally:
            conn.close()