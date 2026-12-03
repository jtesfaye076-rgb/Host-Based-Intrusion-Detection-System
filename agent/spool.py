"""
Persistent Offline Event Spooling Engine for Endpoint Agents.
Buffers telemetry, event logs, FIM, and audit events to a local SQLite database
during network disconnects, and drains them in FIFO order upon reconnection.
"""
import sqlite3
import json
import time
from pathlib import Path
from typing import List, Dict, Any, Tuple

from agent.config import DATA_DIR

SPOOL_DB_PATH = DATA_DIR / "event_spool.db"

class AgentSpoolQueue:
    def __init__(self, max_records: int = 50000):
        self.db_path = SPOOL_DB_PATH
        self.max_records = max_records
        self._init_db()

    def _init_db(self):
        """Initializes the spool database with WAL mode."""
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS spooled_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    retry_count INTEGER DEFAULT 0
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS ix_spool_created ON spooled_events(created_at);")
            conn.commit()
        finally:
            conn.close()

    def enqueue(self, event_type: str, payload: Dict[str, Any]):
        """Enqueues an event into local disk storage."""
        payload_str = json.dumps(payload)
        now = time.time()
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            # Enforce max storage cap: prune oldest if exceeded
            cursor.execute("SELECT COUNT(id) FROM spooled_events;")
            count = cursor.fetchone()[0]
            if count >= self.max_records:
                cursor.execute("""
                    DELETE FROM spooled_events WHERE id IN (
                        SELECT id FROM spooled_events ORDER BY id ASC LIMIT 500
                    );
                """)
            cursor.execute(
                "INSERT INTO spooled_events (event_type, payload_json, created_at, retry_count) VALUES (?, ?, ?, 0);",
                (event_type, payload_str, now)
            )
            conn.commit()
        finally:
            conn.close()

    def peek_batch(self, limit: int = 50) -> List[Tuple[int, str, Dict[str, Any]]]:
        """Returns the oldest pending batch of spooled events: [(id, event_type, payload), ...]."""
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT id, event_type, payload_json FROM spooled_events ORDER BY id ASC LIMIT ?;",
                (limit,)
            )
            rows = cursor.fetchall()
            batch = []
            for rid, etype, pjson in rows:
                try:
                    payload = json.loads(pjson)
                    batch.append((rid, etype, payload))
                except Exception:
                    # Corrupt payload, remove immediately
                    self.mark_delivered([rid])
            return batch
        finally:
            conn.close()

    def mark_delivered(self, record_ids: List[int]):
        """Deletes successfully delivered records from the spool."""
        if not record_ids:
            return
        placeholders = ",".join("?" for _ in record_ids)
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute(f"DELETE FROM spooled_events WHERE id IN ({placeholders});", record_ids)
            conn.commit()
        finally:
            conn.close()

    def pending_count(self) -> int:
        """Returns the count of events currently queued in the offline spool."""
        conn = sqlite3.connect(self.db_path)
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(id) FROM spooled_events;")
            return cursor.fetchone()[0]
        finally:
            conn.close()

# Global agent spool queue singleton
agent_spool = AgentSpoolQueue()
