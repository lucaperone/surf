import json
import sqlite3
from typing import List, Optional, cast

from surf.utils.typing import MethodID


class MethodIdCache:
    def __init__(self, db_path: str) -> None:
        self.conn = sqlite3.connect(db_path)
        self.cursor = self.conn.cursor()
        self.cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS responses (
                id TEXT PRIMARY KEY,
                method_id TEXT,
                description TEXT
            )
        """
        )
        self.conn.commit()

    def get(self, id: str) -> Optional[List[MethodID]]:
        self.cursor.execute("SELECT method_id FROM responses WHERE id = ?", (id,))
        result = self.cursor.fetchone()
        if not result:
            return None

        result = result[0]
        return cast(List[MethodID], json.loads(result))

    def get_all(self) -> List[tuple[str, List[MethodID], str]]:
        self.cursor.execute("SELECT id, method_id, description FROM responses")
        results = self.cursor.fetchall()
        return [
            (id, cast(List[MethodID], json.loads(method_id)), description) for id, method_id, description in results
        ]

    def set(self, id: str, method_id: str, description: str = "") -> None:
        self.cursor.execute(
            "REPLACE INTO responses (id, method_id, description) VALUES (?, ?, ?)", (id, method_id, description)
        )
        self.conn.commit()

    def set_all(self, responses: List[tuple[str, str, str]]) -> None:
        self.cursor.executemany("REPLACE INTO responses (id, method_id, description) VALUES (?, ?, ?)", responses)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
