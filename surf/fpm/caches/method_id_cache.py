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
                response TEXT
            )
        """
        )
        self.conn.commit()

    def get(self, id: str) -> Optional[List[MethodID]]:
        self.cursor.execute("SELECT response FROM responses WHERE id = ?", (id,))
        result = self.cursor.fetchone()
        if not result:
            return None

        result = result[0]
        return cast(List[MethodID], json.loads(result))

    def set(self, id: str, response: str) -> None:
        self.cursor.execute("REPLACE INTO responses (id, response) VALUES (?, ?)", (id, response))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
