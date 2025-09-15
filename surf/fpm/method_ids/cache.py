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
                package_name TEXT,
                language TEXT,
                method_id TEXT,
                description TEXT,
                attempts INTEGER DEFAULT 0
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

    def get_all(self) -> List[tuple[str, str, str, List[MethodID], str, int]]:
        self.cursor.execute("SELECT id, package_name, language, method_id, description, attempts FROM responses")
        results = self.cursor.fetchall()
        return [
            (id, package_name, language, cast(List[MethodID], json.loads(method_id)), description, attempts)
            for id, package_name, language, method_id, description, attempts in results
        ]

    def set(
        self, id: str, package_name: str, language: str, method_ids: str, description: str = "", attempts: int = 0
    ) -> None:
        self.cursor.execute(
            "REPLACE INTO responses "
            "(id, package_name, language, method_id, description, attempts) VALUES (?, ?, ?, ?, ?, ?)",
            (id, package_name, language, method_ids, description, attempts),
        )
        self.conn.commit()

    def set_all(self, responses: List[tuple[str, str, str, str, str, int]]) -> None:
        self.cursor.executemany(
            "REPLACE INTO responses "
            "(id, package_name, language, method_id, description, attempts) VALUES (?, ?, ?, ?, ?, ?)",
            responses,
        )
        self.conn.commit()

    def delete(self, id: str) -> None:
        self.cursor.execute("DELETE FROM responses WHERE id = ?", (id,))
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()
