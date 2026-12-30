"""SQLite access. Every value goes in as a parameter, never by string building."""
import sqlite3
import threading

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL REFERENCES users(id),
                                 title TEXT NOT NULL, body TEXT NOT NULL);
"""


class Database:
    def __init__(self, path: str):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)

    def run(self, sql: str, params: tuple = ()) -> tuple[list[sqlite3.Row], int | None, int]:
        with self.lock, self.conn:
            cur = self.conn.execute(sql, params)
            return cur.fetchall(), cur.lastrowid, cur.rowcount
