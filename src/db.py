"""Create a fresh local teaching database. Never delete an existing database."""
import hashlib
import os
import secrets
import sqlite3
from contextlib import closing

DB_PATH = os.environ.get("DB_PATH", "demo.sqlite3")

def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)

def initialize():
    os.umask(0o077)
    with closing(sqlite3.connect(DB_PATH)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, "
                   "username TEXT UNIQUE NOT NULL, salt BLOB NOT NULL, password_hash BLOB NOT NULL)")
        if "password" in [r[1] for r in db.execute("PRAGMA table_info(users)")]:
            raise RuntimeError("Legacy schema: keep original and choose a new DB_PATH")
        db.execute("CREATE TABLE IF NOT EXISTS posts (id INTEGER PRIMARY KEY, "
                   "title TEXT NOT NULL, body TEXT NOT NULL)")
        if not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            password = os.environ["DEMO_PASSWORD"]
            if len(password) < 16:
                raise ValueError("Use at least 16 characters")
            salt = secrets.token_bytes(16)
            db.execute("INSERT INTO users(username,salt,password_hash) VALUES (?,?,?)",
                       ("alice",salt,derive(password,salt)))
        if not db.execute("SELECT 1 FROM posts LIMIT 1").fetchone():
            db.executemany("INSERT INTO posts(title,body) VALUES (?,?)",
                           [("Welcome","This is a demo post."),
                            ("Security Tips","Never trust user input. Use parameterized queries.")])

if __name__ == "__main__":
    initialize()
