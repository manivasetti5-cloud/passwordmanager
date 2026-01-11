import sqlite3

def create_database():
    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            master_hash BLOB NOT NULL,
            salt BLOB NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS vault (
            id INTEGER PRIMARY KEY,
            website TEXT NOT NULL,
            username TEXT NOT NULL,
            password BLOB NOT NULL,
            iv BLOB NOT NULL
        )
    """)

    conn.commit()
    conn.close()
