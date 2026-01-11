import os
import hashlib
import sqlite3

def hash_master_password(password, salt=None):
    if not salt:
        salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode(),
        salt,
        150000
    )
    return pwd_hash, salt

def setup_master_password(password):
    pwd_hash, salt = hash_master_password(password)
    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute("INSERT INTO users (master_hash, salt) VALUES (?, ?)", (pwd_hash, salt))
    conn.commit()
    conn.close()

def verify_master_password(password):
    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute("SELECT master_hash, salt FROM users LIMIT 1")
    stored_hash, salt = cursor.fetchone()
    conn.close()
    input_hash, _ = hash_master_password(password, salt)
    return input_hash == stored_hash
