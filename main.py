import sqlite3
from database import create_database
from auth import setup_master_password, verify_master_password
from crypto_utils import derive_key, encrypt_password, decrypt_password

def get_salt():
    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute("SELECT salt FROM users LIMIT 1")
    salt = cursor.fetchone()[0]
    conn.close()
    return salt

def add_password(key):
    website = input("Website: ")
    username = input("Username: ")
    password = input("Password: ")

    iv, encrypted = encrypt_password(password, key)

    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO vault (website, username, password, iv) VALUES (?, ?, ?, ?)",
        (website, username, encrypted, iv)
    )
    conn.commit()
    conn.close()

def view_passwords(key):
    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute("SELECT website, username, password, iv FROM vault")
    rows = cursor.fetchall()
    conn.close()

    for site, user, enc, iv in rows:
        print(site, user, decrypt_password(enc, key, iv))

def main():
    create_database()

    conn = sqlite3.connect("vault.db")
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    exists = cursor.fetchone()[0]
    conn.close()

    if exists == 0:
        setup_master_password(input("Set Master Password: "))

    password = input("Enter Master Password: ")
    if not verify_master_password(password):
        print("Access Denied")
        return

    key = derive_key(password, get_salt())

    while True:
        print("\n1. Add Password\n2. View Passwords\n3. Exit")
        choice = input("Choice: ")
        if choice == "1":
            add_password(key)
        elif choice == "2":
            view_passwords(key)
        else:
            break

if __name__ == "__main__":
    main()
