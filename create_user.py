import getpass, os
from app.main import db, hash_pw

name = input("Username: ").strip()
pw = getpass.getpass("Password: ")
if not name or len(pw) < 4:
    raise SystemExit("Username required and password must be at least 4 characters.")

salt = os.urandom(16)
with db() as con:
    con.execute("INSERT OR REPLACE INTO users VALUES(?,?,?)", (name, salt, hash_pw(pw, salt)))
print("Saved.")