import hashlib, hmac, os, secrets, shutil, sqlite3, time, uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

BASE = Path(__file__).resolve().parent.parent
DATA, UPLOADS = BASE / "data", BASE / "uploads"
DATA.mkdir(exist_ok=True)
UPLOADS.mkdir(exist_ok=True)
DB = DATA / "cases.db"
MAX_UPLOAD = 50 * 1024 * 1024      # 50 MB per file
SESSION_DAYS = 30

# ---------- database ----------
@contextmanager
def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

with db() as con:
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt BLOB, hash BLOB);
    CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, expires REAL);
    CREATE TABLE IF NOT EXISTS subjects(
      id INTEGER PRIMARY KEY, case_no TEXT DEFAULT '', name TEXT NOT NULL,
      alias TEXT DEFAULT '', status TEXT DEFAULT 'ACTIVE', summary TEXT DEFAULT '',
      created_at REAL DEFAULT (strftime('%s','now')));
    CREATE TABLE IF NOT EXISTS entries(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      at TEXT NOT NULL, location TEXT DEFAULT '', body TEXT DEFAULT '',
      level TEXT DEFAULT 'Routine');
    CREATE TABLE IF NOT EXISTS files(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      entry_id INTEGER REFERENCES entries(id) ON DELETE SET NULL,
      original_name TEXT, stored_name TEXT, mime TEXT, size INTEGER,
      created_at REAL DEFAULT (strftime('%s','now')));
    CREATE INDEX IF NOT EXISTS idx_entries_subject ON entries(subject_id, at);
    CREATE INDEX IF NOT EXISTS idx_files_subject ON files(subject_id);
    """)

# ---------- auth ----------
bearer = HTTPBearer(auto_error=False)

def hash_pw(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)

def require_auth(cred: HTTPAuthorizationCredentials | None = Depends(bearer),
                 token: str | None = None):
    t = cred.credentials if cred else token   # ?token= lets <img src> work in the app
    with db() as con:
        ok = t and con.execute(
            "SELECT 1 FROM sessions WHERE token=? AND expires>?", (t, time.time())).fetchone()
    if not ok:
        raise HTTPException(401, "Not authenticated")
    return t

app = FastAPI(title="Case Files")
public = APIRouter()
private = APIRouter(dependencies=[Depends(require_auth)])

class Login(BaseModel):
    username: str
    password: str

@public.post("/login")
def login(body: Login):
    with db() as con:
        u = con.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        if not u or not hmac.compare_digest(u["hash"], hash_pw(body.password, u["salt"])):
            time.sleep(1)
            raise HTTPException(401, "Bad credentials")
        con.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
        token = secrets.token_urlsafe(32)
        con.execute("INSERT INTO sessions VALUES(?,?)", (token, time.time() + SESSION_DAYS * 86400))
    return {"token": token}

@private.post("/logout")
def logout(t: str = Depends(require_auth)):
    with db() as con:
        con.execute("DELETE FROM sessions WHERE token=?", (t,))
    return {"ok": True}

# ---------- models ----------
Status = Literal["ACTIVE", "WATCH", "CLOSED"]
Level = Literal["Routine", "Notable", "Critical"]

class SubjectIn(BaseModel):
    case_no: str = ""
    name: str
    alias: str = ""
    status: Status = "ACTIVE"
    summary: str = ""

class EntryIn(BaseModel):
    at: str                      # "2026-11-28T21:40"
    location: str = ""
    body: str = ""
    level: Level = "Routine"

def one(con, sql, args=()):
    r = con.execute(sql, args).fetchone()
    if not r:
        raise HTTPException(404, "Not found")
    return r

# ---------- subjects ----------
@private.get("/subjects")
def list_subjects(q: str = "", status: Status | None = None, limit: int = 100, offset: int = 0):
    sql = "SELECT * FROM subjects WHERE (name LIKE ? OR case_no LIKE ? OR alias LIKE ?)"
    args: list = [f"%{q}%"] * 3
    if status:
        sql += " AND status=?"
        args.append(status)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    with db() as con:
        return [dict(r) for r in con.execute(sql, (*args, min(limit, 500), offset))]

@private.post("/subjects", status_code=201)
def add_subject(s: SubjectIn):
    with db() as con:
        cur = con.execute(
            "INSERT INTO subjects(case_no,name,alias,status,summary) VALUES(?,?,?,?,?)",
            (s.case_no, s.name, s.alias, s.status, s.summary))
        return {"id": cur.lastrowid}

@private.get("/subjects/{sid}")
def get_subject(sid: int):
    with db() as con:
        s = dict(one(con, "SELECT * FROM subjects WHERE id=?", (sid,)))
        last = con.execute(
            "SELECT at, location FROM entries WHERE subject_id=? ORDER BY at DESC LIMIT 1",
            (sid,)).fetchone()
        s["last_seen"] = dict(last) if last else None
        s["file_count"] = con.execute("SELECT COUNT(*) FROM files WHERE subject_id=?", (sid,)).fetchone()[0]
    return s

@private.put("/subjects/{sid}")
def update_subject(sid: int, s: SubjectIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        con.execute("UPDATE subjects SET case_no=?,name=?,alias=?,status=?,summary=? WHERE id=?",
                    (s.case_no, s.name, s.alias, s.status, s.summary, sid))
    return {"ok": True}

@private.delete("/subjects/{sid}")
def delete_subject(sid: int):
    with db() as con:
        names = [r[0] for r in con.execute("SELECT stored_name FROM files WHERE subject_id=?", (sid,))]
        con.execute("DELETE FROM subjects WHERE id=?", (sid,))
    for n in names:
        (UPLOADS / n).unlink(missing_ok=True)
    return {"ok": True}

# ---------- timeline entries ----------
@private.get("/subjects/{sid}/entries")
def list_entries(sid: int, limit: int = 200, offset: int = 0):
    with db() as con:
        rows = con.execute("""
            SELECT e.*, (SELECT COUNT(*) FROM files f WHERE f.entry_id=e.id) AS file_count
            FROM entries e WHERE e.subject_id=? ORDER BY e.at DESC LIMIT ? OFFSET ?""",
            (sid, min(limit, 500), offset)).fetchall()
    return [dict(r) for r in rows]

@private.post("/subjects/{sid}/entries", status_code=201)
def add_entry(sid: int, e: EntryIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        cur = con.execute(
            "INSERT INTO entries(subject_id,at,location,body,level) VALUES(?,?,?,?,?)",
            (sid, e.at, e.location, e.body, e.level))
        return {"id": cur.lastrowid}

@private.put("/entries/{eid}")
def update_entry(eid: int, e: EntryIn):
    with db() as con:
        one(con, "SELECT id FROM entries WHERE id=?", (eid,))
        con.execute("UPDATE entries SET at=?,location=?,body=?,level=? WHERE id=?",
                    (e.at, e.location, e.body, e.level, eid))
    return {"ok": True}

@private.delete("/entries/{eid}")
def delete_entry(eid: int):
    with db() as con:
        con.execute("DELETE FROM entries WHERE id=?", (eid,))   # files stay, unlinked
    return {"ok": True}

# ---------- files ----------
@private.post("/subjects/{sid}/files", status_code=201)
def upload(sid: int, file: UploadFile = File(...), entry_id: int | None = None):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        if entry_id is not None:
            one(con, "SELECT id FROM entries WHERE id=? AND subject_id=?", (entry_id, sid))
    suffix = Path(file.filename or "").suffix.lower()[:10]
    stored = uuid.uuid4().hex + suffix
    path, size, too_big = UPLOADS / stored, 0, False
    with open(path, "wb") as out:
        while chunk := file.file.read(1024 * 1024):
            size += len(chunk)
            if size > MAX_UPLOAD:
                too_big = True
                break
            out.write(chunk)
    if too_big:
        path.unlink(missing_ok=True)
        raise HTTPException(413, "File too large (max 50 MB)")
    with db() as con:
        cur = con.execute(
            "INSERT INTO files(subject_id,entry_id,original_name,stored_name,mime,size) VALUES(?,?,?,?,?,?)",
            (sid, entry_id, file.filename, stored, file.content_type or "application/octet-stream", size))
        return {"id": cur.lastrowid, "size": size}

@private.get("/subjects/{sid}/files")
def list_files(sid: int, kind: Literal["image", "audio", "video", "pdf"] | None = None):
    sql = "SELECT id,entry_id,original_name,mime,size,created_at FROM files WHERE subject_id=?"
    args: list = [sid]
    if kind:
        sql += " AND mime LIKE ?"
        args.append("application/pdf" if kind == "pdf" else f"{kind}/%")
    with db() as con:
        return [dict(r) for r in con.execute(sql + " ORDER BY id DESC", args)]

@private.get("/files/{fid}")
def get_file(fid: int):
    with db() as con:
        r = one(con, "SELECT * FROM files WHERE id=?", (fid,))
    p = UPLOADS / r["stored_name"]
    if not p.exists():
        raise HTTPException(404, "File missing on disk")
    return FileResponse(p, media_type=r["mime"], filename=r["original_name"],
                        content_disposition_type="inline")

@private.put("/files/{fid}/entry")
def link_file(fid: int, entry_id: int | None = None):
    with db() as con:
        one(con, "SELECT id FROM files WHERE id=?", (fid,))
        con.execute("UPDATE files SET entry_id=? WHERE id=?", (entry_id, fid))
    return {"ok": True}

@private.delete("/files/{fid}")
def delete_file(fid: int):
    with db() as con:
        r = one(con, "SELECT stored_name FROM files WHERE id=?", (fid,))
        con.execute("DELETE FROM files WHERE id=?", (fid,))
    (UPLOADS / r["stored_name"]).unlink(missing_ok=True)
    return {"ok": True}

# ---------- search ----------
@private.get("/search")
def search(q: str, limit: int = 50):
    like = f"%{q}%"
    with db() as con:
        subj = con.execute(
            "SELECT id,case_no,name,status FROM subjects WHERE name LIKE ? OR alias LIKE ? OR case_no LIKE ? OR summary LIKE ? LIMIT ?",
            (like, like, like, like, limit)).fetchall()
        ents = con.execute("""
            SELECT e.id, e.subject_id, s.name, e.at, e.location, e.body
            FROM entries e JOIN subjects s ON s.id=e.subject_id
            WHERE e.body LIKE ? OR e.location LIKE ? ORDER BY e.at DESC LIMIT ?""",
            (like, like, limit)).fetchall()
    return {"subjects": [dict(r) for r in subj], "entries": [dict(r) for r in ents]}

app.include_router(public)
app.include_router(private)