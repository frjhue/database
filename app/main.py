import hashlib, hmac, os, re, secrets, shutil, sqlite3, time, uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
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
    CREATE TABLE IF NOT EXISTS facts(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      category TEXT DEFAULT 'other', label TEXT DEFAULT '', value TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS keywords(
      id INTEGER PRIMARY KEY, term TEXT NOT NULL UNIQUE COLLATE NOCASE);
    CREATE INDEX IF NOT EXISTS idx_entries_subject ON entries(subject_id, at);
    CREATE INDEX IF NOT EXISTS idx_files_subject ON files(subject_id);
    CREATE INDEX IF NOT EXISTS idx_facts_subject ON facts(subject_id);
    """)


# ---------- auth ----------
bearer = HTTPBearer(auto_error=False)


def hash_pw(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def require_auth(cred: HTTPAuthorizationCredentials | None = Depends(bearer),
                 token: str | None = None):
    t = cred.credentials if cred else token   # ?token= lets images load in the app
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


@public.get("/", include_in_schema=False)
def root():
    return RedirectResponse("/app/")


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
Status = Literal["ACTIVE", "WATCH", "CLOSED"]          # kept for old data, no longer used by the app
Level = Literal["Routine", "Notable", "Critical"]
Category = Literal["social", "hobby", "contact", "address", "work", "relation", "other"]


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


class FactIn(BaseModel):
    category: Category = "other"
    label: str = ""
    value: str


class KwIn(BaseModel):
    term: str


def one(con, sql, args=()):
    r = con.execute(sql, args).fetchone()
    if not r:
        raise HTTPException(404, "Not found")
    return r


# ---------- subjects ----------
@private.get("/subjects")
def list_subjects(q: str = "", status: Status | None = None, limit: int = 100, offset: int = 0):
    sql = ("SELECT * FROM subjects WHERE (name LIKE ? OR case_no LIKE ? OR alias LIKE ? "
           "OR id IN (SELECT subject_id FROM facts WHERE value LIKE ?))")
    args: list = [f"%{q}%"] * 4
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


# ---------- facts (instagram, hobbies, ...) ----------
@private.get("/subjects/{sid}/facts")
def list_facts(sid: int):
    with db() as con:
        return [dict(r) for r in con.execute(
            "SELECT * FROM facts WHERE subject_id=? ORDER BY category, id", (sid,))]


@private.post("/subjects/{sid}/facts", status_code=201)
def add_fact(sid: int, f: FactIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        cur = con.execute("INSERT INTO facts(subject_id,category,label,value) VALUES(?,?,?,?)",
                          (sid, f.category, f.label, f.value))
        return {"id": cur.lastrowid}


@private.delete("/facts/{fid}")
def delete_fact(fid: int):
    with db() as con:
        con.execute("DELETE FROM facts WHERE id=?", (fid,))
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
            "SELECT id,case_no,name FROM subjects WHERE name LIKE ? OR alias LIKE ? OR case_no LIKE ? "
            "OR summary LIKE ? OR id IN (SELECT subject_id FROM facts WHERE value LIKE ?) LIMIT ?",
            (like, like, like, like, like, limit)).fetchall()
        ents = con.execute("""
            SELECT e.id, e.subject_id, s.name, e.at, e.location, e.body
            FROM entries e JOIN subjects s ON s.id=e.subject_id
            WHERE e.body LIKE ? OR e.location LIKE ? ORDER BY e.at DESC LIMIT ?""",
            (like, like, limit)).fetchall()
    return {"subjects": [dict(r) for r in subj], "entries": [dict(r) for r in ents]}


# ---------- keywords + graph ----------
@private.get("/keywords")
def list_keywords():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT id,term FROM keywords ORDER BY term")]


@private.post("/keywords", status_code=201)
def add_keyword(k: KwIn):
    term = k.term.strip()
    if not term:
        raise HTTPException(400, "Prázdný pojem")
    with db() as con:
        try:
            cur = con.execute("INSERT INTO keywords(term) VALUES(?)", (term,))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Pojem už existuje")
        return {"id": cur.lastrowid}


@private.delete("/keywords/{kid}")
def delete_keyword(kid: int):
    with db() as con:
        con.execute("DELETE FROM keywords WHERE id=?", (kid,))
    return {"ok": True}


def has(term: str, text: str) -> bool:
    """Whole-word, case-insensitive match (text is already lowercase)."""
    return re.search(r"(?<!\w)" + re.escape(term) + r"(?!\w)", text) is not None


@private.get("/graph")
def graph():
    with db() as con:
        subs = [dict(r) for r in con.execute("SELECT id,name,alias,summary FROM subjects")]
        facts = con.execute("SELECT subject_id,label,value FROM facts").fetchall()
        ents = con.execute("SELECT subject_id,location,body FROM entries").fetchall()
        kws = [dict(r) for r in con.execute("SELECT id,term FROM keywords")]
    parts = {s["id"]: [s["name"], s["alias"], s["summary"]] for s in subs}
    for f in facts:
        parts[f["subject_id"]] += [f["label"], f["value"]]
    for e in ents:
        parts[e["subject_id"]] += [e["location"], e["body"]]
    blob = {i: "\n".join(p or "" for p in ps).lower() for i, ps in parts.items()}

    nodes = [{"id": f"s{s['id']}", "type": "subject", "label": s["name"], "ref": s["id"]} for s in subs]
    edges = []
    for k in kws:                                   # keyword links
        t = k["term"].strip().lower()
        hits = [i for i, b in blob.items() if has(t, b)] if t else []
        if hits:
            nodes.append({"id": f"k{k['id']}", "type": "keyword", "label": k["term"]})
            edges += [{"a": f"s{i}", "b": f"k{k['id']}"} for i in hits]
    seen = set()                                    # one file mentions another person
    for b in subs:
        for nm in {b["name"].strip().lower(), (b["alias"] or "").strip().lower()}:
            if len(nm) < 3:
                continue
            for a in subs:
                if a["id"] != b["id"] and (a["id"], b["id"]) not in seen and has(nm, blob[a["id"]]):
                    seen.add((a["id"], b["id"]))
                    edges.append({"a": f"s{a['id']}", "b": f"s{b['id']}"})
    return {"nodes": nodes, "edges": edges}


app.include_router(public)
app.include_router(private)
if (BASE / "static").is_dir():          # optional web version of the app
    app.mount("/app", StaticFiles(directory=BASE / "static", html=True), name="app")