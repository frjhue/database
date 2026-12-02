import hashlib, hmac, os, re, secrets, shutil, sqlite3, time, uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

BASE = Path(__file__).resolve().parent.parent
DATA, UPLOADS = BASE / "data", BASE / "uploads"
DATA.mkdir(exist_ok=True)
UPLOADS.mkdir(exist_ok=True)
DB = DATA / "cases.db"
UPDATES = BASE / "update"           # put casefiles-<versionCode>.apk files here
UPDATES.mkdir(exist_ok=True)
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
    CREATE TABLE IF NOT EXISTS schedule(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      year INTEGER NOT NULL, day INTEGER NOT NULL, hour INTEGER NOT NULL,
      course TEXT NOT NULL, room TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS grades(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      year INTEGER NOT NULL, course TEXT NOT NULL, value REAL NOT NULL,
      weight INTEGER DEFAULT 1, note TEXT DEFAULT '', date TEXT DEFAULT '');
    CREATE TABLE IF NOT EXISTS finals(
      id INTEGER PRIMARY KEY,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      year INTEGER NOT NULL, course TEXT NOT NULL, final INTEGER NOT NULL, planned INTEGER DEFAULT 5,
      UNIQUE(subject_id, year, course));
    CREATE TABLE IF NOT EXISTS group_photos(
      id INTEGER PRIMARY KEY, caption TEXT DEFAULT '', stored_name TEXT, original_name TEXT,
      mime TEXT, size INTEGER, created_at REAL DEFAULT (strftime('%s','now')));
    CREATE TABLE IF NOT EXISTS group_people(
      photo_id INTEGER NOT NULL REFERENCES group_photos(id) ON DELETE CASCADE,
      subject_id INTEGER NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
      PRIMARY KEY(photo_id, subject_id));
    CREATE INDEX IF NOT EXISTS idx_sched_subject ON schedule(subject_id, year);
    CREATE INDEX IF NOT EXISTS idx_grades_subject ON grades(subject_id, year);
    CREATE INDEX IF NOT EXISTS idx_entries_subject ON entries(subject_id, at);
    CREATE INDEX IF NOT EXISTS idx_files_subject ON files(subject_id);
    CREATE INDEX IF NOT EXISTS idx_facts_subject ON facts(subject_id);
    """)
    for col, ddl in [("avatar_id", "INTEGER"), ("school_year", "INTEGER DEFAULT 1"),
                     ("class_name", "TEXT DEFAULT ''")]:
        if col not in [r[1] for r in con.execute("PRAGMA table_info(subjects)")]:
            con.execute(f"ALTER TABLE subjects ADD COLUMN {col} {ddl}")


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


def latest_apk():
    best = None
    for p in UPDATES.glob("casefiles-*.apk"):
        mt = re.fullmatch(r"casefiles-(\d+)\.apk", p.name)
        if mt and (best is None or int(mt.group(1)) > best[0]):
            best = (int(mt.group(1)), p)
    return best


@public.get("/update/info")
def update_info():
    b = latest_apk()
    return {"versionCode": b[0], "size": b[1].stat().st_size} if b else {"versionCode": 0, "size": 0}


@public.get("/update/apk")
def update_apk():
    b = latest_apk()
    if not b:
        raise HTTPException(404, "Žádná aktualizace")
    return FileResponse(b[1], media_type="application/vnd.android.package-archive", filename="casefiles.apk")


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
    school_year: int = 1
    class_name: str = ""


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
            "INSERT INTO subjects(case_no,name,alias,status,summary,school_year,class_name) VALUES(?,?,?,?,?,?,?)",
            (s.case_no, s.name, s.alias, s.status, s.summary, s.school_year, s.class_name))
        return {"id": cur.lastrowid}


@private.get("/subjects/{sid}")
def get_subject(sid: int):
    with db() as con:
        s = dict(one(con, "SELECT * FROM subjects WHERE id=?", (sid,)))
        last = con.execute(
            "SELECT at, location FROM entries WHERE subject_id=? ORDER BY at DESC LIMIT 1",
            (sid,)).fetchone()
        s["last_seen"] = dict(last) if last else None
        s["file_count"] = con.execute("SELECT COUNT(*) FROM files WHERE subject_id=? AND id IS NOT (SELECT avatar_id FROM subjects WHERE id=?)", (sid, sid)).fetchone()[0]
    return s


@private.put("/subjects/{sid}")
def update_subject(sid: int, s: SubjectIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        con.execute("UPDATE subjects SET case_no=?,name=?,alias=?,status=?,summary=?,school_year=?,class_name=? WHERE id=?",
                    (s.case_no, s.name, s.alias, s.status, s.summary, s.school_year, s.class_name, sid))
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
    sql = ("SELECT id,entry_id,original_name,mime,size,created_at FROM files "
           "WHERE subject_id=? AND id IS NOT (SELECT avatar_id FROM subjects WHERE id=?)")
    args: list = [sid, sid]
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
        con.execute("UPDATE subjects SET avatar_id=NULL WHERE avatar_id=?", (fid,))
        con.execute("DELETE FROM files WHERE id=?", (fid,))
    (UPLOADS / r["stored_name"]).unlink(missing_ok=True)
    return {"ok": True}



# ---------- upload helper ----------
def save_upload(file: UploadFile) -> tuple[str, int]:
    stored = uuid.uuid4().hex + Path(file.filename or "").suffix.lower()[:10]
    path, size = UPLOADS / stored, 0
    try:
        with open(path, "wb") as out:
            while chunk := file.file.read(1024 * 1024):
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(413, "File too large (max 50 MB)")
                out.write(chunk)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    return stored, size


# ---------- profile picture ----------
@private.post("/subjects/{sid}/avatar", status_code=201)
def set_avatar(sid: int, file: UploadFile = File(...)):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
    stored, size = save_upload(file)
    old_name = None
    with db() as con:
        old = con.execute("SELECT avatar_id FROM subjects WHERE id=?", (sid,)).fetchone()[0]
        cur = con.execute(
            "INSERT INTO files(subject_id,entry_id,original_name,stored_name,mime,size) VALUES(?,?,?,?,?,?)",
            (sid, None, file.filename or "avatar", stored, file.content_type or "image/jpeg", size))
        con.execute("UPDATE subjects SET avatar_id=? WHERE id=?", (cur.lastrowid, sid))
        if old:
            r = con.execute("SELECT stored_name FROM files WHERE id=?", (old,)).fetchone()
            old_name = r[0] if r else None
            con.execute("DELETE FROM files WHERE id=?", (old,))
    if old_name:
        (UPLOADS / old_name).unlink(missing_ok=True)
    return {"id": cur.lastrowid}


# ---------- group photos ----------
def photo_list(con, where="", args=()):
    out = []
    for r in con.execute(f"SELECT * FROM group_photos {where} ORDER BY id DESC", args).fetchall():
        ppl = con.execute(
            "SELECT s.id, s.name FROM group_people g JOIN subjects s ON s.id=g.subject_id "
            "WHERE g.photo_id=? ORDER BY s.name", (r["id"],)).fetchall()
        out.append({"id": r["id"], "caption": r["caption"], "mime": r["mime"],
                    "people": [dict(p) for p in ppl]})
    return out


@private.post("/group-photos", status_code=201)
def add_group_photo(file: UploadFile = File(...), caption: str = Form(""), people: str = Form("")):
    ids = {int(x) for x in people.split(",") if x.strip().isdigit()}
    stored, size = save_upload(file)
    with db() as con:
        cur = con.execute(
            "INSERT INTO group_photos(caption,stored_name,original_name,mime,size) VALUES(?,?,?,?,?)",
            (caption, stored, file.filename, file.content_type or "image/jpeg", size))
        for sid in ids:
            if con.execute("SELECT 1 FROM subjects WHERE id=?", (sid,)).fetchone():
                con.execute("INSERT OR IGNORE INTO group_people VALUES(?,?)", (cur.lastrowid, sid))
        return {"id": cur.lastrowid}


@private.get("/group-photos")
def list_group_photos():
    with db() as con:
        return photo_list(con)


@private.get("/subjects/{sid}/group-photos")
def subject_group_photos(sid: int):
    with db() as con:
        return photo_list(con, "WHERE id IN (SELECT photo_id FROM group_people WHERE subject_id=?)", (sid,))


@private.get("/gphotos/{pid}")
def get_group_photo(pid: int):
    with db() as con:
        r = one(con, "SELECT * FROM group_photos WHERE id=?", (pid,))
    p = UPLOADS / r["stored_name"]
    if not p.exists():
        raise HTTPException(404, "File missing on disk")
    return FileResponse(p, media_type=r["mime"], filename=r["original_name"],
                        content_disposition_type="inline")


@private.delete("/group-photos/{pid}")
def delete_group_photo(pid: int):
    with db() as con:
        r = one(con, "SELECT stored_name FROM group_photos WHERE id=?", (pid,))
        con.execute("DELETE FROM group_photos WHERE id=?", (pid,))
    (UPLOADS / r["stored_name"]).unlink(missing_ok=True)
    return {"ok": True}


# ---------- school schedule (per ročník) ----------
class SlotIn(BaseModel):
    year: int = Field(ge=1, le=9)
    day: int = Field(ge=1, le=5)          # 1 = Po ... 5 = Pá
    hour: int = Field(ge=0, le=12)
    course: str = ""                      # empty = clear the slot
    room: str = ""


@private.get("/subjects/{sid}/schedule")
def get_schedule(sid: int, year: int):
    with db() as con:
        return [dict(r) for r in con.execute(
            "SELECT * FROM schedule WHERE subject_id=? AND year=? ORDER BY day, hour", (sid, year))]


@private.post("/subjects/{sid}/schedule")
def set_slot(sid: int, s: SlotIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        con.execute("DELETE FROM schedule WHERE subject_id=? AND year=? AND day=? AND hour=?",
                    (sid, s.year, s.day, s.hour))
        if s.course.strip():
            con.execute("INSERT INTO schedule(subject_id,year,day,hour,course,room) VALUES(?,?,?,?,?,?)",
                        (sid, s.year, s.day, s.hour, s.course.strip(), s.room.strip()))
    return {"ok": True}


# ---------- grades (Bakaláři style) ----------
class GradeIn(BaseModel):
    year: int = Field(ge=1, le=9)
    course: str
    value: float = Field(ge=1, le=5)      # 2- is sent as 2.5
    weight: int = Field(default=1, ge=1, le=10)
    note: str = ""
    date: str = ""


class FinalIn(BaseModel):
    year: int = Field(ge=1, le=9)
    course: str
    final: int = Field(ge=1, le=5)
    planned: int = Field(default=5, ge=1, le=12)   # how many marks the course has in total


def wavg(items):
    w = sum(x[1] for x in items)
    return sum(v * wt for v, wt in items) / w if w else None


def grade_of(avg: float) -> int:
    return 1 if avg < 1.5 else 2 if avg < 2.5 else 3 if avg < 3.5 else 4 if avg < 4.5 else 5


def predict_marks(final: int, known: list, planned: int):
    """Guess the missing marks so the weighted average lands on the known final grade."""
    m = max(planned - len(known), 0)
    if m == 0:
        return []
    kw = [w for _, w in known]
    wu = max(round(sum(kw) / len(kw)), 1) if kw else 1       # weight of a typical mark
    k_sum = sum(v * w for v, w in known)
    total_w = sum(kw) + m * wu
    a = (final * total_w - k_sum) / (m * wu)                  # value the missing marks need on average
    a = min(max(a, 1.0), 5.0)
    lo = int(a)
    hi = min(lo + 1, 5)
    n_hi = round((a - lo) * m)
    vals = [hi] * n_hi + [lo] * (m - n_hi)
    for _ in range(m // 3):                                   # natural spread, same sum
        for v in sorted(set(vals)):
            if 2 <= v <= 4 and vals.count(v) >= 2:
                vals.remove(v); vals.remove(v)
                vals += [v - 1, v + 1]
                break
    return [{"value": v, "weight": wu} for v in sorted(vals)]


@private.post("/subjects/{sid}/grades", status_code=201)
def add_grade(sid: int, g: GradeIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        cur = con.execute(
            "INSERT INTO grades(subject_id,year,course,value,weight,note,date) VALUES(?,?,?,?,?,?,?)",
            (sid, g.year, g.course.strip(), g.value, g.weight, g.note, g.date))
        return {"id": cur.lastrowid}


@private.delete("/grades/{gid}")
def delete_grade(gid: int):
    with db() as con:
        con.execute("DELETE FROM grades WHERE id=?", (gid,))
    return {"ok": True}


@private.post("/subjects/{sid}/finals")
def set_final(sid: int, f: FinalIn):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        con.execute(
            "INSERT INTO finals(subject_id,year,course,final,planned) VALUES(?,?,?,?,?) "
            "ON CONFLICT(subject_id,year,course) DO UPDATE SET final=excluded.final, planned=excluded.planned",
            (sid, f.year, f.course.strip(), f.final, f.planned))
    return {"ok": True}


@private.delete("/subjects/{sid}/finals")
def delete_final(sid: int, year: int, course: str):
    with db() as con:
        con.execute("DELETE FROM finals WHERE subject_id=? AND year=? AND course=?", (sid, year, course))
    return {"ok": True}


@private.get("/subjects/{sid}/grades")
def get_grades(sid: int, year: int):
    with db() as con:
        one(con, "SELECT id FROM subjects WHERE id=?", (sid,))
        marks = [dict(r) for r in con.execute(
            "SELECT id,course,value,weight,note,date FROM grades WHERE subject_id=? AND year=? ORDER BY id", (sid, year))]
        finals = {r["course"]: dict(r) for r in con.execute(
            "SELECT course,final,planned FROM finals WHERE subject_id=? AND year=?", (sid, year))}
        sched = {r[0] for r in con.execute(
            "SELECT DISTINCT course FROM schedule WHERE subject_id=? AND year=?", (sid, year))}
    names = sorted({m["course"] for m in marks} | set(finals) | sched, key=str.lower)
    courses, level = [], {}
    for name in names:
        ms = [m for m in marks if m["course"] == name]
        pairs = [(m["value"], m["weight"]) for m in ms]
        avg = wavg(pairs)
        fin = finals.get(name)
        predicted, pavg, mismatch = [], None, False
        if fin:
            predicted = predict_marks(fin["final"], pairs, fin["planned"])
            pavg = wavg(pairs + [(p["value"], p["weight"]) for p in predicted])
            mismatch = pavg is not None and grade_of(pavg) != fin["final"]
        level[name] = fin["final"] if fin else avg
        courses.append({
            "course": name, "marks": ms,
            "average": round(avg, 2) if avg is not None else None,
            "final": fin["final"] if fin else None, "planned": fin["planned"] if fin else None,
            "predicted": predicted, "predicted_average": round(pavg, 2) if pavg is not None else None,
            "mismatch": mismatch, "estimate": None,
            "grade": fin["final"] if fin else (grade_of(avg) if avg is not None else None)})
    known = [v for v in level.values() if v is not None]
    for c in courses:                                     # nothing entered: estimate from the other subjects
        if level[c["course"]] is None and known:
            mean = sum(known) / len(known)
            est = (len(known) * mean + 2 * 2.5) / (len(known) + 2)
            c["estimate"] = {"value": round(est, 1), "grade": grade_of(est)}
    overall = round(sum(known) / len(known), 2) if known else None
    return {"year": year, "courses": courses, "overall": overall}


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