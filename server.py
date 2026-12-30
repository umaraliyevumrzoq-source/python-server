from __future__ import annotations
import hashlib, hmac, json, os, re, secrets, sqlite3, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from fastapi import FastAPI, Depends, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

BASE_DIR=Path(__file__).resolve().parent
DB_FILE=Path(os.getenv("DATABASE_PATH",str(BASE_DIR/"nexus.db")))
INDEX_FILE=BASE_DIR/"index.html"
APP_VERSION="2.0.0"
ROUNDS=310_000
SESSION_DAYS=14
ADMIN_TOKEN=os.getenv("ADMIN_TOKEN","")
_attempts:dict[str,list[float]]={}
app=FastAPI(title="BEHRUZ NEXUS API",description="Account, notes and utility API.",version=APP_VERSION)
origins=[x.strip() for x in os.getenv("CORS_ORIGINS","").split(",") if x.strip()]
if origins:
    app.add_middleware(CORSMiddleware,allow_origins=origins,allow_credentials=True,allow_methods=["GET","POST","PATCH","DELETE","OPTIONS"],allow_headers=["Authorization","Content-Type","X-Admin-Token"])

class Credentials(BaseModel):
    login:str=Field(min_length=3,max_length=32)
    parol:str=Field(min_length=8,max_length=128)
class NoteInput(BaseModel):
    title:str=Field(min_length=1,max_length=100)
    content:str=Field(default="",max_length=5000)

def now()->str:return datetime.now(timezone.utc).isoformat()
def connect()->sqlite3.Connection:
    DB_FILE.parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(DB_FILE,timeout=10);db.row_factory=sqlite3.Row;db.execute("PRAGMA foreign_keys=ON");return db
def hash_password(password:str,salt:str|None=None)->tuple[str,str]:
    salt=salt or secrets.token_hex(16)
    return hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),ROUNDS).hex(),salt
def init_db()->None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,login TEXT NOT NULL UNIQUE COLLATE NOCASE,password_hash TEXT NOT NULL,salt TEXT NOT NULL,created_at TEXT NOT NULL,last_login TEXT);
        CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires_at TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,title TEXT NOT NULL,content TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL,updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,event TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
        CREATE INDEX IF NOT EXISTS idx_activity_user ON activity(user_id);
        """)
        legacy=BASE_DIR/"data.json"
        if legacy.exists() and not db.execute("SELECT 1 FROM users LIMIT 1").fetchone():
            try:
                old=json.loads(legacy.read_text(encoding="utf-8"))
                for login,item in old.get("users",{}).items():
                    if isinstance(item,dict) and item.get("parol") and item.get("salt"):
                        db.execute("INSERT OR IGNORE INTO users(login,password_hash,salt,created_at) VALUES(?,?,?,?)",(login,item["parol"],item["salt"],now()))
            except (OSError,ValueError,TypeError):pass
@app.on_event("startup")
def startup()->None:init_db()
def event(user_id:int|None,name:str)->None:
    with connect() as db:db.execute("INSERT INTO activity(user_id,event,created_at) VALUES(?,?,?)",(user_id,name,now()))
def limit(request:Request)->None:
    key=request.client.host if request.client else "unknown";stamp=time.monotonic()
    recent=[x for x in _attempts.get(key,[]) if stamp-x<60]
    if len(recent)>=12:raise HTTPException(429,"Juda ko‘p urinish. Keyinroq qayta urinib ko‘ring.")
    recent.append(stamp);_attempts[key]=recent
def new_session(user_id:int)->str:
    token=secrets.token_urlsafe(40);digest=hashlib.sha256(token.encode()).hexdigest()
    with connect() as db:
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,?,?)",(digest,user_id,(datetime.now(timezone.utc)+timedelta(days=SESSION_DAYS)).isoformat(),now()))
        db.execute("DELETE FROM sessions WHERE expires_at<?",(now(),))
    return token
def current_user(authorization:str|None=Header(default=None))->dict[str,Any]:
    if not authorization or not authorization.startswith("Bearer "):raise HTTPException(401,"Avval akkauntingizga kiring.")
    token=authorization[7:].strip();digest=hashlib.sha256(token.encode()).hexdigest()
    with connect() as db:
        row=db.execute("SELECT u.id,u.login,u.created_at,u.last_login,s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?",(digest,)).fetchone()
        if not row or row["expires_at"]<now():
            db.execute("DELETE FROM sessions WHERE token_hash=?",(digest,));raise HTTPException(401,"Sessiya tugagan. Qayta kiring.")
        return dict(row)
def admin_required(x_admin_token:str|None=Header(default=None))->None:
    if not ADMIN_TOKEN:raise HTTPException(503,"Admin API o‘chirilgan. ADMIN_TOKEN sozlang.")
    if not x_admin_token or not hmac.compare_digest(x_admin_token,ADMIN_TOKEN):raise HTTPException(403,"Admin ruxsati talab qilinadi.")

@app.get("/ping")
@app.get("/api/health")
def health()->dict[str,Any]:
    with connect() as db:db.execute("SELECT 1");count=db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    return {"ok":True,"natija":"Server ishlayapti!","service":"BEHRUZ NEXUS","version":APP_VERSION,"users":count,"time":now()}
@app.get("/api/meta")
def meta()->dict[str,Any]:return {"name":"BEHRUZ NEXUS","version":APP_VERSION,"features":["accounts","sessions","personal-notes","admin-statistics","utilities"],"docs":"/docs"}
@app.post("/register",status_code=201)
@app.post("/api/auth/register",status_code=201)
def register(data:Credentials,request:Request)->dict[str,Any]:
    limit(request);login=data.login.strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,32}",login):raise HTTPException(422,"Login 3–32 belgidan iborat bo‘lsin (harf, raqam, . _ -).")
    digest,salt=hash_password(data.parol)
    try:
        with connect() as db:uid=db.execute("INSERT INTO users(login,password_hash,salt,created_at) VALUES(?,?,?,?)",(login,digest,salt,now())).lastrowid
    except sqlite3.IntegrityError:raise HTTPException(409,"Bu login band. Boshqa login tanlang.")
    token=new_session(uid);event(uid,"account.registered")
    return {"natija":"Ro‘yxatdan o‘tdingiz!","token":token,"token_type":"bearer","user":{"id":uid,"login":login}}
@app.post("/login")
@app.post("/api/auth/login")
def login(data:Credentials,request:Request)->dict[str,Any]:
    limit(request)
    with connect() as db:row=db.execute("SELECT * FROM users WHERE login=? COLLATE NOCASE",(data.login.strip(),)).fetchone()
    if not row:raise HTTPException(401,"Login yoki parol noto‘g‘ri.")
    digest,_=hash_password(data.parol,row["salt"])
    if not hmac.compare_digest(digest,row["password_hash"]):raise HTTPException(401,"Login yoki parol noto‘g‘ri.")
    with connect() as db:db.execute("UPDATE users SET last_login=? WHERE id=?",(now(),row["id"]))
    token=new_session(row["id"]);event(row["id"],"account.login")
    return {"natija":"Akauntga kirdingiz!","token":token,"token_type":"bearer","user":{"id":row["id"],"login":row["login"]}}
@app.get("/api/auth/me")
def me(user:dict[str,Any]=Depends(current_user))->dict[str,Any]:return {"user":{k:user[k] for k in ("id","login","created_at","last_login")}}
@app.post("/api/auth/logout")
def logout(user:dict[str,Any]=Depends(current_user),authorization:str|None=Header(default=None))->dict[str,str]:
    digest=hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
    with connect() as db:db.execute("DELETE FROM sessions WHERE token_hash=?",(digest,))
    event(user["id"],"account.logout");return {"natija":"Tizimdan chiqdingiz."}
@app.get("/users")
@app.get("/api/admin/users")
def users(_:None=Depends(admin_required))->dict[str,Any]:
    with connect() as db:rows=db.execute("SELECT id,login,created_at,last_login FROM users ORDER BY id DESC").fetchall()
    return {"users":[dict(x) for x in rows],"total":len(rows)}
@app.get("/api/admin/stats")
def stats(_:None=Depends(admin_required))->dict[str,Any]:
    with connect() as db:
        total=db.execute("SELECT COUNT(*) FROM users").fetchone()[0];active=db.execute("SELECT COUNT(*) FROM sessions WHERE expires_at>=?",(now(),)).fetchone()[0];notes=db.execute("SELECT COUNT(*) FROM notes").fetchone()[0];recent=db.execute("SELECT event,created_at FROM activity ORDER BY id DESC LIMIT 12").fetchall()
    return {"users":total,"active_sessions":active,"notes":notes,"recent_activity":[dict(x) for x in recent]}
@app.get("/api/notes")
def list_notes(user:dict[str,Any]=Depends(current_user))->dict[str,Any]:
    with connect() as db:rows=db.execute("SELECT id,title,content,created_at,updated_at FROM notes WHERE user_id=? ORDER BY updated_at DESC",(user["id"],)).fetchall()
    return {"notes":[dict(x) for x in rows]}
@app.post("/api/notes",status_code=201)
def create_note(data:NoteInput,user:dict[str,Any]=Depends(current_user))->dict[str,Any]:
    stamp=now()
    with connect() as db:uid=db.execute("INSERT INTO notes(user_id,title,content,created_at,updated_at) VALUES(?,?,?,?,?)",(user["id"],data.title.strip(),data.content,stamp,stamp)).lastrowid
    event(user["id"],"note.created");return {"note":{"id":uid,"title":data.title.strip(),"content":data.content,"created_at":stamp,"updated_at":stamp}}
@app.patch("/api/notes/{note_id}")
def update_note(note_id:int,data:NoteInput,user:dict[str,Any]=Depends(current_user))->dict[str,Any]:
    with connect() as db:
        cur=db.execute("UPDATE notes SET title=?,content=?,updated_at=? WHERE id=? AND user_id=?",(data.title.strip(),data.content,now(),note_id,user["id"]))
        if not cur.rowcount:raise HTTPException(404,"Eslatma topilmadi.")
        row=db.execute("SELECT id,title,content,created_at,updated_at FROM notes WHERE id=?",(note_id,)).fetchone()
    return {"note":dict(row)}
@app.delete("/api/notes/{note_id}")
def delete_note(note_id:int,user:dict[str,Any]=Depends(current_user))->dict[str,str]:
    with connect() as db:
        cur=db.execute("DELETE FROM notes WHERE id=? AND user_id=?",(note_id,user["id"]))
        if not cur.rowcount:raise HTTPException(404,"Eslatma topilmadi.")
    event(user["id"],"note.deleted");return {"natija":"Eslatma o‘chirildi."}
@app.post("/api/tools/slugify")
def slugify(data:dict[str,str])->dict[str,str]:return {"slug":re.sub(r"[^a-z0-9]+","-",data.get("text","")[:500].lower().strip()).strip("-")}
@app.post("/api/tools/password-strength")
def password_strength(data:dict[str,str])->dict[str,Any]:
    value=data.get("password","")[:128]
    checks=[len(value)>=12,bool(re.search(r"[a-z]",value)),bool(re.search(r"[A-Z]",value)),bool(re.search(r"\d",value)),bool(re.search(r"[^A-Za-z0-9]",value))]
    labels=["Juda zaif","Zaif","O‘rtacha","Yaxshi","Kuchli","Juda kuchli"]
    tips=[hint for ok,hint in zip(checks,["Kamida 12 ta belgi ishlating.","Kichik harf qo‘shing.","Katta harf qo‘shing.","Raqam qo‘shing.","Maxsus belgi qo‘shing."]) if not ok]
    return {"score":sum(checks),"label":labels[sum(checks)],"suggestions":tips}
@app.get("/api/activity")
def activity(user:dict[str,Any]=Depends(current_user))->dict[str,Any]:
    with connect() as db:rows=db.execute("SELECT event,created_at FROM activity WHERE user_id=? ORDER BY id DESC LIMIT 20",(user["id"],)).fetchall()
    return {"activity":[dict(x) for x in rows]}
@app.get("/")
def home()->FileResponse:
    if not INDEX_FILE.exists():raise HTTPException(404,"index.html fayli topilmadi.")
    return FileResponse(INDEX_FILE)
@app.get("/{path:path}")
def fallback(path:str)->FileResponse:
    if path.startswith(("api/","docs","openapi.json","redoc")):raise HTTPException(404,"API manzili topilmadi.")
    if not INDEX_FILE.exists():raise HTTPException(404,"index.html fayli topilmadi.")
    return FileResponse(INDEX_FILE)
