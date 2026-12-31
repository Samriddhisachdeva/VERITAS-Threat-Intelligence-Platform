
"""Local prototype authentication. Not a production identity service."""
import os, sqlite3, hashlib, secrets, time
from pathlib import Path
from fastapi import APIRouter, HTTPException, Request, Response, Depends
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])
DB = Path(os.getenv("VERITAS_AUTH_DB", "data/auth.db"))
COOKIE = "veritas_session"
TTL = 60 * 60 * 8

def db():
    DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB, timeout=10)
    con.execute("PRAGMA foreign_keys=ON")
    con.executescript("""
      CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        password TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        expires INTEGER NOT NULL);
    """)
    return con

def digest(token): return hashlib.sha256(token.encode()).hexdigest()
def fail(): raise HTTPException(401, "Invalid email or password.")
def hash_password(p, salt=None):
    salt = salt or secrets.token_hex(16)
    value = hashlib.scrypt(p.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1)
    return salt + ":" + value.hex()

class Credentials(BaseModel):
    email: str = Field(min_length=3,max_length=254)
    password: str = Field(min_length=10,max_length=128)
    name: str = Field(default="",max_length=100)

def normalize(email):
    email = email.strip().lower()
    if email.count("@") != 1 or not all(email.split("@")) or any(c.isspace() for c in email):
        raise HTTPException(422,"Enter a valid email address.")
    return email

def issue(con, user_id, response):
    token = secrets.token_urlsafe(32)
    con.execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
    con.execute("INSERT INTO sessions VALUES(?,?,?)",(digest(token),user_id,int(time.time())+TTL))
    response.set_cookie(COOKIE,token,max_age=TTL,httponly=True,
                        secure=os.getenv("VERITAS_SECURE_COOKIE","false").lower()=="true",
                        samesite=os.getenv("VERITAS_COOKIE_SAMESITE", "strict"),path="/")

def current(request: Request):
    token=request.cookies.get(COOKIE)
    if not token: fail()
    with db() as con:
        row=con.execute("""SELECT users.id, users.email, users.name FROM users
          JOIN sessions ON sessions.user_id=users.id
          WHERE sessions.token=? AND sessions.expires>?""",
          (digest(token),int(time.time()))).fetchone()
    if not row: fail()
    return {"id":row[0],"email":row[1],"name":row[2]}

@router.post("/register")
def register(body: Credentials,response: Response):
    email=normalize(body.email)
    if not body.name.strip(): raise HTTPException(422,"Enter your name.")
    with db() as con:
        if con.execute("SELECT 1 FROM users WHERE email=?",(email,)).fetchone():
            raise HTTPException(409,"An account with this email already exists.")
        uid=con.execute("INSERT INTO users(email,name,password) VALUES(?,?,?)",
            (email,body.name.strip(),hash_password(body.password))).lastrowid
        issue(con,uid,response)
    return {"id":uid,"email":email,"name":body.name.strip()}

@router.post("/login")
def login(body: Credentials,response: Response):
    email=normalize(body.email)
    with db() as con:
        row=con.execute("SELECT id,name,password FROM users WHERE email=?",(email,)).fetchone()
        if not row: fail()
        candidate=hash_password(body.password,row[2].split(":")[0])
        if not secrets.compare_digest(candidate,row[2]): fail()
        issue(con,row[0],response)
    return {"id":row[0],"email":email,"name":row[1]}

@router.get("/me")
def me(user=Depends(current)): return user

@router.post("/logout")
def logout(request: Request,response: Response):
    token=request.cookies.get(COOKIE)
    if token:
        with db() as con: con.execute("DELETE FROM sessions WHERE token=?",(digest(token),))
    response.delete_cookie(COOKIE,path="/")
    return {"ok":True}
