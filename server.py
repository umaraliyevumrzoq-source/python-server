from fastapi import FastAPI
from pydantic import BaseModel
from fastapi.middleware.cors import CORSMiddleware
import hashlib
import secrets
import json
from pathlib import Path

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_headers=["*"],
    allow_methods=["*"]
)

DATA_FILE = Path("data.json")

class Kirish_turi(BaseModel):
    login: str
    parol: str

def parolni_hashla(parol: str, salt: str | None = None):
    salt = salt or secrets.token_hex(16)
    hash_parol = hashlib.pbkdf2_hmac(
        "sha256",
        parol.encode(),
        salt.encode(),
        100_000
    ).hex()
    return hash_parol, salt

def malumotlarni_oqish():
    if not DATA_FILE.exists():
        DATA_FILE.write_text(
            json.dumps({"users": {}}, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )
    return json.loads(DATA_FILE.read_text(encoding="utf-8"))

def malumotlarni_saqlash(malumotlar):
    DATA_FILE.write_text(
        json.dumps(malumotlar, ensure_ascii=False, indent=2),
        encoding="utf-8"
    )

@app.get("/ping")
def ping():
    return {"natija": "server ishlayapti! port: {PORT}"}

@app.post("/login")
def login(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()
    malumotlar = malumotlarni_oqish()
    users = malumotlar["users"]

    if login_nomi not in users:
        return {"natija": "Bunday foydalanuvchi mavjud emas"}

    saqlangan_hash = users[login_nomi]["parol"]
    saqlangan_salt = users[login_nomi]["salt"]
    kiritilgan_hash, _ = parolni_hashla(malumot.parol, saqlangan_salt)

    if not secrets.compare_digest(kiritilgan_hash, saqlangan_hash):
        return {"natija": "Login yoki parol noto'g'ri."}

    return {"natija": "Akauntga kirdingiz!"}

@app.post("/register")
def register(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()
    parol = malumot.parol

    if not login_nomi or not parol:
        return {"natija": "Login va parol kiriting"}

    malumotlar = malumotlarni_oqish()
    users = malumotlar["users"]

    if login_nomi in users:
        return {"natija": "Bu login band"}

    hash_parol, salt = parolni_hashla(parol)
    users[login_nomi] = {
        "parol": hash_parol,
        "salt": salt
    }

    malumotlarni_saqlash(malumotlar)

    return {"natija": "Ro'yxatdan o'tdingiz!"}

@app.get("/users")
def get_users():
    malumotlar = malumotlarni_oqish()
    return malumotlar["users"]
