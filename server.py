
from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pathlib import Path
import hashlib
import secrets
import json

app = FastAPI(title="BEHRUZ NEXUS SERVER")

# CORS sozlamalari
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_headers=["*"],
    allow_methods=["*"]
)

# Fayllar joylashuvi
BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data.json"
INDEX_FILE = BASE_DIR / "index.html"


# Login va parol modeli
class Kirish_turi(BaseModel):
    login: str
    parol: str


# Parolni hash qilish
def parolni_hashla(parol: str, salt: str | None = None):
    salt = salt or secrets.token_hex(16)

    hash_parol = hashlib.pbkdf2_hmac(
        "sha256",
        parol.encode("utf-8"),
        salt.encode("utf-8"),
        100_000
    ).hex()

    return hash_parol, salt


# Ma'lumotlarni o'qish
def malumotlarni_oqish():
    if not DATA_FILE.exists():
        DATA_FILE.write_text(
            json.dumps(
                {"users": {}},
                ensure_ascii=False,
                indent=2
            ),
            encoding="utf-8"
        )

    return json.loads(
        DATA_FILE.read_text(encoding="utf-8")
    )


# Ma'lumotlarni saqlash
def malumotlarni_saqlash(malumotlar):
    DATA_FILE.write_text(
        json.dumps(
            malumotlar,
            ensure_ascii=False,
            indent=2
        ),
        encoding="utf-8"
    )


# Serverni tekshirish
@app.get("/ping")
def ping():
    return {
        "natija": "Server ishlayapti!"
    }


# Login
@app.post("/login")
def login(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()

    if not login_nomi or not malumot.parol:
        return {
            "natija": "Login va parol kiriting"
        }

    malumotlar = malumotlarni_oqish()
    users = malumotlar["users"]

    if login_nomi not in users:
        return {
            "natija": "Bunday foydalanuvchi mavjud emas"
        }

    saqlangan_hash = users[login_nomi]["parol"]
    saqlangan_salt = users[login_nomi]["salt"]

    kiritilgan_hash, _ = parolni_hashla(
        malumot.parol,
        saqlangan_salt
    )

    if not secrets.compare_digest(
        kiritilgan_hash,
        saqlangan_hash
    ):
        return {
            "natija": "Login yoki parol noto'g'ri."
        }

    return {
        "natija": "Akauntga kirdingiz!"
    }


# Ro'yxatdan o'tish
@app.post("/register")
def register(malumot: Kirish_turi):
    login_nomi = malumot.login.strip()
    parol = malumot.parol

    if not login_nomi or not parol:
        return {
            "natija": "Login va parol kiriting"
        }

    malumotlar = malumotlarni_oqish()
    users = malumotlar["users"]

    if login_nomi in users:
        return {
            "natija": "Bu login band"
        }

    hash_parol, salt = parolni_hashla(parol)

    users[login_nomi] = {
        "parol": hash_parol,
        "salt": salt
    }

    malumotlarni_saqlash(malumotlar)

    return {
        "natija": "Ro'yxatdan o'tdingiz!"
    }


# Foydalanuvchilar ro'yxati
# Eslatma: Bu endpointni keyinchalik admin autentifikatsiyasi
# bilan himoyalash kerak.
@app.get("/users")
def get_users():
    malumotlar = malumotlarni_oqish()

    return malumotlar["users"]


# Bosh sahifa
@app.get("/")
def bosh_sahifa():
    if not INDEX_FILE.exists():
        return {
            "xato": "index.html fayli topilmadi"
        }

    return FileResponse(INDEX_FILE)


# Boshqa barcha GET manzillarni index.html ga yo'naltirish
@app.get("/{full_path:path}")
def indexga_yonaltirish(full_path: str):
    if not INDEX_FILE.exists():
        return {
            "xato": "index.html fayli topilmadi"
        }

    return FileResponse(INDEX_FILE)
