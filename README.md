# BEHRUZ NEXUS SERVER

FastAPI backend va iOS-inspired dark glass frontend.

## Imkoniyatlar
- Login/register, PBKDF2-SHA256 password hashing va bearer token sessiyalari.
- SQLite baza; eski data.json hisoblarini birinchi startda migratsiya qilish.
- Shaxsiy eslatmalar CRUD (har bir foydalanuvchi faqat o‘z yozuvlarini ko‘radi).
- Admin-only user list va statistika.
- Health, metadata, activity, slugify va parol kuchi API.
- FastAPI docs: /docs.

## O‘rnatish (Windows PowerShell)
    py -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install -r requirements.txt
    uvicorn server:app --reload

Brauzer: http://127.0.0.1:8000

## Muhit sozlamalari
- DATABASE_PATH — SQLite fayli (default nexus.db).
- ADMIN_TOKEN — admin endpointlar uchun maxfiy token. Berilmasa admin API o‘chiriladi.
- CORS_ORIGINS — ruxsat etilgan originlar, vergul bilan ajrating.

Admin endpointlari: GET /api/admin/users va GET /api/admin/stats. So‘rovga X-Admin-Token headerini qo‘shing.

## API
| Method | Route | Vazifa |
|---|---|---|
| GET | /api/health, /ping | Server holati |
| GET | /api/meta | Versiya va imkoniyatlar |
| POST | /register, /api/auth/register | Ro‘yxatdan o‘tish |
| POST | /login, /api/auth/login | Kirish |
| GET | /api/auth/me | Joriy foydalanuvchi |
| POST | /api/auth/logout | Chiqish |
| GET/POST | /api/notes | Eslatmalarni ko‘rish/yaratish |
| PATCH/DELETE | /api/notes/{id} | Tahrirlash/o‘chirish |
| GET | /api/activity | Faoliyat tarixi |
| GET | /users, /api/admin/users | Admin user ro‘yxati |
| GET | /api/admin/stats | Admin statistikasi |
| POST | /api/tools/slugify | URL slug yaratish |
| POST | /api/tools/password-strength | Parol kuchini baholash |

## Test
    python -m pytest -q

## Xavfsizlik
nexus.db, .env va haqiqiy tokenlarni GitHub'ga joylamang. Production uchun HTTPS, kuchli ADMIN_TOKEN, aniq CORS_ORIGINS va reverse proxy ishlating. Oddiy rate limiter bitta process xotirasida; multi-worker production uchun umumiy storage kerak.
