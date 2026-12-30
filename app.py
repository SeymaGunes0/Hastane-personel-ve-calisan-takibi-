import csv
import hashlib
import io
import os
import re
import secrets
import shutil
import sqlite3
from datetime import datetime
from functools import wraps
from urllib.parse import quote
from flask import Flask, Response, jsonify, make_response, render_template, request

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("HOSPION_DB_PATH") or os.path.join(BASE_DIR, "hospion.db")
BACKUP_DIR = os.path.join(BASE_DIR, "backups")

ALLOWED_AVAILABILITY = {"Müsait", "Nöbette", "İzinde", "Acil Müdahale"}
ALLOWED_SHIFT_STATUS = {"Planlandı", "Nöbette", "Tamamlandı", "İptal"}
ALLOWED_LEAVE_STATUS = {"Beklemede", "Onaylandı", "Reddedildi"}
ALLOWED_ROLES = {"Admin", "Staff", "Yönetici", "İK Uzmanı", "Birim Sorumlusu", "Personel"}
ADMIN_ROLES = {"Admin", "Yönetici", "İK Uzmanı", "Birim Sorumlusu"}
ALLOWED_THEMES = {
    "healthtech": {
        "label": "Lacivert & Turkuaz",
        "navy": "#142B4A",
        "navy_2": "#1E3A5F",
        "teal": "#18B6A4",
        "teal_soft": "#E5F7F4",
        "bg": "#F4F7FB",
    },
    "botanical_rose": {
        "label": "Kiraz Bordo & Pembe (Açık)",
        "navy": "#5C1D33",
        "navy_2": "#7E2946",
        "teal": "#D96B94",
        "teal_soft": "#FDECEF",
        "bg": "#FDF7F9",
    },
    "emerald_care": {
        "label": "Zümrüt & Adaçayı",
        "navy": "#133B36",
        "navy_2": "#1D5A52",
        "teal": "#22A06B",
        "teal_soft": "#E6F6EE",
        "bg": "#F3F8F5",
    },
    "warm_mocha": {
        "label": "Kahve & Krem",
        "navy": "#3B2820",
        "navy_2": "#5A3E32",
        "teal": "#C07A4E",
        "teal_soft": "#F9EFE8",
        "bg": "#FAF6F2",
    },
}

SESSIONS = {}


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def backup_db_if_exists():
    if os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) > 0:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = os.path.join(BACKUP_DIR, f"{os.path.basename(DB_PATH)}.{stamp}.bak")
        shutil.copy2(DB_PATH, target)


def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120000).hex()


def make_password_record(password: str) -> str:
    salt = secrets.token_hex(8)
    return f"{salt}${hash_password(password, salt)}"


def verify_password(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt, digest = stored.split("$", 1)
    return secrets.compare_digest(hash_password(password, salt), digest)


def normalize_whatsapp_phone(raw_phone: str) -> str:
    digits = re.sub(r"\D+", "", raw_phone or "")
    if not digits:
        return ""
    if digits.startswith("00"):
        digits = digits[2:]
    if digits.startswith("0") and len(digits) == 11:
        return "90" + digits[1:]
    if len(digits) == 10 and digits.startswith("5"):
        return "90" + digits
    return digits


def build_wa_url(raw_phone: str, text: str) -> str:
    phone = normalize_whatsapp_phone(raw_phone)
    encoded = quote(text or "")
    return f"https://wa.me/{phone}?text={encoded}" if phone else f"https://wa.me/?text={encoded}"


def add_log(conn, message: str, kategori: str = "Genel"):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        "INSERT INTO hareket_loglari (kategori, aciklama, olusturma_tarihi) VALUES (?, ?, ?)",
        (kategori, message, now_str),
    )


def add_notification(conn, baslik: str, mesaj: str, tur: str = "info", hedef_rol: str = "Tümü"):
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """
        INSERT INTO bildirimler (baslik, mesaj, tur, hedef_rol, okundu, olusturma_tarihi)
        VALUES (?, ?, ?, ?, 0, ?)
        """,
        (baslik, mesaj, tur, hedef_rol, now_str),
    )


def ensure_column(conn, table: str, column: str, definition: str):
    cols = [r["name"] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def get_current_user(conn):
    token = request.cookies.get("hospion_token") or request.headers.get("X-Auth-Token") or ""
    session = SESSIONS.get(token)
    if not session:
        return None
    user = conn.execute(
        """
        SELECT id, kullanici_adi, ad_soyad, rol, departman_ad, personel_id, aktif, son_giris
        FROM kullanicilar WHERE id = ?
        """,
        (session["user_id"],),
    ).fetchone()
    if not user or not user["aktif"]:
        return None
    row = dict(user)
    row["is_admin"] = row["rol"] in ADMIN_ROLES
    return row


def require_auth(admin_only: bool = False):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            conn = get_db()
            try:
                user = get_current_user(conn)
                if not user:
                    return jsonify({"ok": False, "error": "Oturum gerekli.", "code": "UNAUTHORIZED"}), 401
                if admin_only and not user["is_admin"]:
                    return jsonify({"ok": False, "error": "Bu işlem için yetkiniz bulunmuyor."}), 403
                if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                    csrf = request.headers.get("X-CSRF-Token", "")
                    token = request.cookies.get("hospion_token", "")
                    expected = (SESSIONS.get(token) or {}).get("csrf", "")
                    if not expected or not secrets.compare_digest(csrf, expected):
                        return jsonify({"ok": False, "error": "Geçersiz CSRF doğrulaması."}), 403
                request.current_user = user
            finally:
                conn.close()
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def init_db():
    backup_db_if_exists()
    conn = get_db()
    try:
        cur = conn.cursor()

        cur.execute("""
            CREATE TABLE IF NOT EXISTS departmanlar (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ad TEXT NOT NULL UNIQUE,
                aciklama TEXT NOT NULL DEFAULT '',
                kat_blok TEXT NOT NULL DEFAULT 'A Blok',
                sorumlu_ad TEXT NOT NULL DEFAULT 'Birim Sorumlusu',
                hedef_kadro INTEGER NOT NULL DEFAULT 6,
                aktif INTEGER NOT NULL DEFAULT 1
            )
        """)
        ensure_column(conn, "departmanlar", "kat_blok", "TEXT NOT NULL DEFAULT 'A Blok'")
        ensure_column(conn, "departmanlar", "sorumlu_ad", "TEXT NOT NULL DEFAULT 'Birim Sorumlusu'")
        ensure_column(conn, "departmanlar", "hedef_kadro", "INTEGER NOT NULL DEFAULT 6")
        ensure_column(conn, "departmanlar", "aktif", "INTEGER NOT NULL DEFAULT 1")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS personeller (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sicil_no TEXT NOT NULL UNIQUE,
                ad_soyad TEXT NOT NULL,
                unvan TEXT NOT NULL,
                departman_id INTEGER,
                telefon TEXT NOT NULL DEFAULT '',
                eposta TEXT NOT NULL DEFAULT '',
                ise_baslama TEXT NOT NULL DEFAULT '2026-01-15',
                konum_bolge TEXT NOT NULL DEFAULT 'Acil Servis',
                mesafe_m INTEGER NOT NULL DEFAULT 30,
                uygunluk TEXT NOT NULL DEFAULT 'Müsait',
                aktif INTEGER NOT NULL DEFAULT 1,
                aylik_hedef_saat REAL NOT NULL DEFAULT 160,
                FOREIGN KEY (departman_id) REFERENCES departmanlar (id)
            )
        """)
        ensure_column(conn, "personeller", "telefon", "TEXT NOT NULL DEFAULT ''")
        ensure_column(conn, "personeller", "eposta", "TEXT NOT NULL DEFAULT ''")
        ensure_column(conn, "personeller", "ise_baslama", "TEXT NOT NULL DEFAULT '2026-01-15'")
        ensure_column(conn, "personeller", "aktif", "INTEGER NOT NULL DEFAULT 1")
        ensure_column(conn, "personeller", "aylik_hedef_saat", "REAL NOT NULL DEFAULT 160")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS nobetler (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                personel_id INTEGER NOT NULL,
                departman_ad TEXT NOT NULL,
                vardiya_tipi TEXT NOT NULL,
                baslangic_zamani TEXT NOT NULL,
                bitis_zamani TEXT NOT NULL,
                durum TEXT NOT NULL DEFAULT 'Planlandı',
                notlar TEXT NOT NULL DEFAULT '',
                FOREIGN KEY (personel_id) REFERENCES personeller (id)
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS izin_talepleri (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                personel_id INTEGER NOT NULL,
                izin_turu TEXT NOT NULL,
                baslangic_tarihi TEXT NOT NULL,
                bitis_tarihi TEXT NOT NULL,
                aciklama TEXT NOT NULL DEFAULT '',
                red_gerekcesi TEXT NOT NULL DEFAULT '',
                durum TEXT NOT NULL DEFAULT 'Beklemede',
                olusturma_tarihi TEXT NOT NULL,
                FOREIGN KEY (personel_id) REFERENCES personeller (id)
            )
        """)
        ensure_column(conn, "izin_talepleri", "red_gerekcesi", "TEXT NOT NULL DEFAULT ''")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS puantaj_kayitlari (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                personel_id INTEGER NOT NULL,
                donem TEXT NOT NULL,
                devam_durumu TEXT NOT NULL DEFAULT 'Geldi',
                planlanan_saat REAL NOT NULL DEFAULT 160,
                gerceklesen_saat REAL NOT NULL DEFAULT 160,
                fazla_mesai_saat REAL NOT NULL DEFAULT 0,
                izin_gun INTEGER NOT NULL DEFAULT 0,
                aciklama TEXT NOT NULL DEFAULT '',
                durum TEXT NOT NULL DEFAULT 'Onaylandı',
                FOREIGN KEY (personel_id) REFERENCES personeller (id)
            )
        """)
        ensure_column(conn, "puantaj_kayitlari", "devam_durumu", "TEXT NOT NULL DEFAULT 'Geldi'")
        ensure_column(conn, "puantaj_kayitlari", "aciklama", "TEXT NOT NULL DEFAULT ''")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS whatsapp_bildirimleri (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                personel_id INTEGER NOT NULL,
                telefon TEXT NOT NULL,
                hasta_adi TEXT NOT NULL,
                gelis_zamani TEXT NOT NULL,
                mesaj TEXT NOT NULL,
                wa_url TEXT NOT NULL DEFAULT '',
                gonderim_durumu TEXT NOT NULL DEFAULT 'WhatsApp Bağlantısı Hazır',
                olusturma_tarihi TEXT NOT NULL,
                FOREIGN KEY (personel_id) REFERENCES personeller (id)
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS bildirimler (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                baslik TEXT NOT NULL,
                mesaj TEXT NOT NULL,
                tur TEXT NOT NULL DEFAULT 'info',
                hedef_rol TEXT NOT NULL DEFAULT 'Tümü',
                okundu INTEGER NOT NULL DEFAULT 0,
                olusturma_tarihi TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS kullanicilar (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kullanici_adi TEXT NOT NULL UNIQUE,
                sifre_hash TEXT NOT NULL,
                ad_soyad TEXT NOT NULL,
                rol TEXT NOT NULL DEFAULT 'Staff',
                departman_ad TEXT NOT NULL DEFAULT 'Acil Servis',
                personel_id INTEGER,
                aktif INTEGER NOT NULL DEFAULT 1,
                son_giris TEXT
            )
        """)
        ensure_column(conn, "kullanicilar", "personel_id", "INTEGER")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS sistem_ayarlari (
                anahtar TEXT PRIMARY KEY,
                deger TEXT NOT NULL
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS hareket_loglari (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kategori TEXT NOT NULL DEFAULT 'Genel',
                aciklama TEXT NOT NULL,
                olusturma_tarihi TEXT NOT NULL
            )
        """)
        ensure_column(conn, "hareket_loglari", "kategori", "TEXT NOT NULL DEFAULT 'Genel'")

        defaults = [
            ("hastane_adi", "Hospion Özel Sağlık Merkezi"),
            ("sistem_adi", "HOSPION — Hastane Personel ve Çalışan Takip Sistemi"),
            ("tema", "healthtech"),
            ("bildirim_vardiya", "1"),
            ("bildirim_izin", "1"),
            ("bildirim_whatsapp", "1"),
        ]
        for k, v in defaults:
            conn.execute("INSERT OR IGNORE INTO sistem_ayarlari (anahtar, deger) VALUES (?, ?)", (k, v))

        if cur.execute("SELECT COUNT(*) FROM departmanlar").fetchone()[0] == 0:
            cur.executemany(
                "INSERT INTO departmanlar (ad, aciklama, kat_blok, sorumlu_ad, hedef_kadro, aktif) VALUES (?, ?, ?, ?, ?, 1)",
                [
                    ("Acil Servis", "7/24 acil müdahale ve triyaj birimi", "Zemin Kat - A Blok", "Dr. Ahmet Kaya", 8),
                    ("Yoğun Bakım", "Kritik hasta izleme ve bakım ünitesi", "2. Kat - A Blok", "Hemşire Elif Demir", 6),
                    ("Dahiliye", "Yatan hasta ve poliklinik birimi", "3. Kat - B Blok", "Dr. Zeynep Aydın", 6),
                    ("İnsan Kaynakları", "Personel özlük ve vardiya koordinasyonu", "İdari Kat - B Blok", "Selin Yıldız", 4),
                ],
            )

        if cur.execute("SELECT COUNT(*) FROM personeller").fetchone()[0] == 0:
            dept_map = {r["ad"]: r["id"] for r in conn.execute("SELECT id, ad FROM departmanlar").fetchall()}
            cur.executemany(
                """
                INSERT INTO personeller
                (sicil_no, ad_soyad, unvan, departman_id, telefon, eposta, ise_baslama, konum_bolge, mesafe_m, uygunluk, aktif, aylik_hedef_saat)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                [
                    ("P-101", "Dr. Ahmet Kaya", "Doktor", dept_map.get("Acil Servis"), "0555 111 22 33", "ahmet.kaya@hospion.tr", "2024-03-01", "Acil Müdahale Odası", 20, "Müsait", 168),
                    ("P-102", "Hemşire Elif Demir", "Hemşire", dept_map.get("Yoğun Bakım"), "0555 222 33 44", "elif.demir@hospion.tr", "2024-05-12", "Yoğun Bakım Kat 2", 45, "Nöbette", 160),
                    ("P-103", "Mert Arslan", "Laboratuvar Teknikeri", dept_map.get("Acil Servis"), "0555 333 44 55", "mert.arslan@hospion.tr", "2025-01-10", "Giriş / Triyaj Alanı", 15, "Müsait", 168),
                    ("P-104", "Selin Yıldız", "İdari Personel", dept_map.get("İnsan Kaynakları"), "0555 444 55 66", "selin.yildiz@hospion.tr", "2023-11-01", "İdari Kat B Blok", 120, "İzinde", 160),
                ],
            )

        p_rows = conn.execute("SELECT id, ad_soyad FROM personeller ORDER BY id ASC").fetchall()
        if cur.execute("SELECT COUNT(*) FROM kullanicilar").fetchone()[0] == 0 and p_rows:
            cur.executemany(
                """
                INSERT INTO kullanicilar (kullanici_adi, sifre_hash, ad_soyad, rol, departman_ad, personel_id, aktif)
                VALUES (?, ?, ?, ?, ?, ?, 1)
                """,
                [
                    ("admin", make_password_record("1234"), "Başhekimlik Admin", "Admin", "İnsan Kaynakları", p_rows[0]["id"]),
                    ("staff", make_password_record("1234"), p_rows[1]["ad_soyad"] if len(p_rows) > 1 else p_rows[0]["ad_soyad"], "Staff", "Yoğun Bakım", p_rows[1]["id"] if len(p_rows) > 1 else p_rows[0]["id"]),
                ],
            )

        if cur.execute("SELECT COUNT(*) FROM nobetler").fetchone()[0] == 0 and len(p_rows) >= 2:
            cur.executemany(
                """
                INSERT INTO nobetler (personel_id, departman_ad, vardiya_tipi, baslangic_zamani, bitis_zamani, durum, notlar)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (p_rows[0]["id"], "Acil Servis", "Sabah", "2026-12-30 08:00", "2026-12-30 16:00", "Nöbette", "Triyaj"),
                    (p_rows[1]["id"], "Yoğun Bakım", "Gece", "2026-12-30 20:00", "2026-12-31 08:00", "Planlandı", "Kritik bakım"),
                ],
            )

        conn.commit()
    finally:
        conn.close()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("kullanici_adi") or "").strip().lower()
    password = data.get("sifre") or ""
    conn = get_db()
    try:
        user = conn.execute("SELECT * FROM kullanicilar WHERE lower(kullanici_adi) = ?", (username,)).fetchone()
        if not user or not user["aktif"] or not verify_password(password, user["sifre_hash"]):
            return jsonify({"ok": False, "error": "Kullanıcı adı veya şifre hatalı."}), 401
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE kullanicilar SET son_giris = ? WHERE id = ?", (now_str, user["id"]))
        add_log(conn, f"Oturum açıldı: {user['ad_soyad']} ({user['rol']})", "Güvenlik")
        conn.commit()
        token = secrets.token_hex(24)
        csrf = secrets.token_hex(16)
        SESSIONS[token] = {"user_id": user["id"], "csrf": csrf, "created_at": now_str}
        resp = make_response(jsonify({
            "ok": True,
            "csrf_token": csrf,
            "user": {
                "id": user["id"],
                "kullanici_adi": user["kullanici_adi"],
                "ad_soyad": user["ad_soyad"],
                "rol": user["rol"],
                "departman_ad": user["departman_ad"],
                "personel_id": user["personel_id"],
                "is_admin": user["rol"] in ADMIN_ROLES,
            },
        }))
        resp.set_cookie("hospion_token", token, httponly=True, samesite="Lax", path="/")
        return resp
    finally:
        conn.close()


@app.route("/api/auth/logout", methods=["POST"])
def api_logout():
    token = request.cookies.get("hospion_token")
    if token in SESSIONS:
        del SESSIONS[token]
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie("hospion_token", path="/")
    return resp


@app.route("/api/auth/password", methods=["POST"])
@require_auth()
def api_change_password():
    data = request.get_json(silent=True) or {}
    old_pw = data.get("eski_sifre") or ""
    new_pw = data.get("yeni_sifre") or ""
    if len(new_pw) < 4:
        return jsonify({"ok": False, "error": "Yeni şifre en az 4 karakter olmalıdır."}), 400
    conn = get_db()
    try:
        row = conn.execute("SELECT sifre_hash FROM kullanicilar WHERE id = ?", (request.current_user["id"],)).fetchone()
        if not row or not verify_password(old_pw, row["sifre_hash"]):
            return jsonify({"ok": False, "error": "Mevcut şifre hatalı."}), 400
        conn.execute("UPDATE kullanicilar SET sifre_hash = ? WHERE id = ?", (make_password_record(new_pw), request.current_user["id"]))
        add_log(conn, f"Şifre güncellendi: {request.current_user['kullanici_adi']}", "Güvenlik")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/profil", methods=["POST"])
@require_auth()
def api_update_profile():
    data = request.get_json(silent=True) or {}
    user = request.current_user
    ad_soyad = (data.get("ad_soyad") or user["ad_soyad"]).strip()
    telefon = (data.get("telefon") or "").strip()
    eposta = (data.get("eposta") or "").strip()
    konum_bolge = (data.get("konum_bolge") or "").strip()
    conn = get_db()
    try:
        conn.execute("UPDATE kullanicilar SET ad_soyad = ? WHERE id = ?", (ad_soyad, user["id"]))
        if user.get("personel_id"):
            conn.execute(
                """
                UPDATE personeller
                SET ad_soyad = ?, telefon = ?, eposta = ?,
                    konum_bolge = CASE WHEN ? != '' THEN ? ELSE konum_bolge END
                WHERE id = ?
                """,
                (ad_soyad, telefon, eposta, konum_bolge, konum_bolge, user["personel_id"]),
            )
        add_log(conn, f"Profil güncellendi: {user['kullanici_adi']}", "Profil")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/overview", methods=["GET"])
@require_auth()
def api_overview():
    user = request.current_user
    conn = get_db()
    try:
        ayarlar = {r["anahtar"]: r["deger"] for r in conn.execute("SELECT anahtar, deger FROM sistem_ayarlari").fetchall()}
        departmanlar = [dict(r) for r in conn.execute("SELECT * FROM departmanlar ORDER BY id ASC").fetchall()]
        tum_personeller = [
            dict(r)
            for r in conn.execute("""
                SELECT p.*, d.ad AS departman_ad
                FROM personeller p LEFT JOIN departmanlar d ON p.departman_id = d.id
                ORDER BY p.id DESC
            """).fetchall()
        ]
        personeller = tum_personeller if user["is_admin"] else [p for p in tum_personeller if p["id"] == user.get("personel_id")]
        profil_personel = None
        if user.get("personel_id"):
            pr = conn.execute(
                """
                SELECT p.*, d.ad AS departman_ad
                FROM personeller p LEFT JOIN departmanlar d ON p.departman_id = d.id
                WHERE p.id = ?
                """,
                (user["personel_id"],),
            ).fetchone()
            if pr:
                profil_personel = dict(pr)

        nobetler = [
            dict(r)
            for r in conn.execute("""
                SELECT n.*, p.ad_soyad, p.unvan, p.sicil_no
                FROM nobetler n JOIN personeller p ON n.personel_id = p.id
                ORDER BY n.baslangic_zamani DESC, n.id DESC
            """).fetchall()
        ]
        if not user["is_admin"] and user.get("personel_id"):
            nobetler = [n for n in nobetler if n["personel_id"] == user["personel_id"]]
        izinler = [
            dict(r)
            for r in conn.execute("""
                SELECT i.*, p.ad_soyad, p.sicil_no, p.unvan
                FROM izin_talepleri i JOIN personeller p ON i.personel_id = p.id
                ORDER BY i.id DESC
            """).fetchall()
        ]
        if not user["is_admin"] and user.get("personel_id"):
            izinler = [i for i in izinler if i["personel_id"] == user["personel_id"]]
        puantajlar = [
            dict(r)
            for r in conn.execute("""
                SELECT pu.*, p.ad_soyad, p.sicil_no, d.ad AS departman_ad
                FROM puantaj_kayitlari pu
                JOIN personeller p ON pu.personel_id = p.id
                LEFT JOIN departmanlar d ON p.departman_id = d.id
                ORDER BY pu.id DESC
            """).fetchall()
        ]
        if not user["is_admin"] and user.get("personel_id"):
            puantajlar = [pu for pu in puantajlar if pu["personel_id"] == user["personel_id"]]
        bildirimler = [dict(r) for r in conn.execute("SELECT * FROM bildirimler ORDER BY id DESC LIMIT 60").fetchall()]
        if not user["is_admin"]:
            bildirimler = [b for b in bildirimler if b["hedef_rol"] in ("Tümü", "Staff", "Personel")]
        whatsapp_kayitlari = [
            dict(r)
            for r in conn.execute("""
                SELECT w.*, p.ad_soyad
                FROM whatsapp_bildirimleri w JOIN personeller p ON w.personel_id = p.id
                ORDER BY w.id DESC LIMIT 30
            """).fetchall()
        ]
        kullanicilar = (
            [dict(r) for r in conn.execute("SELECT id, kullanici_adi, ad_soyad, rol, departman_ad, personel_id, aktif, son_giris FROM kullanicilar ORDER BY id ASC").fetchall()]
            if user["is_admin"] else []
        )
        loglar = [dict(r) for r in conn.execute("SELECT * FROM hareket_loglari ORDER BY id DESC LIMIT 60").fetchall()]

        birim_yogunluk = []
        for d in departmanlar:
            bp = [p for p in tum_personeller if p.get("departman_ad") == d["ad"]]
            birim_yogunluk.append({**d, "departman": d["ad"], "toplam": len(bp), "aktif": sum(1 for p in bp if p.get("aktif"))})

        today_str = datetime.now().strftime("%Y-%m-%d")
        shift_types = ["Sabah", "Akşam", "Gece", "Nöbet", "Gündüz"]
        leave_statuses = ["Beklemede", "Onaylandı", "Reddedildi"]
        att_statuses = ["Geldi", "Geç geldi", "İzinli", "Raporlu", "Gelmedi"]

        token = request.cookies.get("hospion_token", "")
        csrf = (SESSIONS.get(token) or {}).get("csrf", "")
        theme_key = ayarlar.get("tema", "healthtech")
        if theme_key not in ALLOWED_THEMES:
            theme_key = "healthtech"

        return jsonify({
            "user": user,
            "profil_personel": profil_personel,
            "csrf_token": csrf,
            "ayarlar": ayarlar,
            "themes": ALLOWED_THEMES,
            "active_theme": ALLOWED_THEMES[theme_key],
            "departmanlar": departmanlar,
            "birim_yogunluk": birim_yogunluk,
            "personeller": personeller,
            "tum_personeller": tum_personeller if user["is_admin"] else personeller,
            "nobetler": nobetler,
            "izinler": izinler,
            "puantajlar": puantajlar,
            "bildirimler": bildirimler,
            "whatsapp_kayitlari": whatsapp_kayitlari,
            "kullanicilar": kullanicilar,
            "loglar": loglar,
            "charts": {
                "dept_labels": [b["departman"] for b in birim_yogunluk],
                "dept_counts": [b["toplam"] for b in birim_yogunluk],
                "shift_labels": shift_types,
                "shift_counts": [sum(1 for n in nobetler if n.get("vardiya_tipi") == t) for t in shift_types],
                "leave_labels": leave_statuses,
                "leave_counts": [sum(1 for i in izinler if i.get("durum") == s) for s in leave_statuses],
                "att_labels": att_statuses,
                "att_counts": [sum(1 for pu in puantajlar if pu.get("devam_durumu") == s) for s in att_statuses],
            },
            "ozet": {
                "toplam_personel": len(tum_personeller),
                "aktif_personel": sum(1 for p in tum_personeller if p.get("aktif")),
                "bugunku_gorevli": sum(1 for p in tum_personeller if p.get("aktif") and p.get("uygunluk") in ("Müsait", "Nöbette", "Acil Müdahale")),
                "izinli_personel": sum(1 for p in tum_personeller if p.get("uygunluk") == "İzinde"),
                "bugunku_vardiya": sum(1 for n in nobetler if (n.get("baslangic_zamani") or "").startswith(today_str)),
                "bekleyen_izin": sum(1 for i in izinler if i.get("durum") == "Beklemede"),
                "okunmamis_bildirim": sum(1 for b in bildirimler if not b.get("okundu")),
            },
        })
    finally:
        conn.close()


@app.route("/api/ayarlar", methods=["POST"])
@require_auth(admin_only=True)
def api_save_settings():
    data = request.get_json(silent=True) or {}
    conn = get_db()
    try:
        for k in ("hastane_adi", "sistem_adi", "bildirim_vardiya", "bildirim_izin", "bildirim_whatsapp"):
            if k in data:
                conn.execute("INSERT OR REPLACE INTO sistem_ayarlari (anahtar, deger) VALUES (?, ?)", (k, str(data[k]).strip()))
        if "tema" in data and data["tema"] in ALLOWED_THEMES:
            conn.execute("INSERT OR REPLACE INTO sistem_ayarlari (anahtar, deger) VALUES ('tema', ?)", (data["tema"],))
        add_log(conn, f"Sistem ayarları güncellendi (Tema: {data.get('tema', 'korundu')})", "Ayarlar")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/whatsapp/gonder", methods=["POST"])
@require_auth(admin_only=True)
def api_send_whatsapp():
    data = request.get_json(silent=True) or {}
    try:
        pid = int(data.get("personel_id"))
    except (TypeError, ValueError):
        return jsonify({"ok": False, "error": "Personel seçilmelidir."}), 400
    hasta_adi = (data.get("hasta_adi") or "Genel Bilgilendirme").strip()
    gelis_zamani = (data.get("gelis_zamani") or datetime.now().strftime("%Y-%m-%d %H:%M")).strip()
    mesaj = (data.get("mesaj") or "").strip()
    if not mesaj:
        return jsonify({"ok": False, "error": "WhatsApp mesaj metni zorunludur."}), 400

    conn = get_db()
    try:
        p = conn.execute("SELECT id, ad_soyad, telefon FROM personeller WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        telefon = (data.get("telefon") or p["telefon"] or "").strip()
        full_msg = f"HOSPION Bildirim — {p['ad_soyad']}\nKonu/Hasta: {hasta_adi}\nZaman: {gelis_zamani}\n{mesaj}"
        wa_url = build_wa_url(telefon, full_msg)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """
            INSERT INTO whatsapp_bildirimleri
            (personel_id, telefon, hasta_adi, gelis_zamani, mesaj, wa_url, gonderim_durumu, olusturma_tarihi)
            VALUES (?, ?, ?, ?, ?, ?, 'WhatsApp Bağlantısı Hazır', ?)
            """,
            (pid, telefon, hasta_adi, gelis_zamani, full_msg, wa_url, now_str),
        )
        add_notification(conn, "WhatsApp Mesajı Hazırlandı", f"{p['ad_soyad']} ({telefon or 'No yok'}) için mesaj oluşturuldu.", "info", "Admin")
        add_log(conn, f"WhatsApp mesajı oluşturuldu: {p['ad_soyad']}", "WhatsApp")
        conn.commit()
        return jsonify({"ok": True, "wa_url": wa_url, "telefon": telefon})
    finally:
        conn.close()


@app.route("/api/bildirimler/duyuru", methods=["POST"])
@require_auth(admin_only=True)
def api_add_announcement():
    data = request.get_json(silent=True) or {}
    baslik = (data.get("baslik") or "").strip()
    mesaj = (data.get("mesaj") or "").strip()
    hedef_rol = (data.get("hedef_rol") or "Tümü").strip()
    if not baslik or not mesaj:
        return jsonify({"ok": False, "error": "Başlık ve mesaj zorunludur."}), 400
    conn = get_db()
    try:
        add_notification(conn, baslik, mesaj, "warning", hedef_rol)
        add_log(conn, f"Duyuru yayınlandı: {baslik} ({hedef_rol})", "Bildirim")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/bildirimler/<int:bid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_notification(bid: int):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM bildirimler WHERE id = ?", (bid,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Bildirim bulunamadı."}), 404
        conn.execute("DELETE FROM bildirimler WHERE id = ?", (bid,))
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/personeller", methods=["POST"])
@require_auth(admin_only=True)
def api_add_personel():
    data = request.get_json(silent=True) or {}
    sicil_no = (data.get("sicil_no") or "").strip().upper()
    ad_soyad = (data.get("ad_soyad") or "").strip()
    if not sicil_no or not ad_soyad:
        return jsonify({"ok": False, "error": "Sicil no ve ad soyad zorunludur."}), 400
    conn = get_db()
    try:
        dept = conn.execute("SELECT id FROM departmanlar WHERE ad = ?", ((data.get("departman_ad") or "Acil Servis").strip(),)).fetchone()
        conn.execute(
            "INSERT INTO personeller (sicil_no, ad_soyad, unvan, departman_id, telefon, eposta, konum_bolge, uygunluk, aktif) VALUES (?, ?, ?, ?, ?, ?, ?, 'Müsait', 1)",
            (sicil_no, ad_soyad, (data.get("unvan") or "Doktor").strip(), dept["id"] if dept else None, (data.get("telefon") or "").strip(), (data.get("eposta") or "").strip(), (data.get("departman_ad") or "Acil Servis").strip()),
        )
        add_notification(conn, "Yeni Personel Eklendi", f"{ad_soyad} ({sicil_no}) kadroya eklendi.", "success", "Admin")
        add_log(conn, f"Personel eklendi: {ad_soyad}", "Personel")
        conn.commit()
        return jsonify({"ok": True})
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "error": "Bu sicil numarası zaten kayıtlı."}), 400
    finally:
        conn.close()


@app.route("/api/personeller/<int:pid>/guncelle", methods=["POST"])
@require_auth(admin_only=True)
def api_update_personel(pid: int):
    data = request.get_json(silent=True) or {}
    ad_soyad = (data.get("ad_soyad") or "").strip()
    unvan = (data.get("unvan") or "Doktor").strip()
    telefon = (data.get("telefon") or "").strip()
    uygunluk = (data.get("uygunluk") or "Müsait").strip()
    if uygunluk not in ALLOWED_AVAILABILITY:
        uygunluk = "Müsait"
    conn = get_db()
    try:
        p = conn.execute("SELECT id FROM personeller WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        dept = conn.execute("SELECT id FROM departmanlar WHERE ad = ?", ((data.get("departman_ad") or "").strip(),)).fetchone()
        conn.execute(
            "UPDATE personeller SET ad_soyad=?, unvan=?, departman_id=?, telefon=?, uygunluk=? WHERE id=?",
            (ad_soyad, unvan, dept["id"] if dept else None, telefon, uygunluk, pid),
        )
        add_log(conn, f"Personel güncellendi: {ad_soyad}", "Personel")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/personeller/<int:pid>/pasif", methods=["POST"])
@require_auth(admin_only=True)
def api_deactivate_personel(pid: int):
    conn = get_db()
    try:
        p = conn.execute("SELECT ad_soyad, sicil_no, aktif FROM personeller WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        yeni = 0 if p["aktif"] else 1
        conn.execute("UPDATE personeller SET aktif = ?, uygunluk = ? WHERE id = ?", (yeni, "Müsait" if yeni else "İzinde", pid))
        add_log(conn, f"Personel durumu: {p['ad_soyad']} -> {'Aktif' if yeni else 'Pasif'}", "Personel")
        conn.commit()
        return jsonify({"ok": True, "aktif": yeni})
    finally:
        conn.close()


@app.route("/api/personeller/<int:pid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_personel(pid: int):
    if pid == request.current_user.get("personel_id"):
        return jsonify({"ok": False, "error": "Kendi personel kaydınızı silemezsiniz."}), 400
    conn = get_db()
    try:
        p = conn.execute("SELECT id, ad_soyad, sicil_no FROM personeller WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        conn.execute("UPDATE kullanicilar SET personel_id = NULL WHERE personel_id = ?", (pid,))
        conn.execute("DELETE FROM nobetler WHERE personel_id = ?", (pid,))
        conn.execute("DELETE FROM izin_talepleri WHERE personel_id = ?", (pid,))
        conn.execute("DELETE FROM puantaj_kayitlari WHERE personel_id = ?", (pid,))
        conn.execute("DELETE FROM whatsapp_bildirimleri WHERE personel_id = ?", (pid,))
        conn.execute("DELETE FROM personeller WHERE id = ?", (pid,))
        add_log(conn, f"Personel silindi: {p['ad_soyad']} ({p['sicil_no']})", "Personel")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/departmanlar", methods=["POST"])
@require_auth(admin_only=True)
def api_add_dept():
    data = request.get_json(silent=True) or {}
    ad = (data.get("ad") or "").strip()
    if not ad:
        return jsonify({"ok": False, "error": "Departman adı zorunludur."}), 400
    conn = get_db()
    try:
        conn.execute("INSERT INTO departmanlar (ad, sorumlu_ad, hedef_kadro, aktif) VALUES (?, ?, ?, 1)", (ad, (data.get("sorumlu_ad") or "").strip(), int(data.get("hedef_kadro") or 6)))
        add_log(conn, f"Departman eklendi: {ad}", "Departman")
        conn.commit()
        return jsonify({"ok": True})
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "error": "Bu departman zaten mevcut."}), 400
    finally:
        conn.close()


@app.route("/api/departmanlar/<int:did>/toggle", methods=["POST"])
@require_auth(admin_only=True)
def api_toggle_dept(did: int):
    conn = get_db()
    try:
        d = conn.execute("SELECT id, ad, aktif FROM departmanlar WHERE id = ?", (did,)).fetchone()
        if not d:
            return jsonify({"ok": False, "error": "Departman bulunamadı."}), 404
        yeni = 1 if not int(d["aktif"] or 0) else 0
        conn.execute("UPDATE departmanlar SET aktif = ? WHERE id = ?", (yeni, did))
        add_log(conn, f"Departman durumu: {d['ad']} -> {'Aktif' if yeni else 'Pasif'}", "Departman")
        conn.commit()
        return jsonify({"ok": True, "id": did, "aktif": yeni})
    finally:
        conn.close()


@app.route("/api/departmanlar/<int:did>/durum", methods=["POST"])
@require_auth(admin_only=True)
def api_set_dept_status(did: int):
    data = request.get_json(silent=True) or {}
    yeni = 1 if str(data.get("aktif", "1")).strip() in {"1", "true", "True", "aktif", "Aktif"} else 0
    conn = get_db()
    try:
        d = conn.execute("SELECT id, ad FROM departmanlar WHERE id = ?", (did,)).fetchone()
        if not d:
            return jsonify({"ok": False, "error": "Departman bulunamadı."}), 404
        conn.execute("UPDATE departmanlar SET aktif = ? WHERE id = ?", (yeni, did))
        add_log(conn, f"Departman durumu: {d['ad']} -> {'Aktif' if yeni else 'Pasif'}", "Departman")
        conn.commit()
        return jsonify({"ok": True, "id": did, "aktif": yeni})
    finally:
        conn.close()


@app.route("/api/departmanlar/<int:did>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_dept(did: int):
    conn = get_db()
    try:
        d = conn.execute("SELECT id, ad FROM departmanlar WHERE id = ?", (did,)).fetchone()
        if not d:
            return jsonify({"ok": False, "error": "Departman bulunamadı."}), 404
        conn.execute("UPDATE personeller SET departman_id = NULL WHERE departman_id = ?", (did,))
        conn.execute("DELETE FROM departmanlar WHERE id = ?", (did,))
        add_log(conn, f"Departman silindi: {d['ad']}", "Departman")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/nobetler", methods=["POST"])
@require_auth(admin_only=True)
def api_add_shift():
    data = request.get_json(silent=True) or {}
    pid = int(data.get("personel_id") or 0)
    bas = (data.get("baslangic_zamani") or "").strip()
    bit = (data.get("bitis_zamani") or "").strip()
    conn = get_db()
    try:
        p = conn.execute("SELECT ad_soyad, uygunluk FROM personeller WHERE id = ?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        if p["uygunluk"] == "İzinde":
            return jsonify({"ok": False, "error": "İzinli personele vardiya atanamaz."}), 400
        cakisma = conn.execute(
            "SELECT id FROM nobetler WHERE personel_id=? AND durum!='İptal' AND NOT (bitis_zamani<=? OR baslangic_zamani>=?)",
            (pid, bas, bit),
        ).fetchone()
        if cakisma:
            return jsonify({"ok": False, "error": "Çakışan vardiya tespit edildi."}), 400
        conn.execute(
            "INSERT INTO nobetler (personel_id, departman_ad, vardiya_tipi, baslangic_zamani, bitis_zamani, durum, notlar) VALUES (?, ?, ?, ?, ?, 'Planlandı', ?)",
            (pid, (data.get("departman_ad") or "Acil Servis").strip(), (data.get("vardiya_tipi") or "Sabah").strip(), bas, bit, (data.get("notlar") or "").strip()),
        )
        add_notification(conn, "Yeni Vardiya", f"{p['ad_soyad']} için {bas} vardiyası eklendi.", "info", "Tümü")
        add_log(conn, f"Vardiya eklendi: {p['ad_soyad']}", "Vardiya")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/nobetler/<int:sid>/durum", methods=["POST"])
@require_auth(admin_only=True)
def api_shift_status(sid: int):
    data = request.get_json(silent=True) or {}
    durum = (data.get("durum") or "").strip()
    if durum not in ALLOWED_SHIFT_STATUS:
        return jsonify({"ok": False, "error": "Geçersiz vardiya durumu."}), 400
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM nobetler WHERE id = ?", (sid,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Vardiya bulunamadı."}), 404
        conn.execute("UPDATE nobetler SET durum = ? WHERE id = ?", (durum, sid))
        add_log(conn, f"Vardiya durumu #{sid} -> {durum}", "Vardiya")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/nobetler/<int:sid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_shift(sid: int):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM nobetler WHERE id = ?", (sid,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Vardiya bulunamadı."}), 404
        conn.execute("DELETE FROM nobetler WHERE id = ?", (sid,))
        add_log(conn, f"Vardiya silindi #{sid}", "Vardiya")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/izinler", methods=["POST"])
@require_auth()
def api_add_leave():
    data = request.get_json(silent=True) or {}
    user = request.current_user
    pid = int(data.get("personel_id") or user.get("personel_id") or 0)
    if not user["is_admin"] and user.get("personel_id") != pid:
        return jsonify({"ok": False, "error": "Yalnızca kendi izin talebinizi oluşturabilirsiniz."}), 403
    conn = get_db()
    try:
        p = conn.execute("SELECT ad_soyad FROM personeller WHERE id=?", (pid,)).fetchone()
        if not p:
            return jsonify({"ok": False, "error": "Personel bulunamadı."}), 404
        conn.execute(
            "INSERT INTO izin_talepleri (personel_id, izin_turu, baslangic_tarihi, bitis_tarihi, aciklama, durum, olusturma_tarihi) VALUES (?, ?, ?, ?, ?, 'Beklemede', ?)",
            (pid, (data.get("izin_turu") or "Yıllık izin").strip(), data.get("baslangic_tarihi", ""), data.get("bitis_tarihi", ""), (data.get("aciklama") or "").strip(), datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
        add_notification(conn, "İzin Talebi", f"{p['ad_soyad']} izin talebi oluşturdu.", "warning", "Admin")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/izinler/<int:lid>/durum", methods=["POST"])
@require_auth(admin_only=True)
def api_leave_status(lid: int):
    data = request.get_json(silent=True) or {}
    durum = (data.get("durum") or "").strip()
    if durum not in ALLOWED_LEAVE_STATUS:
        return jsonify({"ok": False, "error": "Geçersiz durum."}), 400
    conn = get_db()
    try:
        izin = conn.execute("SELECT i.*, p.ad_soyad FROM izin_talepleri i JOIN personeller p ON i.personel_id=p.id WHERE i.id=?", (lid,)).fetchone()
        if not izin:
            return jsonify({"ok": False, "error": "Kayıt bulunamadı."}), 404
        conn.execute("UPDATE izin_talepleri SET durum=?, red_gerekcesi=? WHERE id=?", (durum, (data.get("red_gerekcesi") or "").strip(), lid))
        if durum == "Onaylandı":
            conn.execute("UPDATE personeller SET uygunluk='İzinde' WHERE id=?", (izin["personel_id"],))
        add_notification(conn, f"İzin {durum}", f"{izin['ad_soyad']} izin talebi {durum.lower()}.", "success" if durum == "Onaylandı" else "danger", "Tümü")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/izinler/<int:lid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_leave(lid: int):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM izin_talepleri WHERE id = ?", (lid,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "İzin kaydı bulunamadı."}), 404
        conn.execute("DELETE FROM izin_talepleri WHERE id = ?", (lid,))
        add_log(conn, f"İzin kaydı silindi #{lid}", "İzin")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/puantaj", methods=["POST"])
@require_auth(admin_only=True)
def api_save_attendance():
    data = request.get_json(silent=True) or {}
    pid = int(data.get("personel_id") or 0)
    plan = float(data.get("planlanan_saat") or 160)
    gercek = float(data.get("gerceklesen_saat") or 160)
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO puantaj_kayitlari (personel_id, donem, devam_durumu, planlanan_saat, gerceklesen_saat, fazla_mesai_saat, izin_gun, aciklama, durum) VALUES (?, ?, ?, ?, ?, ?, 0, '', 'Onaylandı')",
            (pid, (data.get("donem") or "2026-12").strip(), (data.get("devam_durumu") or "Geldi").strip(), plan, gercek, round(max(0.0, gercek - plan), 2)),
        )
        add_log(conn, f"Puantaj eklendi (#{pid})", "Puantaj")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/puantaj/<int:aid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_attendance(aid: int):
    conn = get_db()
    try:
        row = conn.execute("SELECT id FROM puantaj_kayitlari WHERE id = ?", (aid,)).fetchone()
        if not row:
            return jsonify({"ok": False, "error": "Puantaj kaydı bulunamadı."}), 404
        conn.execute("DELETE FROM puantaj_kayitlari WHERE id = ?", (aid,))
        add_log(conn, f"Puantaj kaydı silindi #{aid}", "Puantaj")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/bildirimler/oku", methods=["POST"])
@require_auth()
def api_read_notifications():
    conn = get_db()
    try:
        conn.execute("UPDATE bildirimler SET okundu=1")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/kullanicilar", methods=["POST"])
@require_auth(admin_only=True)
def api_add_user():
    data = request.get_json(silent=True) or {}
    kadi = (data.get("kullanici_adi") or "").strip().lower()
    sifre = data.get("sifre") or ""
    ad = (data.get("ad_soyad") or "").strip()
    rol = (data.get("rol") or "Staff").strip()
    if rol not in ALLOWED_ROLES:
        rol = "Staff"
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO kullanicilar (kullanici_adi, sifre_hash, ad_soyad, rol, departman_ad, aktif) VALUES (?, ?, ?, ?, 'Acil Servis', 1)",
            (kadi, make_password_record(sifre), ad, rol),
        )
        add_log(conn, f"Kullanıcı eklendi: {kadi} ({rol})", "Güvenlik")
        conn.commit()
        return jsonify({"ok": True})
    except sqlite3.IntegrityError:
        return jsonify({"ok": False, "error": "Kullanıcı adı zaten mevcut."}), 400
    finally:
        conn.close()


@app.route("/api/kullanicilar/<int:uid>/rol", methods=["POST"])
@require_auth(admin_only=True)
def api_update_user_role(uid: int):
    data = request.get_json(silent=True) or {}
    rol = (data.get("rol") or "Staff").strip()
    if rol not in ALLOWED_ROLES:
        return jsonify({"ok": False, "error": "Geçersiz rol."}), 400
    conn = get_db()
    try:
        u = conn.execute("SELECT id, kullanici_adi, rol FROM kullanicilar WHERE id = ?", (uid,)).fetchone()
        if not u:
            return jsonify({"ok": False, "error": "Kullanıcı bulunamadı."}), 404
        conn.execute("UPDATE kullanicilar SET rol = ? WHERE id = ?", (rol, uid))
        add_log(conn, f"Kullanıcı rolü değişti: {u['kullanici_adi']} -> {rol}", "Güvenlik")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/kullanicilar/<int:uid>/toggle", methods=["POST"])
@require_auth(admin_only=True)
def api_toggle_user(uid: int):
    if uid == request.current_user["id"]:
        return jsonify({"ok": False, "error": "Kendi hesabınızı pasifleştiremezsiniz."}), 400
    conn = get_db()
    try:
        u = conn.execute("SELECT id, kullanici_adi, rol, aktif FROM kullanicilar WHERE id = ?", (uid,)).fetchone()
        if not u:
            return jsonify({"ok": False, "error": "Kullanıcı bulunamadı."}), 404
        yeni = 0 if u["aktif"] else 1
        if u["aktif"] and u["rol"] in ADMIN_ROLES:
            admin_sayisi = conn.execute(
                "SELECT COUNT(*) FROM kullanicilar WHERE aktif = 1 AND rol IN ('Admin','Yönetici','İK Uzmanı','Birim Sorumlusu')"
            ).fetchone()[0]
            if admin_sayisi <= 1:
                return jsonify({"ok": False, "error": "Sistemde en az bir aktif yönetici kalmalıdır."}), 400
        conn.execute("UPDATE kullanicilar SET aktif = ? WHERE id = ?", (yeni, uid))
        add_log(conn, f"Kullanıcı durumu değişti: {u['kullanici_adi']} -> {'Aktif' if yeni else 'Pasif'}", "Güvenlik")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/kullanicilar/<int:uid>", methods=["DELETE"])
@require_auth(admin_only=True)
def api_delete_user(uid: int):
    if uid == request.current_user["id"]:
        return jsonify({"ok": False, "error": "Kendi hesabınızı silemezsiniz."}), 400
    conn = get_db()
    try:
        u = conn.execute("SELECT id, kullanici_adi, rol FROM kullanicilar WHERE id = ?", (uid,)).fetchone()
        if not u:
            return jsonify({"ok": False, "error": "Kullanıcı bulunamadı."}), 404
        if u["rol"] in ADMIN_ROLES:
            admin_sayisi = conn.execute(
                "SELECT COUNT(*) FROM kullanicilar WHERE rol IN ('Admin','Yönetici','İK Uzmanı','Birim Sorumlusu')"
            ).fetchone()[0]
            if admin_sayisi <= 1:
                return jsonify({"ok": False, "error": "Son yönetici hesabı silinemez."}), 400
        conn.execute("DELETE FROM kullanicilar WHERE id = ?", (uid,))
        add_log(conn, f"Kullanıcı silindi: {u['kullanici_adi']}", "Güvenlik")
        conn.commit()
        return jsonify({"ok": True})
    finally:
        conn.close()


@app.route("/api/export/<rapor_tipi>", methods=["GET"])
@require_auth()
def api_export_report(rapor_tipi: str):
    fmt = (request.args.get("format") or "csv").lower()
    conn = get_db()
    try:
        buf = io.StringIO()
        writer = csv.writer(buf, delimiter=";" if fmt == "excel" else ",")
        if rapor_tipi == "vardiya":
            writer.writerow(["Personel", "Departman", "Tip", "Başlangıç", "Bitiş", "Durum"])
            for r in conn.execute("SELECT p.ad_soyad, n.departman_ad, n.vardiya_tipi, n.baslangic_zamani, n.bitis_zamani, n.durum FROM nobetler n JOIN personeller p ON n.personel_id=p.id"):
                writer.writerow(list(r))
        elif rapor_tipi == "izin":
            writer.writerow(["Personel", "Tür", "Başlangıç", "Bitiş", "Durum"])
            for r in conn.execute("SELECT p.ad_soyad, i.izin_turu, i.baslangic_tarihi, i.bitis_tarihi, i.durum FROM izin_talepleri i JOIN personeller p ON i.personel_id=p.id"):
                writer.writerow(list(r))
        elif rapor_tipi == "puantaj":
            writer.writerow(["Personel", "Dönem", "Devam", "Saat", "Fazla Mesai"])
            for r in conn.execute("SELECT p.ad_soyad, pu.donem, pu.devam_durumu, pu.gerceklesen_saat, pu.fazla_mesai_saat FROM puantaj_kayitlari pu JOIN personeller p ON pu.personel_id=p.id"):
                writer.writerow(list(r))
        else:
            writer.writerow(["Sicil", "Ad Soyad", "Unvan", "Departman", "Telefon", "Durum"])
            for r in conn.execute("SELECT p.sicil_no, p.ad_soyad, p.unvan, COALESCE(d.ad,'-'), p.telefon, p.uygunluk FROM personeller p LEFT JOIN departmanlar d ON p.departman_id=d.id"):
                writer.writerow(list(r))
        resp = Response("\ufeff" + buf.getvalue(), mimetype="text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = f'attachment; filename="hospion_{rapor_tipi}_{fmt}.csv"'
        return resp
    finally:
        conn.close()


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)