from functools import wraps
from urllib.parse import urlparse
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    abort,
)
from dotenv import load_dotenv
from decimal import Decimal, InvalidOperation
from datetime import datetime
import hmac
import os
import re
import secrets
import uuid
import pyodbc

from payment import DemoPaymentProvider

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY") or "kitapci-gelistirme-anahtari"

# Oturum ve çerez güvenliği
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("SESSION_COOKIE_SECURE", "0") == "1"

# Görsel yükleme ayarları
app.config["UPLOAD_FOLDER"] = os.path.join(app.static_folder, "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}
ADMIN_ROLES = {"yönetici", "yonetici", "admin"}
SIPARIS_DURUMLARI = [
    "Onay Bekliyor",
    "Ödeme Bekliyor",
    "Ödendi",
    "Hazırlanıyor",
    "Kargoda",
    "Teslim Edildi",
    "İptal Edildi",
]
IPTAL_EDILEBILIR_DURUMLAR = {"Onay Bekliyor", "Ödeme Bekliyor", "Ödendi"}

payment_provider = DemoPaymentProvider()


# ==========================================
# GÜVENLİK VE YARDIMCI FONKSİYONLAR
# ==========================================

def is_admin_role(rol):
    return (rol or "").strip().casefold() in ADMIN_ROLES


def get_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["_csrf_token"] = token
    return token


def is_safe_redirect_url(target):
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


def format_datetime(value, with_time=True):
    if not value:
        return "Belirtilmemiş"
    if hasattr(value, "strftime"):
        return value.strftime("%d.%m.%Y %H:%M" if with_time else "%d.%m.%Y")
    return str(value)


def siparis_durum_sinifi(durum):
    key = (durum or "").strip().casefold()
    mapping = {
        "onay bekliyor": "status-pending",
        "ödeme bekliyor": "status-pending",
        "ödendi": "status-paid",
        "hazırlanıyor": "status-preparing",
        "kargoda": "status-shipping",
        "teslim edildi": "status-delivered",
        "iptal edildi": "status-cancelled",
    }
    return mapping.get(key, "status-default")


def is_valid_image_bytes(file_storage, extension):
    header = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    if not header:
        return False
    if extension in ("jpg", "jpeg"):
        return header.startswith(b"\xff\xd8\xff")
    if extension == "png":
        return header.startswith(b"\x89PNG\r\n\x1a\n")
    if extension == "webp":
        return len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP"
    return False


def is_safe_cover_url(url):
    if not url:
        return True
    parsed = urlparse(url)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc) and len(url) <= 500


def save_uploaded_cover(kapak_file):
    """Yüklenen kapak dosyasını doğrular ve uploads klasörüne kaydeder."""
    if not kapak_file or not kapak_file.filename:
        return None, None

    guvenli_ad = secure_filename(kapak_file.filename)
    uzanti = os.path.splitext(guvenli_ad)[1].lower().lstrip(".")

    if uzanti not in ALLOWED_EXTENSIONS:
        raise ValueError("Sadece JPG, JPEG, PNG ve WEBP görselleri yükleyebilirsiniz.")

    if not is_valid_image_bytes(kapak_file, uzanti):
        raise ValueError("Yüklenen dosya geçerli bir görsel biçiminde değil.")

    dosya_adi = f"{uuid.uuid4().hex}.{uzanti}"
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    saved_path = os.path.join(app.config["UPLOAD_FOLDER"], dosya_adi)
    kapak_file.save(saved_path)
    return f"uploads/{dosya_adi}", saved_path


def remove_local_cover(cover_path):
    """Yalnızca static/uploads içindeki yerel kapak dosyasını güvenle siler."""
    if not cover_path or not cover_path.startswith("uploads/"):
        return
    filename = os.path.basename(cover_path)
    full_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if os.path.isfile(full_path):
        try:
            os.remove(full_path)
        except OSError:
            app.logger.warning("Eski kapak dosyası silinemedi: %s", full_path)


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        session_token = session.get("_csrf_token")
        sent_token = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not session_token or not sent_token or not hmac.compare_digest(str(session_token), str(sent_token)):
            abort(400, description="Güvenlik doğrulaması (CSRF) başarısız. Lütfen sayfayı yenileyip tekrar deneyin.")


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


@app.context_processor
def genel_sablon_bilgisi():
    sepet = session.get("sepet", {})
    rol = session.get("kullanici_rol")
    return {
        "sepet_adet": sum(int(x) for x in sepet.values()),
        "kullanici_id": session.get("kullanici_id"),
        "kullanici_adi": session.get("kullanici_adi"),
        "kullanici_rol": rol,
        "is_admin": is_admin_role(rol),
        "csrf_token": get_csrf_token(),
        "durum_sinifi": siparis_durum_sinifi,
        "siparis_durumlari": SIPARIS_DURUMLARI,
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("kullanici_id"):
            flash("Bu sayfayı görüntülemek için giriş yapmalısınız.", "error")
            next_url = request.full_path.rstrip("?") if request.method == "GET" else None
            if next_url and is_safe_redirect_url(next_url):
                return redirect(url_for("giris", next=next_url))
            return redirect(url_for("giris"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        kullanici_id = session.get("kullanici_id")
        if not kullanici_id:
            flash("Yönetici paneline erişmek için yönetici hesabıyla giriş yapmalısınız.", "error")
            next_url = request.full_path.rstrip("?") if request.method == "GET" else None
            if next_url and is_safe_redirect_url(next_url):
                return redirect(url_for("giris", next=next_url))
            return redirect(url_for("giris"))

        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT AdSoyad, Rol FROM Kullanicilar WHERE KullaniciID = ?",
                kullanici_id,
            )
            row = cursor.fetchone()
        except Exception:
            app.logger.exception("Yönetici yetki doğrulaması başarısız.")
            flash("Yetki doğrulaması sırasında veritabanı hatası oluştu.", "error")
            return redirect(url_for("index"))
        finally:
            if conn:
                conn.close()

        if not row:
            session.pop("kullanici_id", None)
            session.pop("kullanici_adi", None)
            session.pop("kullanici_rol", None)
            flash("Hesabınız bulunamadı. Lütfen tekrar giriş yapın.", "error")
            return redirect(url_for("giris"))

        session["kullanici_adi"] = row[0]
        session["kullanici_rol"] = row[1]

        if not is_admin_role(row[1]):
            flash("Bu alana erişim için yönetici yetkisi gereklidir.", "error")
            return redirect(url_for("index"))

        return view(*args, **kwargs)
    return wrapped


# ==========================================
# VERİTABANI BAĞLANTISI
# ==========================================

def get_db_connection():
    connection_string = os.getenv("DB_CONNECTION_STRING")
    if not connection_string:
        raise RuntimeError("Veritabanı bağlantı bilgisi bulunamadı.")
    return pyodbc.connect(connection_string, timeout=5)


def get_form_options(cursor):
    cursor.execute("""
        SELECT KategoriID, KategoriAdi
        FROM Kategoriler
        ORDER BY KategoriAdi
    """)
    kategoriler = cursor.fetchall()

    cursor.execute("""
        SELECT YazarID, YazarAdi
        FROM Yazarlar
        ORDER BY YazarAdi
    """)
    yazarlar = cursor.fetchall()

    cursor.execute("""
        SELECT YayineviID, YayineviAdi
        FROM Yayinevleri
        ORDER BY YayineviAdi
    """)
    yayinevleri = cursor.fetchall()

    return kategoriler, yazarlar, yayinevleri


# ==========================================
# ANA SAYFA - ARAMA - SIRALAMA - SAYFALAMA
# ==========================================

@app.route("/")
def index():
    conn = None
    books = []
    db_error = False

    search = request.args.get("search", "").strip()
    sort = request.args.get("sort", "title_asc")

    sort_options = {
        "title_asc": "k.KitapAdi ASC",
        "price_asc": "k.Fiyat ASC, k.KitapAdi ASC",
        "price_desc": "k.Fiyat DESC, k.KitapAdi ASC",
    }

    if sort not in sort_options:
        sort = "title_asc"

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    page_size = 16
    total_books = 0
    total_pages = 1
    son_siparislerim = []
    toplam_siparisim = 0

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        if session.get("kullanici_id"):
            cursor.execute(
                "SELECT COUNT(*) FROM Siparisler WHERE KullaniciID = ?",
                session["kullanici_id"],
            )
            toplam_siparisim = cursor.fetchone()[0]

            cursor.execute("""
                SELECT TOP 3
                    s.SiparisID,
                    s.SiparisTarihi,
                    s.ToplamTutar,
                    s.Durum,
                    (SELECT ISNULL(SUM(sd.Adet), 0) FROM SiparisDetaylari sd WHERE sd.SiparisID = s.SiparisID) AS ToplamAdet
                FROM Siparisler s
                WHERE s.KullaniciID = ?
                ORDER BY s.SiparisTarihi DESC, s.SiparisID DESC
            """, session["kullanici_id"])
            for srow in cursor.fetchall():
                son_siparislerim.append({
                    "id": srow[0],
                    "date": format_datetime(srow[1]),
                    "total": Decimal(str(srow[2] or 0)),
                    "status": srow[3] or "Onay Bekliyor",
                    "item_count": srow[4] or 0,
                })

        where_clause = ""
        params = []

        if search:
            where_clause = """
                WHERE (
                    k.KitapAdi LIKE ?
                    OR y.YazarAdi LIKE ?
                    OR ISNULL(k.ISBN, '') LIKE ?
                )
            """
            search_value = f"%{search}%"
            params = [search_value, search_value, search_value]

        cursor.execute(f"""
            SELECT COUNT(*)
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            INNER JOIN Kategoriler kat ON k.KategoriID = kat.KategoriID
            INNER JOIN Yayinevleri yay ON k.YayineviID = yay.YayineviID
            {where_clause}
        """, *params)

        total_books = cursor.fetchone()[0]
        total_pages = max(1, (total_books + page_size - 1) // page_size)
        page = min(page, total_pages)
        offset = (page - 1) * page_size

        cursor.execute(f"""
            SELECT
                k.KitapID,
                k.KitapAdi,
                y.YazarAdi,
                kat.KategoriAdi,
                yay.YayineviAdi,
                k.Fiyat,
                k.StokMiktari,
                k.KapakResmi
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            INNER JOIN Kategoriler kat ON k.KategoriID = kat.KategoriID
            INNER JOIN Yayinevleri yay ON k.YayineviID = yay.YayineviID
            {where_clause}
            ORDER BY {sort_options[sort]}
            OFFSET ? ROWS
            FETCH NEXT ? ROWS ONLY
        """, *(params + [offset, page_size]))

        for row in cursor.fetchall():
            books.append({
                "id": row[0],
                "title": row[1],
                "author": row[2],
                "category": row[3],
                "publisher": row[4],
                "price": f"{row[5]:.2f}" if row[5] is not None else "0.00",
                "stock": row[6] or 0,
                "cover": row[7],
            })

    except Exception:
        app.logger.exception("Ana sayfa yüklenemedi.")
        db_error = True
    finally:
        if conn:
            conn.close()

    return render_template(
        "index.html",
        books=books,
        db_error=db_error,
        search=search,
        sort=sort,
        page=page,
        total_pages=total_pages,
        total_books=total_books,
        son_siparislerim=son_siparislerim,
        toplam_siparisim=toplam_siparisim,
    )


# ==========================================
# KİTAP DETAY SAYFASI
# ==========================================

@app.route("/kitap/<int:kitap_id>")
def kitap_detay(kitap_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                k.KitapID,
                k.KitapAdi,
                y.YazarAdi,
                kat.KategoriAdi,
                yay.YayineviAdi,
                k.Fiyat,
                k.StokMiktari,
                k.KapakResmi,
                k.ISBN,
                k.Aciklama,
                k.YayinTarihi
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            INNER JOIN Kategoriler kat ON k.KategoriID = kat.KategoriID
            INNER JOIN Yayinevleri yay ON k.YayineviID = yay.YayineviID
            WHERE k.KitapID = ?
        """, kitap_id)

        row = cursor.fetchone()
        if not row:
            return "Kitap bulunamadı.", 404

        book = {
            "id": row[0],
            "title": row[1],
            "author": row[2],
            "category": row[3],
            "publisher": row[4],
            "price": f"{row[5]:.2f}" if row[5] is not None else "0.00",
            "stock": row[6] or 0,
            "cover": row[7],
            "isbn": row[8] or "Belirtilmemiş",
            "description": row[9] or "Bu kitap için henüz açıklama eklenmemiş.",
            "publish_date": format_datetime(row[10], with_time=False),
        }

        return render_template("kitap_detay.html", book=book)

    except Exception:
        app.logger.exception("Kitap detay sayfası yüklenemedi.")
        return "Kitap detay sayfası yüklenirken hata oluştu.", 500
    finally:
        if conn:
            conn.close()


# ==========================================
# SEPET İŞLEMLERİ
# ==========================================

@app.route("/sepet/ekle/<int:kitap_id>", methods=["POST"])
def sepete_ekle(kitap_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT StokMiktari FROM Kitaplar WHERE KitapID = ?", kitap_id)
        row = cursor.fetchone()

        if not row:
            flash("Kitap bulunamadı.", "error")
            return redirect(url_for("index"))

        stok = row[0] or 0
        if stok <= 0:
            flash("Bu kitap stokta bulunmuyor.", "error")
            return redirect(url_for("kitap_detay", kitap_id=kitap_id))

        sepet = session.get("sepet", {})
        kitap_key = str(kitap_id)
        mevcut_miktar = int(sepet.get(kitap_key, 0))

        if mevcut_miktar >= stok:
            flash("Stoktaki maksimum miktara ulaştınız.", "error")
        else:
            sepet[kitap_key] = mevcut_miktar + 1
            session["sepet"] = sepet
            session.modified = True
            flash("Kitap sepetinize eklendi!", "success")

        return redirect(url_for("kitap_detay", kitap_id=kitap_id))

    except Exception:
        app.logger.exception("Sepete ekleme hatası.")
        flash("Kitap sepete eklenemedi.", "error")
        return redirect(url_for("index"))
    finally:
        if conn:
            conn.close()


@app.route("/sepet")
def sepet():
    conn = None
    sepet_urunleri = []
    toplam_tutar = Decimal("0.00")

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        sepet_data = session.get("sepet", {})
        guncel_sepet = {}

        for kitap_id, miktar in sepet_data.items():
            try:
                kitap_id_int = int(kitap_id)
                miktar_int = int(miktar)
            except (ValueError, TypeError):
                continue

            cursor.execute("""
                SELECT
                    k.KitapID,
                    k.KitapAdi,
                    y.YazarAdi,
                    k.Fiyat,
                    k.StokMiktari,
                    k.KapakResmi
                FROM Kitaplar k
                INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
                WHERE k.KitapID = ?
            """, kitap_id_int)

            row = cursor.fetchone()
            if not row:
                continue

            stok = row[4] or 0
            if stok <= 0:
                continue

            miktar_int = min(miktar_int, int(stok))
            if miktar_int <= 0:
                continue

            fiyat = Decimal(str(row[3] or 0))
            ara_toplam = fiyat * miktar_int
            toplam_tutar += ara_toplam
            guncel_sepet[str(row[0])] = miktar_int

            sepet_urunleri.append({
                "id": row[0],
                "title": row[1],
                "author": row[2],
                "price": fiyat,
                "stock": stok,
                "cover": row[5],
                "quantity": miktar_int,
                "subtotal": ara_toplam,
            })

        session["sepet"] = guncel_sepet

    except Exception:
        app.logger.exception("Sepet yüklenemedi.")
        flash("Sepet yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "sepet.html",
        sepet_urunleri=sepet_urunleri,
        toplam_tutar=toplam_tutar,
    )


@app.route("/sepet/guncelle/<int:kitap_id>", methods=["POST"])
def sepet_guncelle(kitap_id):
    conn = None
    try:
        miktar = int(request.form.get("miktar", 1))
        sepet_data = session.get("sepet", {})
        kitap_key = str(kitap_id)

        if kitap_key not in sepet_data:
            return redirect(url_for("sepet"))

        if miktar <= 0:
            sepet_data.pop(kitap_key, None)
            flash("Kitap sepetten kaldırıldı.", "success")
        else:
            conn = get_db_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT StokMiktari FROM Kitaplar WHERE KitapID = ?", kitap_id)
            row = cursor.fetchone()

            if not row or (row[0] or 0) <= 0:
                sepet_data.pop(kitap_key, None)
                flash("Kitap stokta bulunmuyor.", "error")
            elif miktar > row[0]:
                sepet_data[kitap_key] = int(row[0])
                flash("Miktar mevcut stokla sınırlandırıldı.", "error")
            else:
                sepet_data[kitap_key] = miktar
                flash("Sepet güncellendi.", "success")

        session["sepet"] = sepet_data
        session.modified = True

    except ValueError:
        flash("Geçersiz miktar.", "error")
    except Exception:
        app.logger.exception("Sepet güncelleme hatası.")
        flash("Sepet güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("sepet"))


@app.route("/sepet/sil/<int:kitap_id>", methods=["POST"])
def sepet_sil(kitap_id):
    sepet_data = session.get("sepet", {})
    sepet_data.pop(str(kitap_id), None)
    session["sepet"] = sepet_data
    session.modified = True
    flash("Kitap sepetten kaldırıldı.", "success")
    return redirect(url_for("sepet"))


# ==========================================
# ÜYELİK VE GİRİŞ İŞLEMLERİ
# ==========================================

@app.route("/kayit", methods=["GET", "POST"])
def kayit_ol():
    if request.method == "POST":
        ad_soyad = request.form.get("ad_soyad", "").strip()
        email = request.form.get("email", "").strip().lower()
        sifre = request.form.get("sifre", "")
        sifre_tekrar = request.form.get("sifre_tekrar", "")

        if not ad_soyad or not email or not sifre:
            flash("Bütün alanları doldurun.", "error")
            return render_template("kayit.html")

        if len(ad_soyad) > 100 or "@" not in email or len(email) > 100:
            flash("Ad soyad veya e-posta bilgisi geçersiz.", "error")
            return render_template("kayit.html")

        if len(sifre) < 8:
            flash("Şifreniz en az 8 karakter olmalıdır.", "error")
            return render_template("kayit.html")

        if sifre != sifre_tekrar:
            flash("Şifreler eşleşmiyor.", "error")
            return render_template("kayit.html")

        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()

            cursor.execute("SELECT KullaniciID FROM Kullanicilar WHERE Email = ?", email)
            if cursor.fetchone():
                flash("Bu e-posta adresi zaten kayıtlı.", "error")
                return render_template("kayit.html")

            sifre_hash = generate_password_hash(sifre)

            cursor.execute("""
                INSERT INTO Kullanicilar (AdSoyad, Email, Sifre)
                OUTPUT INSERTED.KullaniciID, INSERTED.Rol
                VALUES (?, ?, ?)
            """, ad_soyad, email, sifre_hash)

            row = cursor.fetchone()
            kullanici_id = row[0]
            rol = row[1] or "Müşteri"
            conn.commit()

            session["kullanici_id"] = kullanici_id
            session["kullanici_adi"] = ad_soyad
            session["kullanici_rol"] = rol
            session["_csrf_token"] = secrets.token_hex(32)

            flash("Üyeliğiniz başarıyla oluşturuldu!", "success")
            return redirect(url_for("index"))

        except Exception:
            if conn:
                conn.rollback()
            app.logger.exception("Üyelik oluşturma hatası.")
            flash("Kayıt oluşturulamadı. Bilgilerinizi kontrol edin.", "error")
        finally:
            if conn:
                conn.close()

    return render_template("kayit.html")


@app.route("/giris", methods=["GET", "POST"])
def giris():
    next_url = request.args.get("next") or request.form.get("next") or ""

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        sifre = request.form.get("sifre", "")

        conn = None
        try:
            conn = get_db_connection()
            cursor = conn.cursor()

            cursor.execute("""
                SELECT KullaniciID, AdSoyad, Sifre, Rol
                FROM Kullanicilar
                WHERE Email = ?
            """, email)

            row = cursor.fetchone()
            if not row:
                flash("E-posta veya şifre hatalı.", "error")
                return render_template("giris.html", next_url=next_url)

            try:
                sifre_dogru = check_password_hash(row[2], sifre)
            except (ValueError, TypeError):
                sifre_dogru = False

            if not sifre_dogru:
                flash("E-posta veya şifre hatalı.", "error")
                return render_template("giris.html", next_url=next_url)

            session["kullanici_id"] = row[0]
            session["kullanici_adi"] = row[1]
            session["kullanici_rol"] = row[3] or "Müşteri"
            session["_csrf_token"] = secrets.token_hex(32)

            flash("Başarıyla giriş yaptınız.", "success")
            if is_safe_redirect_url(next_url):
                return redirect(next_url)
            if is_admin_role(row[3]):
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("index"))

        except Exception:
            app.logger.exception("Giriş işlemi hatası.")
            flash("Giriş sırasında bir hata oluştu.", "error")
        finally:
            if conn:
                conn.close()

    return render_template("giris.html", next_url=next_url)


@app.route("/cikis", methods=["POST"])
def cikis():
    session.pop("kullanici_id", None)
    session.pop("kullanici_adi", None)
    session.pop("kullanici_rol", None)
    session["_csrf_token"] = secrets.token_hex(32)
    flash("Çıkış yaptınız.", "success")
    return redirect(url_for("index"))


# ==========================================
# SİPARİŞ TAMAMLAMA VE DEMO ÖDEME
# ==========================================

def siparis_sepetini_hazirla(cursor, sepet_data):
    if not sepet_data:
        raise ValueError("Sepetiniz boş.")

    urunler = []
    toplam = Decimal("0.00")

    for kitap_id, miktar in sepet_data.items():
        try:
            kitap_id = int(kitap_id)
            miktar = int(miktar)
        except (ValueError, TypeError):
            raise ValueError("Sepette geçersiz ürün bilgisi var.")

        if miktar <= 0:
            raise ValueError("Ürün miktarı geçersiz.")

        cursor.execute("""
            SELECT KitapID, KitapAdi, Fiyat, StokMiktari
            FROM Kitaplar
            WHERE KitapID = ?
        """, kitap_id)

        row = cursor.fetchone()
        if not row:
            raise ValueError("Sepetinizdeki bir kitap artık bulunmuyor.")

        stok = int(row[3] or 0)
        if stok < miktar:
            raise ValueError(
                f"{row[1]} için yeterli stok bulunmuyor. Mevcut stok: {stok}"
            )

        fiyat = Decimal(str(row[2] or 0))
        ara_toplam = fiyat * miktar
        toplam += ara_toplam

        urunler.append({
            "id": row[0],
            "title": row[1],
            "price": fiyat,
            "quantity": miktar,
            "subtotal": ara_toplam,
        })

    return urunler, toplam


@app.route("/siparis/tamamla", methods=["GET", "POST"])
@login_required
def siparis_tamamla():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        sepet_data = session.get("sepet", {})
        urunler, toplam = siparis_sepetini_hazirla(cursor, sepet_data)

        if request.method == "GET":
            return render_template(
                "siparis_tamamla.html",
                urunler=urunler,
                toplam=toplam,
                form_data={},
            )

        adres = request.form.get("teslimat_adresi", "").strip()
        telefon = request.form.get("teslimat_telefonu", "").strip()
        odeme_yontemi = request.form.get("odeme_yontemi", "").strip()

        if not adres or len(adres) > 500:
            raise ValueError("Geçerli bir teslimat adresi girin (en fazla 500 karakter).")

        if not telefon or len(telefon) > 20 or not re.match(r"^[0-9+\-\s()]{7,20}$", telefon):
            raise ValueError("Geçerli bir telefon numarası girin (örn. 05XX XXX XX XX).")

        odeme_sonucu = payment_provider.process(odeme_yontemi, toplam, request.form)

        # 1. Sipariş oluştur
        cursor.execute("""
            INSERT INTO Siparisler
            (
                KullaniciID,
                SiparisTarihi,
                ToplamTutar,
                Durum,
                TeslimatAdresi,
                TeslimatTelefonu
            )
            OUTPUT INSERTED.SiparisID
            VALUES (?, GETDATE(), 0, ?, ?, ?)
        """,
            session["kullanici_id"],
            odeme_sonucu.initial_order_status,
            adres,
            telefon,
        )

        siparis_id = cursor.fetchone()[0]

        # 2. Sipariş detaylarını ekle (trigger stok düşürür ve ToplamTutar'ı hesaplar)
        for urun in urunler:
            cursor.execute("""
                INSERT INTO SiparisDetaylari (SiparisID, KitapID, Adet, BirimFiyati)
                VALUES (?, ?, ?, ?)
            """,
                siparis_id,
                urun["id"],
                urun["quantity"],
                urun["price"],
            )

        cursor.execute(
            "SELECT ToplamTutar FROM Siparisler WHERE SiparisID = ?",
            siparis_id,
        )
        toplam_tutar = cursor.fetchone()[0]

        # 3. Ödeme kaydı (Kart veya Havale demo ödemesinde trigger durumu 'Ödendi' yapar)
        if odeme_sonucu.record_payment:
            cursor.execute("""
                INSERT INTO Odemeler (SiparisID, OdemeTarihi, OdemeYontemi, OdenenTutar)
                VALUES (?, GETDATE(), ?, ?)
            """,
                siparis_id,
                odeme_sonucu.payment_method_label,
                toplam_tutar,
            )

        conn.commit()

        session["sepet"] = {}
        session.modified = True
        flash(odeme_sonucu.message, "success")

        return redirect(url_for("siparis_basarili", siparis_id=siparis_id))

    except ValueError as error:
        if conn:
            conn.rollback()
        flash(str(error), "error")
        if request.method == "POST":
            try:
                # Hata durumunda formu verileriyle tekrar göster
                conn2 = get_db_connection()
                cur2 = conn2.cursor()
                urunler2, toplam2 = siparis_sepetini_hazirla(cur2, session.get("sepet", {}))
                conn2.close()
                return render_template(
                    "siparis_tamamla.html",
                    urunler=urunler2,
                    toplam=toplam2,
                    form_data=request.form,
                )
            except Exception:
                return redirect(url_for("sepet"))
        return redirect(url_for("sepet"))

    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Sipariş oluşturulamadı.")
        flash("Sipariş oluşturulamadı. Stok ve veritabanı bilgilerini kontrol edin.", "error")
        return redirect(url_for("sepet"))
    finally:
        if conn:
            conn.close()


@app.route("/siparis/basarili/<int:siparis_id>")
@login_required
def siparis_basarili(siparis_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT SiparisID, SiparisTarihi, ToplamTutar, Durum, TeslimatAdresi, TeslimatTelefonu
            FROM Siparisler
            WHERE SiparisID = ? AND KullaniciID = ?
        """, siparis_id, session["kullanici_id"])

        row = cursor.fetchone()
        if not row:
            return "Sipariş bulunamadı.", 404

        cursor.execute("""
            SELECT TOP 1 OdemeYontemi
            FROM Odemeler
            WHERE SiparisID = ?
            ORDER BY OdemeID DESC
        """, siparis_id)
        odeme_row = cursor.fetchone()

        siparis = {
            "id": row[0],
            "date": format_datetime(row[1]),
            "total": row[2],
            "status": row[3],
            "address": row[4] or "Belirtilmemiş",
            "phone": row[5] or "Belirtilmemiş",
            "payment_method": odeme_row[0] if odeme_row else "Kapıda Ödeme (Demo)",
        }

        return render_template("siparis_basarili.html", siparis=siparis)

    except Exception:
        app.logger.exception("Sipariş bilgisi alınamadı.")
        return "Sipariş bilgisi alınamadı.", 500
    finally:
        if conn:
            conn.close()


# ==========================================
# SİPARİŞLERİM SAYFASI (MÜŞTERİ)
# ==========================================

@app.route("/siparislerim")
@login_required
def siparislerim():
    conn = None
    siparis_listesi = []
    ozet = {
        "toplam_siparis": 0,
        "toplam_harcama": Decimal("0.00"),
        "aktif_siparis": 0,
        "teslim_edilen": 0,
    }

    durum_filtre = request.args.get("durum", "").strip()

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # Özet istatistikler (filtre olmadan kullanıcının tüm siparişleri)
        cursor.execute("""
            SELECT Durum, ToplamTutar
            FROM Siparisler
            WHERE KullaniciID = ?
        """, session["kullanici_id"])

        for row in cursor.fetchall():
            durum_val = row[0] or ""
            tutar_val = Decimal(str(row[1] or 0))
            ozet["toplam_siparis"] += 1
            if durum_val != "İptal Edildi":
                ozet["toplam_harcama"] += tutar_val
            if durum_val == "Teslim Edildi":
                ozet["teslim_edilen"] += 1
            elif durum_val != "İptal Edildi":
                ozet["aktif_siparis"] += 1

        query = """
            SELECT
                s.SiparisID,
                s.SiparisTarihi,
                s.ToplamTutar,
                s.Durum,
                s.TeslimatAdresi,
                s.TeslimatTelefonu,
                (SELECT TOP 1 o.OdemeYontemi FROM Odemeler o WHERE o.SiparisID = s.SiparisID ORDER BY o.OdemeID DESC) AS OdemeYontemi
            FROM Siparisler s
            WHERE s.KullaniciID = ?
        """
        params = [session["kullanici_id"]]

        if durum_filtre and durum_filtre in SIPARIS_DURUMLARI:
            query += " AND s.Durum = ?"
            params.append(durum_filtre)

        query += " ORDER BY s.SiparisTarihi DESC, s.SiparisID DESC"

        cursor.execute(query, *params)
        siparis_rows = cursor.fetchall()

        for row in siparis_rows:
            siparis_id = row[0]
            cursor.execute("""
                SELECT
                    sd.KitapID,
                    k.KitapAdi,
                    y.YazarAdi,
                    k.KapakResmi,
                    sd.Adet,
                    sd.BirimFiyati
                FROM SiparisDetaylari sd
                INNER JOIN Kitaplar k ON sd.KitapID = k.KitapID
                INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
                WHERE sd.SiparisID = ?
                ORDER BY sd.SiparisDetayID ASC
            """, siparis_id)

            kalemler = []
            toplam_adet = 0
            for item in cursor.fetchall():
                adet = int(item[4] or 0)
                birim = Decimal(str(item[5] or 0))
                toplam_adet += adet
                kalemler.append({
                    "book_id": item[0],
                    "title": item[1],
                    "author": item[2],
                    "cover": item[3],
                    "quantity": adet,
                    "unit_price": birim,
                    "subtotal": birim * adet,
                })

            siparis_listesi.append({
                "id": siparis_id,
                "date": format_datetime(row[1]),
                "total": Decimal(str(row[2] or 0)),
                "status": row[3] or "Onay Bekliyor",
                "address": row[4] or "Belirtilmemiş",
                "phone": row[5] or "Belirtilmemiş",
                "payment_method": row[6] or "Kapıda Ödeme (Demo)",
                "kalemler": kalemler,
                "item_count": toplam_adet,
                "can_cancel": (row[3] or "") in IPTAL_EDILEBILIR_DURUMLAR,
            })

    except Exception:
        app.logger.exception("Siparişlerim sayfası yüklenemedi.")
        flash("Siparişleriniz yüklenirken bir hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "siparislerim.html",
        siparisler=siparis_listesi,
        ozet=ozet,
        durum_filtre=durum_filtre,
    )


@app.route("/siparislerim/<int:siparis_id>")
@login_required
def siparis_detay(siparis_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        # IDOR koruması: yalnızca kendi siparişini veya yönetici görebilir
        if is_admin_role(session.get("kullanici_rol")):
            cursor.execute("""
                SELECT
                    s.SiparisID, s.KullaniciID, u.AdSoyad, u.Email,
                    s.SiparisTarihi, s.ToplamTutar, s.Durum,
                    s.TeslimatAdresi, s.TeslimatTelefonu
                FROM Siparisler s
                INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
                WHERE s.SiparisID = ?
            """, siparis_id)
        else:
            cursor.execute("""
                SELECT
                    s.SiparisID, s.KullaniciID, u.AdSoyad, u.Email,
                    s.SiparisTarihi, s.ToplamTutar, s.Durum,
                    s.TeslimatAdresi, s.TeslimatTelefonu
                FROM Siparisler s
                INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
                WHERE s.SiparisID = ? AND s.KullaniciID = ?
            """, siparis_id, session["kullanici_id"])

        row = cursor.fetchone()
        if not row:
            flash("Sipariş bulunamadı veya bu siparişi görüntüleme yetkiniz yok.", "error")
            return redirect(url_for("siparislerim"))

        cursor.execute("""
            SELECT
                sd.KitapID, k.KitapAdi, y.YazarAdi, k.KapakResmi,
                sd.Adet, sd.BirimFiyati
            FROM SiparisDetaylari sd
            INNER JOIN Kitaplar k ON sd.KitapID = k.KitapID
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            WHERE sd.SiparisID = ?
            ORDER BY sd.SiparisDetayID ASC
        """, siparis_id)

        kalemler = []
        for item in cursor.fetchall():
            adet = int(item[4] or 0)
            birim = Decimal(str(item[5] or 0))
            kalemler.append({
                "book_id": item[0],
                "title": item[1],
                "author": item[2],
                "cover": item[3],
                "quantity": adet,
                "unit_price": birim,
                "subtotal": birim * adet,
            })

        cursor.execute("""
            SELECT OdemeID, OdemeTarihi, OdemeYontemi, OdenenTutar
            FROM Odemeler
            WHERE SiparisID = ?
            ORDER BY OdemeID DESC
        """, siparis_id)

        odemeler = [
            {
                "id": p[0],
                "date": format_datetime(p[1]),
                "method": p[2],
                "amount": Decimal(str(p[3] or 0)),
            }
            for p in cursor.fetchall()
        ]

        siparis = {
            "id": row[0],
            "user_id": row[1],
            "customer_name": row[2],
            "customer_email": row[3],
            "date": format_datetime(row[4]),
            "total": Decimal(str(row[5] or 0)),
            "status": row[6] or "Onay Bekliyor",
            "address": row[7] or "Belirtilmemiş",
            "phone": row[8] or "Belirtilmemiş",
            "kalemler": kalemler,
            "payments": odemeler,
            "can_cancel": (row[6] or "") in IPTAL_EDILEBILIR_DURUMLAR and row[1] == session["kullanici_id"],
        }

        return render_template("siparis_detay.html", siparis=siparis)

    except Exception:
        app.logger.exception("Sipariş detayı yüklenemedi.")
        flash("Sipariş detayları alınamadı.", "error")
        return redirect(url_for("siparislerim"))
    finally:
        if conn:
            conn.close()


@app.route("/siparislerim/<int:siparis_id>/iptal", methods=["POST"])
@login_required
def siparis_iptal(siparis_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT Durum
            FROM Siparisler
            WHERE SiparisID = ? AND KullaniciID = ?
        """, siparis_id, session["kullanici_id"])

        row = cursor.fetchone()
        if not row:
            flash("Sipariş bulunamadı.", "error")
            return redirect(url_for("siparislerim"))

        mevcut_durum = row[0] or ""
        if mevcut_durum not in IPTAL_EDILEBILIR_DURUMLAR:
            flash(f"'{mevcut_durum}' durumundaki sipariş iptal edilemez.", "error")
            return redirect(url_for("siparis_detay", siparis_id=siparis_id))

        cursor.execute(
            "UPDATE Siparisler SET Durum = N'İptal Edildi' WHERE SiparisID = ?",
            siparis_id,
        )

        # Stokları geri iade et
        cursor.execute("""
            UPDATE k
            SET k.StokMiktari = k.StokMiktari + sd.Adet
            FROM Kitaplar k
            INNER JOIN SiparisDetaylari sd ON k.KitapID = sd.KitapID
            WHERE sd.SiparisID = ?
        """, siparis_id)

        conn.commit()
        flash(f"#{siparis_id} numaralı siparişiniz iptal edildi ve ürün stokları iade edildi.", "success")

    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Sipariş iptal hatası.")
        flash("Sipariş iptal edilirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("siparislerim"))


# ==========================================
# YÖNETİCİ PANELİ - GENEL BAKIŞ (DASHBOARD)
# ==========================================

@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = None
    stats = {
        "kitap_sayisi": 0,
        "siparis_sayisi": 0,
        "toplam_ciro": Decimal("0.00"),
        "kullanici_sayisi": 0,
        "kritik_stok": 0,
        "bekleyen_siparis": 0,
        "kategori_sayisi": 0,
        "yazar_sayisi": 0,
        "yayinevi_sayisi": 0,
    }
    son_siparisler = []
    kritik_kitaplar = []
    kategori_dagilimi = []

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM Kitaplar")
        stats["kitap_sayisi"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Siparisler")
        stats["siparis_sayisi"] = cursor.fetchone()[0]

        cursor.execute("SELECT ISNULL(SUM(ToplamTutar), 0) FROM Siparisler WHERE Durum <> N'İptal Edildi'")
        stats["toplam_ciro"] = Decimal(str(cursor.fetchone()[0] or 0))

        cursor.execute("SELECT COUNT(*) FROM Kullanicilar")
        stats["kullanici_sayisi"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Kitaplar WHERE StokMiktari < 5")
        stats["kritik_stok"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Siparisler WHERE Durum IN (N'Onay Bekliyor', N'Ödeme Bekliyor', N'Hazırlanıyor')")
        stats["bekleyen_siparis"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Kategoriler")
        stats["kategori_sayisi"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Yazarlar")
        stats["yazar_sayisi"] = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM Yayinevleri")
        stats["yayinevi_sayisi"] = cursor.fetchone()[0]

        # Son 6 sipariş
        cursor.execute("""
            SELECT TOP 6
                s.SiparisID,
                u.AdSoyad,
                s.SiparisTarihi,
                s.ToplamTutar,
                s.Durum,
                (SELECT ISNULL(SUM(sd.Adet), 0) FROM SiparisDetaylari sd WHERE sd.SiparisID = s.SiparisID) AS ToplamAdet
            FROM Siparisler s
            INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
            ORDER BY s.SiparisTarihi DESC, s.SiparisID DESC
        """)
        for row in cursor.fetchall():
            son_siparisler.append({
                "id": row[0],
                "customer": row[1],
                "date": format_datetime(row[2]),
                "total": Decimal(str(row[3] or 0)),
                "status": row[4] or "Onay Bekliyor",
                "item_count": row[5] or 0,
            })

        # Kritik stoklu ilk 6 kitap
        cursor.execute("""
            SELECT TOP 6
                k.KitapID, k.KitapAdi, y.YazarAdi, k.Fiyat, k.StokMiktari
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            WHERE k.StokMiktari < 5
            ORDER BY k.StokMiktari ASC, k.KitapAdi ASC
        """)
        for row in cursor.fetchall():
            kritik_kitaplar.append({
                "id": row[0],
                "title": row[1],
                "author": row[2],
                "price": Decimal(str(row[3] or 0)),
                "stock": row[4] or 0,
            })

        # Kategori dağılımı (ilk 6)
        cursor.execute("""
            SELECT TOP 6
                kat.KategoriAdi,
                COUNT(k.KitapID) AS KitapSayisi
            FROM Kategoriler kat
            LEFT JOIN Kitaplar k ON kat.KategoriID = k.KategoriID
            GROUP BY kat.KategoriAdi
            ORDER BY KitapSayisi DESC, kat.KategoriAdi ASC
        """)
        for row in cursor.fetchall():
            kategori_dagilimi.append({"name": row[0], "count": row[1]})

    except Exception:
        app.logger.exception("Yönetici genel bakış yüklenemedi.")
        flash("Panel verileri yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/dashboard.html",
        active_nav="dashboard",
        stats=stats,
        son_siparisler=son_siparisler,
        kritik_kitaplar=kritik_kitaplar,
        kategori_dagilimi=kategori_dagilimi,
    )


# ==========================================
# YÖNETİCİ PANELİ - KİTAP YÖNETİMİ
# ==========================================

@app.route("/admin/kitaplar")
@admin_required
def admin_kitaplar():
    conn = None
    kitaplar = []
    kategoriler = []
    search = request.args.get("search", "").strip()
    kategori_id = request.args.get("kategori_id", "").strip()
    stok_filtre = request.args.get("stok", "").strip()

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    page_size = 20
    total_books = 0
    total_pages = 1

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT KategoriID, KategoriAdi FROM Kategoriler ORDER BY KategoriAdi")
        kategoriler = cursor.fetchall()

        conditions = []
        params = []

        if search:
            conditions.append("(k.KitapAdi LIKE ? OR y.YazarAdi LIKE ? OR ISNULL(k.ISBN, '') LIKE ?)")
            s_val = f"%{search}%"
            params.extend([s_val, s_val, s_val])

        if kategori_id.isdigit():
            conditions.append("k.KategoriID = ?")
            params.append(int(kategori_id))

        if stok_filtre == "tukendi":
            conditions.append("k.StokMiktari = 0")
        elif stok_filtre == "kritik":
            conditions.append("k.StokMiktari > 0 AND k.StokMiktari < 5")
        elif stok_filtre == "stokta":
            conditions.append("k.StokMiktari > 0")

        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        cursor.execute(f"""
            SELECT COUNT(*)
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            {where_sql}
        """, *params)

        total_books = cursor.fetchone()[0]
        total_pages = max(1, (total_books + page_size - 1) // page_size)
        page = min(page, total_pages)
        offset = (page - 1) * page_size

        cursor.execute(f"""
            SELECT
                k.KitapID,
                k.KitapAdi,
                y.YazarAdi,
                kat.KategoriAdi,
                yay.YayineviAdi,
                k.Fiyat,
                k.StokMiktari,
                k.KapakResmi,
                k.ISBN
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            INNER JOIN Kategoriler kat ON k.KategoriID = kat.KategoriID
            INNER JOIN Yayinevleri yay ON k.YayineviID = yay.YayineviID
            {where_sql}
            ORDER BY k.KitapID DESC
            OFFSET ? ROWS
            FETCH NEXT ? ROWS ONLY
        """, *(params + [offset, page_size]))

        for row in cursor.fetchall():
            kitaplar.append({
                "id": row[0],
                "title": row[1],
                "author": row[2],
                "category": row[3],
                "publisher": row[4],
                "price": Decimal(str(row[5] or 0)),
                "stock": row[6] or 0,
                "cover": row[7],
                "isbn": row[8] or "-",
            })

    except Exception:
        app.logger.exception("Admin kitap listesi yüklenemedi.")
        flash("Kitap listesi yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/kitaplar.html",
        active_nav="kitaplar",
        kitaplar=kitaplar,
        kategoriler=kategoriler,
        search=search,
        kategori_id=kategori_id,
        stok_filtre=stok_filtre,
        page=page,
        total_pages=total_pages,
        total_books=total_books,
    )


def _parse_book_form(form):
    kitap_adi = form.get("kitap_adi", "").strip()
    isbn = form.get("isbn", "").strip() or None
    aciklama = form.get("aciklama", "").strip() or None
    yayin_tarihi = form.get("yayin_tarihi", "").strip() or None
    kapak_url = form.get("kapak_url", "").strip() or None

    try:
        yazar_id = int(form.get("yazar_id", ""))
        kategori_id = int(form.get("kategori_id", ""))
        yayinevi_id = int(form.get("yayinevi_id", ""))
        fiyat = Decimal(form.get("fiyat", "").replace(",", "."))
        stok = int(form.get("stok", ""))
    except (ValueError, InvalidOperation):
        raise ValueError("Lütfen bütün zorunlu alanları doğru biçimde doldurun.")

    if not kitap_adi or len(kitap_adi) > 500:
        raise ValueError("Kitap adı boş olamaz ve 500 karakteri aşamaz.")

    if not fiyat.is_finite() or fiyat < 0:
        raise ValueError("Fiyat sıfır veya daha büyük olmalıdır.")

    if stok < 0:
        raise ValueError("Stok miktarı negatif olamaz.")

    if isbn and len(isbn) > 30:
        raise ValueError("ISBN en fazla 30 karakter olabilir.")

    if yayin_tarihi and len(yayin_tarihi) > 50:
        raise ValueError("Yayın tarihi en fazla 50 karakter olabilir.")

    if kapak_url and not is_safe_cover_url(kapak_url):
        raise ValueError("Kapak URL'si http:// veya https:// ile başlamalıdır.")

    return {
        "kitap_adi": kitap_adi,
        "yazar_id": yazar_id,
        "kategori_id": kategori_id,
        "yayinevi_id": yayinevi_id,
        "fiyat": fiyat,
        "stok": stok,
        "isbn": isbn,
        "aciklama": aciklama,
        "yayin_tarihi": yayin_tarihi,
        "kapak_url": kapak_url,
    }


@app.route("/admin/kitap-ekle", methods=["GET", "POST"])
@admin_required
def kitap_ekle():
    conn = None
    saved_file = None
    kategoriler, yazarlar, yayinevleri = [], [], []

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        kategoriler, yazarlar, yayinevleri = get_form_options(cursor)

        if request.method == "POST":
            data = _parse_book_form(request.form)
            kapak_yolu, saved_file = save_uploaded_cover(request.files.get("kapak"))
            if not kapak_yolu and data["kapak_url"]:
                kapak_yolu = data["kapak_url"]

            cursor.execute("""
                INSERT INTO Kitaplar
                (
                    KitapAdi, YazarID, KategoriID, YayineviID,
                    Fiyat, StokMiktari, KapakResmi, ISBN, Aciklama, YayinTarihi
                )
                OUTPUT INSERTED.KitapID
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                data["kitap_adi"],
                data["yazar_id"],
                data["kategori_id"],
                data["yayinevi_id"],
                data["fiyat"],
                data["stok"],
                kapak_yolu,
                data["isbn"],
                data["aciklama"],
                data["yayin_tarihi"],
            )

            yeni_id = cursor.fetchone()[0]
            conn.commit()
            flash(f"'{data['kitap_adi']}' başarıyla eklendi! (Kitap ID: #{yeni_id})", "success")
            return redirect(url_for("admin_kitaplar"))

    except ValueError as error:
        if conn:
            conn.rollback()
        if saved_file and os.path.exists(saved_file):
            os.remove(saved_file)
        flash(str(error), "error")
    except Exception:
        if conn:
            conn.rollback()
        if saved_file and os.path.exists(saved_file):
            os.remove(saved_file)
        app.logger.exception("Kitap ekleme işlemi başarısız.")
        flash("Kitap eklenirken bir hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/kitap_form.html",
        active_nav="kitaplar",
        mode="create",
        book=None,
        kategoriler=kategoriler,
        yazarlar=yazarlar,
        yayinevleri=yayinevleri,
    )


@app.route("/admin/kitap-duzenle/<int:kitap_id>", methods=["GET", "POST"])
@admin_required
def admin_kitap_duzenle(kitap_id):
    conn = None
    saved_file = None
    kategoriler, yazarlar, yayinevleri = [], [], []
    book = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        kategoriler, yazarlar, yayinevleri = get_form_options(cursor)

        cursor.execute("""
            SELECT
                KitapID, KitapAdi, YazarID, KategoriID, YayineviID,
                Fiyat, StokMiktari, KapakResmi, ISBN, Aciklama, YayinTarihi
            FROM Kitaplar
            WHERE KitapID = ?
        """, kitap_id)
        row = cursor.fetchone()
        if not row:
            flash("Düzenlenecek kitap bulunamadı.", "error")
            return redirect(url_for("admin_kitaplar"))

        book = {
            "id": row[0],
            "title": row[1],
            "author_id": row[2],
            "category_id": row[3],
            "publisher_id": row[4],
            "price": f"{row[5]:.2f}" if row[5] is not None else "0.00",
            "stock": row[6] or 0,
            "cover": row[7] or "",
            "isbn": row[8] or "",
            "description": row[9] or "",
            "publish_date": str(row[10]) if row[10] else "",
        }

        if request.method == "POST":
            data = _parse_book_form(request.form)
            eski_kapak = book["cover"]
            yeni_kapak = eski_kapak

            if request.form.get("kapagi_kaldir") == "1":
                yeni_kapak = None

            yuklenen_kapak, saved_file = save_uploaded_cover(request.files.get("kapak"))
            if yuklenen_kapak:
                yeni_kapak = yuklenen_kapak
            elif data["kapak_url"]:
                yeni_kapak = data["kapak_url"]

            cursor.execute("""
                UPDATE Kitaplar
                SET
                    KitapAdi = ?,
                    YazarID = ?,
                    KategoriID = ?,
                    YayineviID = ?,
                    Fiyat = ?,
                    StokMiktari = ?,
                    KapakResmi = ?,
                    ISBN = ?,
                    Aciklama = ?,
                    YayinTarihi = ?
                WHERE KitapID = ?
            """,
                data["kitap_adi"],
                data["yazar_id"],
                data["kategori_id"],
                data["yayinevi_id"],
                data["fiyat"],
                data["stok"],
                yeni_kapak,
                data["isbn"],
                data["aciklama"],
                data["yayin_tarihi"],
                kitap_id,
            )
            conn.commit()

            if eski_kapak and eski_kapak != yeni_kapak:
                remove_local_cover(eski_kapak)

            flash(f"'{data['kitap_adi']}' başarıyla güncellendi.", "success")
            return redirect(url_for("admin_kitaplar"))

    except ValueError as error:
        if conn:
            conn.rollback()
        if saved_file and os.path.exists(saved_file):
            os.remove(saved_file)
        flash(str(error), "error")
    except Exception:
        if conn:
            conn.rollback()
        if saved_file and os.path.exists(saved_file):
            os.remove(saved_file)
        app.logger.exception("Kitap güncelleme hatası.")
        flash("Kitap güncellenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/kitap_form.html",
        active_nav="kitaplar",
        mode="edit",
        book=book,
        kategoriler=kategoriler,
        yazarlar=yazarlar,
        yayinevleri=yayinevleri,
    )


@app.route("/admin/kitap-stok/<int:kitap_id>", methods=["POST"])
@admin_required
def admin_kitap_stok_guncelle(kitap_id):
    conn = None
    try:
        stok = int(request.form.get("stok", ""))
        fiyat_raw = request.form.get("fiyat", "").strip()
        if stok < 0:
            raise ValueError("Stok miktarı negatif olamaz.")

        conn = get_db_connection()
        cursor = conn.cursor()

        if fiyat_raw != "":
            fiyat = Decimal(fiyat_raw.replace(",", "."))
            if not fiyat.is_finite() or fiyat < 0:
                raise ValueError("Fiyat negatif olamaz.")
            cursor.execute(
                "UPDATE Kitaplar SET StokMiktari = ?, Fiyat = ? WHERE KitapID = ?",
                stok,
                fiyat,
                kitap_id,
            )
        else:
            cursor.execute(
                "UPDATE Kitaplar SET StokMiktari = ? WHERE KitapID = ?",
                stok,
                kitap_id,
            )

        conn.commit()
        flash("Kitap stok/fiyat bilgisi güncellendi.", "success")

    except (ValueError, InvalidOperation) as error:
        if conn:
            conn.rollback()
        flash(str(error) or "Geçersiz stok veya fiyat değeri.", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Hızlı stok güncelleme hatası.")
        flash("Stok güncellenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    next_url = request.form.get("next", "")
    if is_safe_redirect_url(next_url):
        return redirect(next_url)
    return redirect(url_for("admin_kitaplar"))


@app.route("/admin/kitap-sil/<int:kitap_id>", methods=["POST"])
@admin_required
def admin_kitap_sil(kitap_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT KitapAdi, KapakResmi FROM Kitaplar WHERE KitapID = ?", kitap_id)
        row = cursor.fetchone()
        if not row:
            flash("Kitap bulunamadı.", "error")
            return redirect(url_for("admin_kitaplar"))

        cursor.execute("SELECT COUNT(*) FROM SiparisDetaylari WHERE KitapID = ?", kitap_id)
        siparis_bagli = cursor.fetchone()[0]
        if siparis_bagli > 0:
            flash(
                f"'{row[0]}' kitabı {siparis_bagli} sipariş kaydında yer aldığı için silinemez. "
                "Satışı durdurmak için stoğunu 0 yapabilirsiniz.",
                "error",
            )
            return redirect(url_for("admin_kitaplar"))

        cursor.execute("DELETE FROM Kitaplar WHERE KitapID = ?", kitap_id)
        conn.commit()
        remove_local_cover(row[1])
        flash(f"'{row[0]}' kitabı veritabanından silindi.", "success")

    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kitap silme hatası.")
        flash("Kitap silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kitaplar"))


# ==========================================
# YÖNETİCİ PANELİ - SİPARİŞ YÖNETİMİ
# ==========================================

@app.route("/admin/siparisler")
@admin_required
def admin_siparisler():
    conn = None
    siparisler = []
    durum_filtre = request.args.get("durum", "").strip()
    search = request.args.get("search", "").strip()

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        conditions = []
        params = []

        if durum_filtre and durum_filtre in SIPARIS_DURUMLARI:
            conditions.append("s.Durum = ?")
            params.append(durum_filtre)

        if search:
            conditions.append(
                "(CAST(s.SiparisID AS NVARCHAR(20)) LIKE ? OR u.AdSoyad LIKE ? OR u.Email LIKE ?)"
            )
            s_val = f"%{search}%"
            params.extend([s_val, s_val, s_val])

        where_sql = f"WHERE {' AND '.join(conditions)}" if conditions else ""

        cursor.execute(f"""
            SELECT
                s.SiparisID,
                u.AdSoyad,
                u.Email,
                s.SiparisTarihi,
                s.ToplamTutar,
                s.Durum,
                (SELECT ISNULL(SUM(sd.Adet), 0) FROM SiparisDetaylari sd WHERE sd.SiparisID = s.SiparisID) AS ToplamAdet,
                (SELECT TOP 1 o.OdemeYontemi FROM Odemeler o WHERE o.SiparisID = s.SiparisID ORDER BY o.OdemeID DESC) AS OdemeYontemi
            FROM Siparisler s
            INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
            {where_sql}
            ORDER BY s.SiparisTarihi DESC, s.SiparisID DESC
        """, *params)

        for row in cursor.fetchall():
            siparisler.append({
                "id": row[0],
                "customer_name": row[1],
                "customer_email": row[2],
                "date": format_datetime(row[3]),
                "total": Decimal(str(row[4] or 0)),
                "status": row[5] or "Onay Bekliyor",
                "item_count": row[6] or 0,
                "payment_method": row[7] or "Ödeme Kaydı Yok",
            })

    except Exception:
        app.logger.exception("Admin sipariş listesi yüklenemedi.")
        flash("Siparişler yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/siparisler.html",
        active_nav="siparisler",
        siparisler=siparisler,
        durum_filtre=durum_filtre,
        search=search,
    )


@app.route("/admin/siparisler/<int:siparis_id>")
@admin_required
def admin_siparis_detay(siparis_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                s.SiparisID, s.KullaniciID, u.AdSoyad, u.Email,
                s.SiparisTarihi, s.ToplamTutar, s.Durum,
                s.TeslimatAdresi, s.TeslimatTelefonu
            FROM Siparisler s
            INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
            WHERE s.SiparisID = ?
        """, siparis_id)

        row = cursor.fetchone()
        if not row:
            flash("Sipariş bulunamadı.", "error")
            return redirect(url_for("admin_siparisler"))

        cursor.execute("""
            SELECT
                sd.SiparisDetayID, sd.KitapID, k.KitapAdi, y.YazarAdi,
                k.KapakResmi, sd.Adet, sd.BirimFiyati
            FROM SiparisDetaylari sd
            INNER JOIN Kitaplar k ON sd.KitapID = k.KitapID
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            WHERE sd.SiparisID = ?
            ORDER BY sd.SiparisDetayID ASC
        """, siparis_id)

        kalemler = []
        for item in cursor.fetchall():
            adet = int(item[5] or 0)
            birim = Decimal(str(item[6] or 0))
            kalemler.append({
                "detail_id": item[0],
                "book_id": item[1],
                "title": item[2],
                "author": item[3],
                "cover": item[4],
                "quantity": adet,
                "unit_price": birim,
                "subtotal": birim * adet,
            })

        cursor.execute("""
            SELECT OdemeID, OdemeTarihi, OdemeYontemi, OdenenTutar
            FROM Odemeler
            WHERE SiparisID = ?
            ORDER BY OdemeID DESC
        """, siparis_id)
        odemeler = [
            {
                "id": p[0],
                "date": format_datetime(p[1]),
                "method": p[2],
                "amount": Decimal(str(p[3] or 0)),
            }
            for p in cursor.fetchall()
        ]

        siparis = {
            "id": row[0],
            "user_id": row[1],
            "customer_name": row[2],
            "customer_email": row[3],
            "date": format_datetime(row[4]),
            "total": Decimal(str(row[5] or 0)),
            "status": row[6] or "Onay Bekliyor",
            "address": row[7] or "Belirtilmemiş",
            "phone": row[8] or "Belirtilmemiş",
            "kalemler": kalemler,
            "payments": odemeler,
        }

        return render_template(
            "admin/siparis_detay.html",
            active_nav="siparisler",
            siparis=siparis,
        )

    except Exception:
        app.logger.exception("Admin sipariş detayı yüklenemedi.")
        flash("Sipariş detayı yüklenemedi.", "error")
        return redirect(url_for("admin_siparisler"))
    finally:
        if conn:
            conn.close()


@app.route("/admin/siparisler/<int:siparis_id>/durum", methods=["POST"])
@admin_required
def admin_siparis_durum_guncelle(siparis_id):
    yeni_durum = request.form.get("durum", "").strip()
    if yeni_durum not in SIPARIS_DURUMLARI:
        flash("Geçersiz sipariş durumu.", "error")
        return redirect(url_for("admin_siparis_detay", siparis_id=siparis_id))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT Durum FROM Siparisler WHERE SiparisID = ?", siparis_id)
        row = cursor.fetchone()
        if not row:
            flash("Sipariş bulunamadı.", "error")
            return redirect(url_for("admin_siparisler"))

        eski_durum = row[0] or ""

        # İptal durumuna geçilirken stokları iade et
        if eski_durum != "İptal Edildi" and yeni_durum == "İptal Edildi":
            cursor.execute("""
                UPDATE k
                SET k.StokMiktari = k.StokMiktari + sd.Adet
                FROM Kitaplar k
                INNER JOIN SiparisDetaylari sd ON k.KitapID = sd.KitapID
                WHERE sd.SiparisID = ?
            """, siparis_id)
        # İptal durumundan aktif duruma döndürülürken stok kontrolü yap ve düş
        elif eski_durum == "İptal Edildi" and yeni_durum != "İptal Edildi":
            cursor.execute("""
                SELECT k.KitapAdi, k.StokMiktari, sd.Adet
                FROM SiparisDetaylari sd
                INNER JOIN Kitaplar k ON sd.KitapID = k.KitapID
                WHERE sd.SiparisID = ? AND k.StokMiktari < sd.Adet
            """, siparis_id)
            yetersiz = cursor.fetchone()
            if yetersiz:
                flash(
                    f"Sipariş tekrar aktifleştirilemedi: '{yetersiz[0]}' için yeterli stok yok "
                    f"(Mevcut: {yetersiz[1]}, Gerekli: {yetersiz[2]}).",
                    "error",
                )
                return redirect(url_for("admin_siparis_detay", siparis_id=siparis_id))

            cursor.execute("""
                UPDATE k
                SET k.StokMiktari = k.StokMiktari - sd.Adet
                FROM Kitaplar k
                INNER JOIN SiparisDetaylari sd ON k.KitapID = sd.KitapID
                WHERE sd.SiparisID = ?
            """, siparis_id)

        cursor.execute(
            "UPDATE Siparisler SET Durum = ? WHERE SiparisID = ?",
            yeni_durum,
            siparis_id,
        )
        conn.commit()
        flash(f"#{siparis_id} numaralı siparişin durumu '{yeni_durum}' olarak güncellendi.", "success")

    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Sipariş durumu güncellenemedi.")
        flash("Sipariş durumu güncellenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    next_url = request.form.get("next", "")
    if is_safe_redirect_url(next_url):
        return redirect(next_url)
    return redirect(url_for("admin_siparis_detay", siparis_id=siparis_id))


@app.route("/admin/siparisler/<int:siparis_id>/sil", methods=["POST"])
@admin_required
def admin_siparis_sil(siparis_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT Durum FROM Siparisler WHERE SiparisID = ?", siparis_id)
        row = cursor.fetchone()
        if not row:
            flash("Sipariş bulunamadı.", "error")
            return redirect(url_for("admin_siparisler"))

        cursor.execute("DELETE FROM Odemeler WHERE SiparisID = ?", siparis_id)
        cursor.execute("DELETE FROM SiparisDetaylari WHERE SiparisID = ?", siparis_id)
        cursor.execute("DELETE FROM Siparisler WHERE SiparisID = ?", siparis_id)
        conn.commit()
        flash(f"#{siparis_id} numaralı sipariş ve ilişkili kayıtları silindi.", "success")

    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Sipariş silinemedi.")
        flash("Sipariş silinirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_siparisler"))


# ==========================================
# YÖNETİCİ PANELİ - KATEGORİLER
# ==========================================

@app.route("/admin/kategoriler")
@admin_required
def admin_kategoriler():
    conn = None
    kategoriler = []
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT kat.KategoriID, kat.KategoriAdi, COUNT(k.KitapID) AS KitapSayisi
            FROM Kategoriler kat
            LEFT JOIN Kitaplar k ON kat.KategoriID = k.KategoriID
            GROUP BY kat.KategoriID, kat.KategoriAdi
            ORDER BY kat.KategoriAdi ASC
        """)
        kategoriler = [
            {"id": r[0], "name": r[1], "book_count": r[2]}
            for r in cursor.fetchall()
        ]
    except Exception:
        app.logger.exception("Kategoriler yüklenemedi.")
        flash("Kategoriler yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/kategoriler.html",
        active_nav="kategoriler",
        kategoriler=kategoriler,
    )


@app.route("/admin/kategoriler/ekle", methods=["POST"])
@admin_required
def admin_kategori_ekle():
    ad = request.form.get("kategori_adi", "").strip()
    if not ad or len(ad) > 100:
        flash("Kategori adı boş olamaz ve 100 karakteri aşamaz.", "error")
        return redirect(url_for("admin_kategoriler"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO Kategoriler (KategoriAdi) VALUES (?)", ad)
        conn.commit()
        flash(f"'{ad}' kategorisi eklendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kategori ekleme hatası.")
        flash("Kategori eklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kategoriler"))


@app.route("/admin/kategoriler/duzenle/<int:kategori_id>", methods=["POST"])
@admin_required
def admin_kategori_duzenle(kategori_id):
    ad = request.form.get("kategori_adi", "").strip()
    if not ad or len(ad) > 100:
        flash("Kategori adı geçersiz.", "error")
        return redirect(url_for("admin_kategoriler"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE Kategoriler SET KategoriAdi = ? WHERE KategoriID = ?",
            ad,
            kategori_id,
        )
        conn.commit()
        flash("Kategori güncellendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kategori güncelleme hatası.")
        flash("Kategori güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kategoriler"))


@app.route("/admin/kategoriler/sil/<int:kategori_id>", methods=["POST"])
@admin_required
def admin_kategori_sil(kategori_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM Kitaplar WHERE KategoriID = ?", kategori_id)
        if cursor.fetchone()[0] > 0:
            flash("Bu kategoriye bağlı kitaplar olduğu için silinemez.", "error")
            return redirect(url_for("admin_kategoriler"))

        cursor.execute("DELETE FROM Kategoriler WHERE KategoriID = ?", kategori_id)
        conn.commit()
        flash("Kategori silindi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kategori silme hatası.")
        flash("Kategori silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kategoriler"))


# ==========================================
# YÖNETİCİ PANELİ - YAZARLAR
# ==========================================

@app.route("/admin/yazarlar")
@admin_required
def admin_yazarlar():
    conn = None
    yazarlar = []
    search = request.args.get("search", "").strip()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if search:
            cursor.execute("""
                SELECT y.YazarID, y.YazarAdi, y.Biyografi, COUNT(k.KitapID) AS KitapSayisi
                FROM Yazarlar y
                LEFT JOIN Kitaplar k ON y.YazarID = k.YazarID
                WHERE y.YazarAdi LIKE ?
                GROUP BY y.YazarID, y.YazarAdi, y.Biyografi
                ORDER BY y.YazarAdi ASC
            """, f"%{search}%")
        else:
            cursor.execute("""
                SELECT y.YazarID, y.YazarAdi, y.Biyografi, COUNT(k.KitapID) AS KitapSayisi
                FROM Yazarlar y
                LEFT JOIN Kitaplar k ON y.YazarID = k.YazarID
                GROUP BY y.YazarID, y.YazarAdi, y.Biyografi
                ORDER BY y.YazarAdi ASC
            """)
        yazarlar = [
            {"id": r[0], "name": r[1], "bio": r[2] or "", "book_count": r[3]}
            for r in cursor.fetchall()
        ]
    except Exception:
        app.logger.exception("Yazarlar yüklenemedi.")
        flash("Yazarlar yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/yazarlar.html",
        active_nav="yazarlar",
        yazarlar=yazarlar,
        search=search,
    )


@app.route("/admin/yazarlar/ekle", methods=["POST"])
@admin_required
def admin_yazar_ekle():
    ad = request.form.get("yazar_adi", "").strip()
    biyografi = request.form.get("biyografi", "").strip() or None
    if not ad or len(ad) > 100:
        flash("Yazar adı boş olamaz ve 100 karakteri aşamaz.", "error")
        return redirect(url_for("admin_yazarlar"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO Yazarlar (YazarAdi, Biyografi) VALUES (?, ?)",
            ad,
            biyografi,
        )
        conn.commit()
        flash(f"'{ad}' yazarı eklendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yazar ekleme hatası.")
        flash("Yazar eklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yazarlar"))


@app.route("/admin/yazarlar/duzenle/<int:yazar_id>", methods=["POST"])
@admin_required
def admin_yazar_duzenle(yazar_id):
    ad = request.form.get("yazar_adi", "").strip()
    biyografi = request.form.get("biyografi", "").strip() or None
    if not ad or len(ad) > 100:
        flash("Yazar adı geçersiz.", "error")
        return redirect(url_for("admin_yazarlar"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE Yazarlar SET YazarAdi = ?, Biyografi = ? WHERE YazarID = ?",
            ad,
            biyografi,
            yazar_id,
        )
        conn.commit()
        flash("Yazar bilgisi güncellendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yazar güncelleme hatası.")
        flash("Yazar güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yazarlar"))


@app.route("/admin/yazarlar/sil/<int:yazar_id>", methods=["POST"])
@admin_required
def admin_yazar_sil(yazar_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM Kitaplar WHERE YazarID = ?", yazar_id)
        if cursor.fetchone()[0] > 0:
            flash("Bu yazara bağlı kitaplar olduğu için silinemez.", "error")
            return redirect(url_for("admin_yazarlar"))

        cursor.execute("DELETE FROM Yazarlar WHERE YazarID = ?", yazar_id)
        conn.commit()
        flash("Yazar silindi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yazar silme hatası.")
        flash("Yazar silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yazarlar"))


# ==========================================
# YÖNETİCİ PANELİ - YAYINEVLERİ
# ==========================================

@app.route("/admin/yayinevleri")
@admin_required
def admin_yayinevleri():
    conn = None
    yayinevleri = []
    search = request.args.get("search", "").strip()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        if search:
            cursor.execute("""
                SELECT yay.YayineviID, yay.YayineviAdi, yay.IletisimBilgisi, COUNT(k.KitapID) AS KitapSayisi
                FROM Yayinevleri yay
                LEFT JOIN Kitaplar k ON yay.YayineviID = k.YayineviID
                WHERE yay.YayineviAdi LIKE ?
                GROUP BY yay.YayineviID, yay.YayineviAdi, yay.IletisimBilgisi
                ORDER BY yay.YayineviAdi ASC
            """, f"%{search}%")
        else:
            cursor.execute("""
                SELECT yay.YayineviID, yay.YayineviAdi, yay.IletisimBilgisi, COUNT(k.KitapID) AS KitapSayisi
                FROM Yayinevleri yay
                LEFT JOIN Kitaplar k ON yay.YayineviID = k.YayineviID
                GROUP BY yay.YayineviID, yay.YayineviAdi, yay.IletisimBilgisi
                ORDER BY yay.YayineviAdi ASC
            """)
        yayinevleri = [
            {"id": r[0], "name": r[1], "contact": r[2] or "", "book_count": r[3]}
            for r in cursor.fetchall()
        ]
    except Exception:
        app.logger.exception("Yayınevleri yüklenemedi.")
        flash("Yayınevleri yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/yayinevleri.html",
        active_nav="yayinevleri",
        yayinevleri=yayinevleri,
        search=search,
    )


@app.route("/admin/yayinevleri/ekle", methods=["POST"])
@admin_required
def admin_yayinevi_ekle():
    ad = request.form.get("yayinevi_adi", "").strip()
    iletisim = request.form.get("iletisim", "").strip() or None
    if not ad or len(ad) > 100:
        flash("Yayınevi adı boş olamaz ve 100 karakteri aşamaz.", "error")
        return redirect(url_for("admin_yayinevleri"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO Yayinevleri (YayineviAdi, IletisimBilgisi) VALUES (?, ?)",
            ad,
            iletisim,
        )
        conn.commit()
        flash(f"'{ad}' yayınevi eklendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yayınevi ekleme hatası.")
        flash("Yayınevi eklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yayinevleri"))


@app.route("/admin/yayinevleri/duzenle/<int:yayinevi_id>", methods=["POST"])
@admin_required
def admin_yayinevi_duzenle(yayinevi_id):
    ad = request.form.get("yayinevi_adi", "").strip()
    iletisim = request.form.get("iletisim", "").strip() or None
    if not ad or len(ad) > 100:
        flash("Yayınevi adı geçersiz.", "error")
        return redirect(url_for("admin_yayinevleri"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE Yayinevleri SET YayineviAdi = ?, IletisimBilgisi = ? WHERE YayineviID = ?",
            ad,
            iletisim,
            yayinevi_id,
        )
        conn.commit()
        flash("Yayınevi bilgisi güncellendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yayınevi güncelleme hatası.")
        flash("Yayınevi güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yayinevleri"))


@app.route("/admin/yayinevleri/sil/<int:yayinevi_id>", methods=["POST"])
@admin_required
def admin_yayinevi_sil(yayinevi_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM Kitaplar WHERE YayineviID = ?", yayinevi_id)
        if cursor.fetchone()[0] > 0:
            flash("Bu yayınevine bağlı kitaplar olduğu için silinemez.", "error")
            return redirect(url_for("admin_yayinevleri"))

        cursor.execute("DELETE FROM Yayinevleri WHERE YayineviID = ?", yayinevi_id)
        conn.commit()
        flash("Yayınevi silindi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Yayınevi silme hatası.")
        flash("Yayınevi silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_yayinevleri"))


# ==========================================
# YÖNETİCİ PANELİ - KULLANICILAR
# ==========================================

@app.route("/admin/kullanicilar")
@admin_required
def admin_kullanicilar():
    conn = None
    kullanicilar = []
    search = request.args.get("search", "").strip()
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        if search:
            cursor.execute("""
                SELECT
                    u.KullaniciID, u.AdSoyad, u.Email, u.Rol, u.KayitTarihi,
                    (SELECT COUNT(*) FROM Siparisler s WHERE s.KullaniciID = u.KullaniciID) AS SiparisSayisi
                FROM Kullanicilar u
                WHERE u.AdSoyad LIKE ? OR u.Email LIKE ?
                ORDER BY u.KullaniciID DESC
            """, f"%{search}%", f"%{search}%")
        else:
            cursor.execute("""
                SELECT
                    u.KullaniciID, u.AdSoyad, u.Email, u.Rol, u.KayitTarihi,
                    (SELECT COUNT(*) FROM Siparisler s WHERE s.KullaniciID = u.KullaniciID) AS SiparisSayisi
                FROM Kullanicilar u
                ORDER BY u.KullaniciID DESC
            """)

        for r in cursor.fetchall():
            kullanicilar.append({
                "id": r[0],
                "name": r[1],
                "email": r[2],
                "role": r[3] or "Müşteri",
                "is_admin": is_admin_role(r[3]),
                "created_at": format_datetime(r[4]),
                "order_count": r[5] or 0,
            })
    except Exception:
        app.logger.exception("Kullanıcı listesi yüklenemedi.")
        flash("Kullanıcılar yüklenirken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/kullanicilar.html",
        active_nav="kullanicilar",
        kullanicilar=kullanicilar,
        search=search,
    )


@app.route("/admin/kullanicilar/ekle", methods=["POST"])
@admin_required
def admin_kullanici_ekle():
    ad_soyad = request.form.get("ad_soyad", "").strip()
    email = request.form.get("email", "").strip().lower()
    sifre = request.form.get("sifre", "")
    rol = request.form.get("rol", "Müşteri").strip()

    if rol not in ("Müşteri", "Yönetici"):
        rol = "Müşteri"

    if not ad_soyad or len(ad_soyad) > 100 or "@" not in email or len(email) > 100:
        flash("Geçerli bir ad soyad ve e-posta adresi girin.", "error")
        return redirect(url_for("admin_kullanicilar"))

    if len(sifre) < 8:
        flash("Şifre en az 8 karakter olmalıdır.", "error")
        return redirect(url_for("admin_kullanicilar"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT KullaniciID FROM Kullanicilar WHERE Email = ?", email)
        if cursor.fetchone():
            flash("Bu e-posta adresi zaten kayıtlı.", "error")
            return redirect(url_for("admin_kullanicilar"))

        cursor.execute("""
            INSERT INTO Kullanicilar (AdSoyad, Email, Sifre, Rol)
            VALUES (?, ?, ?, ?)
        """, ad_soyad, email, generate_password_hash(sifre), rol)
        conn.commit()
        flash(f"'{ad_soyad}' ({rol}) eklendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Admin kullanıcı ekleme hatası.")
        flash("Kullanıcı eklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kullanicilar"))


@app.route("/admin/kullanicilar/rol/<int:kullanici_id>", methods=["POST"])
@admin_required
def admin_kullanici_rol_guncelle(kullanici_id):
    yeni_rol = request.form.get("rol", "").strip()
    if yeni_rol not in ("Müşteri", "Yönetici"):
        flash("Geçersiz rol seçimi.", "error")
        return redirect(url_for("admin_kullanicilar"))

    if kullanici_id == session.get("kullanici_id") and not is_admin_role(yeni_rol):
        flash("Kendi yönetici yetkinizi kaldıramazsınız.", "error")
        return redirect(url_for("admin_kullanicilar"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE Kullanicilar SET Rol = ? WHERE KullaniciID = ?",
            yeni_rol,
            kullanici_id,
        )
        conn.commit()
        flash(f"Kullanıcı rolü '{yeni_rol}' olarak güncellendi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kullanıcı rol güncelleme hatası.")
        flash("Kullanıcı rolü güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kullanicilar"))


@app.route("/admin/kullanicilar/sil/<int:kullanici_id>", methods=["POST"])
@admin_required
def admin_kullanici_sil(kullanici_id):
    if kullanici_id == session.get("kullanici_id"):
        flash("Aktif olarak giriş yaptığınız kendi hesabınızı silemezsiniz.", "error")
        return redirect(url_for("admin_kullanicilar"))

    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM Siparisler WHERE KullaniciID = ?", kullanici_id)
        if cursor.fetchone()[0] > 0:
            flash("Bu kullanıcıya ait sipariş kayıtları bulunduğu için silinemez.", "error")
            return redirect(url_for("admin_kullanicilar"))

        cursor.execute("DELETE FROM Kullanicilar WHERE KullaniciID = ?", kullanici_id)
        conn.commit()
        flash("Kullanıcı silindi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Kullanıcı silme hatası.")
        flash("Kullanıcı silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_kullanicilar"))


# ==========================================
# YÖNETİCİ PANELİ - ÖDEMELER
# ==========================================

@app.route("/admin/odemeler")
@admin_required
def admin_odemeler():
    conn = None
    odemeler = []
    siparis_secenekleri = []
    toplam_odeme = Decimal("0.00")

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("""
            SELECT
                o.OdemeID,
                o.SiparisID,
                u.AdSoyad,
                o.OdemeTarihi,
                o.OdemeYontemi,
                o.OdenenTutar,
                s.Durum
            FROM Odemeler o
            INNER JOIN Siparisler s ON o.SiparisID = s.SiparisID
            INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
            ORDER BY o.OdemeTarihi DESC, o.OdemeID DESC
        """)
        for r in cursor.fetchall():
            tutar = Decimal(str(r[5] or 0))
            toplam_odeme += tutar
            odemeler.append({
                "id": r[0],
                "order_id": r[1],
                "customer_name": r[2],
                "date": format_datetime(r[3]),
                "method": r[4],
                "amount": tutar,
                "order_status": r[6],
            })

        cursor.execute("""
            SELECT TOP 50 s.SiparisID, u.AdSoyad, s.ToplamTutar, s.Durum
            FROM Siparisler s
            INNER JOIN Kullanicilar u ON s.KullaniciID = u.KullaniciID
            ORDER BY s.SiparisID DESC
        """)
        siparis_secenekleri = cursor.fetchall()

    except Exception:
        app.logger.exception("Ödemeler yüklenemedi.")
        flash("Ödeme kayıtları yüklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/odemeler.html",
        active_nav="odemeler",
        odemeler=odemeler,
        siparis_secenekleri=siparis_secenekleri,
        toplam_odeme=toplam_odeme,
    )


@app.route("/admin/odemeler/ekle", methods=["POST"])
@admin_required
def admin_odeme_ekle():
    conn = None
    try:
        siparis_id = int(request.form.get("siparis_id", ""))
        yontem = request.form.get("odeme_yontemi", "").strip()
        tutar = Decimal(request.form.get("odenen_tutar", "").replace(",", "."))

        if not yontem or len(yontem) > 50:
            raise ValueError("Ödeme yöntemi 1-50 karakter arasında olmalıdır.")
        if not tutar.is_finite() or tutar <= 0:
            raise ValueError("Ödenen tutar sıfırdan büyük olmalıdır.")

        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("""
            INSERT INTO Odemeler (SiparisID, OdemeTarihi, OdemeYontemi, OdenenTutar)
            VALUES (?, GETDATE(), ?, ?)
        """, siparis_id, yontem, tutar)
        conn.commit()
        flash(f"#{siparis_id} numaralı sipariş için ödeme kaydı eklendi.", "success")
    except (ValueError, InvalidOperation) as error:
        if conn:
            conn.rollback()
        flash(str(error) or "Geçersiz ödeme bilgisi.", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Ödeme ekleme hatası.")
        flash("Ödeme kaydı eklenemedi. Sipariş numarasını kontrol edin.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_odemeler"))


@app.route("/admin/odemeler/sil/<int:odeme_id>", methods=["POST"])
@admin_required
def admin_odeme_sil(odeme_id):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM Odemeler WHERE OdemeID = ?", odeme_id)
        conn.commit()
        flash(f"#{odeme_id} numaralı ödeme kaydı silindi.", "success")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Ödeme silme hatası.")
        flash("Ödeme kaydı silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_odemeler"))


# ==========================================
# YÖNETİCİ PANELİ - DOĞRUDAN VERİTABANI GEZGİNİ & SQL KONSOLU
# ==========================================

BLOCKED_SQL_PATTERN = re.compile(
    r"\b(DROP\s+DATABASE|ALTER\s+DATABASE|RESTORE\s+DATABASE|SHUTDOWN|XP_CMDSHELL|SP_CONFIGURE|RECONFIGURE)\b",
    re.IGNORECASE,
)


def _get_dbo_tables(cursor):
    cursor.execute("""
        SELECT t.TABLE_NAME
        FROM INFORMATION_SCHEMA.TABLES t
        WHERE t.TABLE_TYPE = 'BASE TABLE'
          AND t.TABLE_SCHEMA = 'dbo'
        ORDER BY t.TABLE_NAME
    """)
    return [row[0] for row in cursor.fetchall()]


def _get_table_columns(cursor, table_name):
    cursor.execute("""
        SELECT
            c.COLUMN_NAME,
            c.DATA_TYPE,
            c.CHARACTER_MAXIMUM_LENGTH,
            c.IS_NULLABLE,
            c.COLUMN_DEFAULT,
            COLUMNPROPERTY(OBJECT_ID(c.TABLE_SCHEMA + '.' + c.TABLE_NAME), c.COLUMN_NAME, 'IsIdentity') AS IsIdentity,
            CASE WHEN kcu.COLUMN_NAME IS NOT NULL THEN 1 ELSE 0 END AS IsPrimaryKey
        FROM INFORMATION_SCHEMA.COLUMNS c
        LEFT JOIN INFORMATION_SCHEMA.TABLE_CONSTRAINTS tc
            ON tc.TABLE_SCHEMA = c.TABLE_SCHEMA
            AND tc.TABLE_NAME = c.TABLE_NAME
            AND tc.CONSTRAINT_TYPE = 'PRIMARY KEY'
        LEFT JOIN INFORMATION_SCHEMA.KEY_COLUMN_USAGE kcu
            ON kcu.CONSTRAINT_NAME = tc.CONSTRAINT_NAME
            AND kcu.TABLE_SCHEMA = c.TABLE_SCHEMA
            AND kcu.TABLE_NAME = c.TABLE_NAME
            AND kcu.COLUMN_NAME = c.COLUMN_NAME
        WHERE c.TABLE_SCHEMA = 'dbo'
          AND c.TABLE_NAME = ?
        ORDER BY c.ORDINAL_POSITION
    """, table_name)

    columns = []
    for r in cursor.fetchall():
        columns.append({
            "name": r[0],
            "data_type": r[1],
            "max_length": r[2],
            "is_nullable": r[3] == "YES",
            "default": r[4],
            "is_identity": bool(r[5]),
            "is_pk": bool(r[6]),
        })
    return columns


def _coerce_column_value(col_meta, raw_value, table_name):
    if raw_value is None:
        return None
    text = raw_value.strip()
    if text == "":
        return None

    # Kullanicilar.Sifre düz metin girildiyse otomatik hashle
    if table_name == "Kullanicilar" and col_meta["name"] == "Sifre":
        if not (text.startswith("scrypt:") or text.startswith("pbkdf2:")):
            return generate_password_hash(text)
        return text

    dtype = col_meta["data_type"].lower()
    if dtype in ("int", "bigint", "smallint", "tinyint"):
        try:
            return int(text)
        except ValueError:
            raise ValueError(f"'{col_meta['name']}' alanı tam sayı olmalıdır.")
    if dtype in ("decimal", "numeric", "money", "smallmoney", "float", "real"):
        try:
            val = Decimal(text.replace(",", "."))
            if not val.is_finite():
                raise ValueError()
            return val
        except (InvalidOperation, ValueError):
            raise ValueError(f"'{col_meta['name']}' alanı geçerli bir sayı olmalıdır.")
    if dtype == "bit":
        if text.lower() in ("1", "true", "evet"):
            return 1
        if text.lower() in ("0", "false", "hayır", "hayir"):
            return 0
        raise ValueError(f"'{col_meta['name']}' alanı 0 veya 1 olmalıdır.")
    return text


def _serialize_cell(value, col_name=None):
    if value is None:
        return ""
    if col_name == "Sifre":
        text = str(value)
        return text[:18] + "…" if len(text) > 18 else text
    if hasattr(value, "strftime"):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


@app.route("/admin/veritabani")
@admin_required
def admin_veritabani():
    conn = None
    tables_info = []
    selected_table = request.args.get("tablo", "").strip()
    search = request.args.get("search", "").strip()
    tab = request.args.get("sekme", "tablolar").strip()

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1

    page_size = 25
    columns = []
    rows = []
    pk_col = None
    total_rows = 0
    total_pages = 1
    db_name = ""

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT DB_NAME()")
        db_name = cursor.fetchone()[0]

        table_names = _get_dbo_tables(cursor)
        for tname in table_names:
            cursor.execute(f"SELECT COUNT(*) FROM [dbo].[{tname}]")
            cnt = cursor.fetchone()[0]
            tables_info.append({"name": tname, "count": cnt})

        if table_names:
            if selected_table not in table_names:
                selected_table = table_names[0]

            columns = _get_table_columns(cursor, selected_table)
            pk_cols = [c["name"] for c in columns if c["is_pk"]]
            pk_col = pk_cols[0] if pk_cols else (columns[0]["name"] if columns else None)

            where_sql = ""
            params = []
            if search and columns:
                like_parts = [f"CAST([{c['name']}] AS NVARCHAR(MAX)) LIKE ?" for c in columns]
                where_sql = "WHERE " + " OR ".join(like_parts)
                params = [f"%{search}%"] * len(columns)

            cursor.execute(
                f"SELECT COUNT(*) FROM [dbo].[{selected_table}] {where_sql}",
                *params,
            )
            total_rows = cursor.fetchone()[0]
            total_pages = max(1, (total_rows + page_size - 1) // page_size)
            page = min(page, total_pages)
            offset = (page - 1) * page_size

            col_list = ", ".join(f"[{c['name']}]" for c in columns)
            order_col = pk_col or columns[0]["name"]

            cursor.execute(f"""
                SELECT {col_list}
                FROM [dbo].[{selected_table}]
                {where_sql}
                ORDER BY [{order_col}] DESC
                OFFSET ? ROWS
                FETCH NEXT ? ROWS ONLY
            """, *(params + [offset, page_size]))

            for r in cursor.fetchall():
                raw_dict = {}
                display_list = []
                pk_val = None
                for idx, col in enumerate(columns):
                    val = r[idx]
                    if col["name"] == pk_col:
                        pk_val = val
                    if col["name"] == "Sifre":
                        raw_dict[col["name"]] = ""
                    elif val is None:
                        raw_dict[col["name"]] = ""
                    elif hasattr(val, "strftime"):
                        raw_dict[col["name"]] = val.strftime("%Y-%m-%d %H:%M:%S")
                    else:
                        raw_dict[col["name"]] = str(val)

                    display_list.append(_serialize_cell(val, col["name"]))

                rows.append({
                    "pk": pk_val,
                    "display": display_list,
                    "raw": raw_dict,
                })

    except Exception:
        app.logger.exception("Veritabanı gezgini yüklenemedi.")
        flash("Veritabanı bilgileri okunurken hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/veritabani.html",
        active_nav="veritabani",
        db_name=db_name,
        tables_info=tables_info,
        selected_table=selected_table,
        columns=columns,
        pk_col=pk_col,
        rows=rows,
        search=search,
        page=page,
        total_pages=total_pages,
        total_rows=total_rows,
        tab=tab,
        sql_query="",
        sql_result=None,
    )


@app.route("/admin/veritabani/<tablo_adi>/ekle", methods=["POST"])
@admin_required
def admin_veritabani_satir_ekle(tablo_adi):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        valid_tables = _get_dbo_tables(cursor)
        if tablo_adi not in valid_tables:
            flash("Geçersiz tablo adı.", "error")
            return redirect(url_for("admin_veritabani"))

        columns = _get_table_columns(cursor, tablo_adi)
        insert_cols = []
        insert_vals = []

        for col in columns:
            if col["is_identity"]:
                continue
            raw_val = request.form.get(f"col_{col['name']}", "")
            if raw_val.strip() == "" and (col["is_nullable"] or col["default"] is not None):
                continue
            val = _coerce_column_value(col, raw_val, tablo_adi)
            if val is None and not col["is_nullable"] and col["default"] is None:
                raise ValueError(f"'{col['name']}' alanı boş bırakılamaz.")
            insert_cols.append(f"[{col['name']}]")
            insert_vals.append(val)

        if not insert_cols:
            raise ValueError("Eklenecek en az bir alan doldurmalısınız.")

        placeholders = ", ".join(["?"] * len(insert_cols))
        sql = f"INSERT INTO [dbo].[{tablo_adi}] ({', '.join(insert_cols)}) VALUES ({placeholders})"
        cursor.execute(sql, *insert_vals)
        conn.commit()
        flash(f"'{tablo_adi}' tablosuna yeni kayıt başarıyla eklendi.", "success")

    except ValueError as error:
        if conn:
            conn.rollback()
        flash(str(error), "error")
    except pyodbc.Error as db_err:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır ekleme SQL hatası.")
        flash(f"SQL Hatası: {db_err.args[-1] if db_err.args else db_err}", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır ekleme hatası.")
        flash("Kayıt eklenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_veritabani", tablo=tablo_adi))


@app.route("/admin/veritabani/<tablo_adi>/guncelle", methods=["POST"])
@admin_required
def admin_veritabani_satir_guncelle(tablo_adi):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        valid_tables = _get_dbo_tables(cursor)
        if tablo_adi not in valid_tables:
            flash("Geçersiz tablo adı.", "error")
            return redirect(url_for("admin_veritabani"))

        columns = _get_table_columns(cursor, tablo_adi)
        pk_cols = [c for c in columns if c["is_pk"]]
        if not pk_cols:
            raise ValueError("Bu tablonun birincil anahtarı (Primary Key) olmadığı için doğrudan güncellenemez.")
        pk_col = pk_cols[0]

        pk_raw = request.form.get("pk_value", "")
        pk_val = _coerce_column_value(pk_col, pk_raw, tablo_adi)
        if pk_val is None:
            raise ValueError("Güncellenecek kayıt kimliği geçersiz.")

        set_clauses = []
        set_vals = []
        for col in columns:
            if col["is_identity"] or col["is_pk"]:
                continue
            raw_val = request.form.get(f"col_{col['name']}", "")

            # Kullanıcı şifresi boş bırakıldıysa mevcut şifreyi koru
            if tablo_adi == "Kullanicilar" and col["name"] == "Sifre" and raw_val.strip() == "":
                continue

            # Kendi yönetici rolünü düşürmeyi engelle
            if (
                tablo_adi == "Kullanicilar"
                and col["name"] == "Rol"
                and str(pk_val) == str(session.get("kullanici_id"))
                and not is_admin_role(raw_val)
            ):
                raise ValueError("Kendi yönetici yetkinizi bu ekrandan kaldıramazsınız.")

            val = _coerce_column_value(col, raw_val, tablo_adi)
            if val is None and not col["is_nullable"]:
                raise ValueError(f"'{col['name']}' alanı boş bırakılamaz.")

            set_clauses.append(f"[{col['name']}] = ?")
            set_vals.append(val)

        if not set_clauses:
            raise ValueError("Güncellenecek alan bulunamadı.")

        set_vals.append(pk_val)
        sql = f"UPDATE [dbo].[{tablo_adi}] SET {', '.join(set_clauses)} WHERE [{pk_col['name']}] = ?"
        cursor.execute(sql, *set_vals)
        conn.commit()
        flash(f"'{tablo_adi}' tablosundaki #{pk_val} numaralı kayıt güncellendi.", "success")

    except ValueError as error:
        if conn:
            conn.rollback()
        flash(str(error), "error")
    except pyodbc.Error as db_err:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır güncelleme SQL hatası.")
        flash(f"SQL Hatası: {db_err.args[-1] if db_err.args else db_err}", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır güncelleme hatası.")
        flash("Kayıt güncellenemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_veritabani", tablo=tablo_adi))


@app.route("/admin/veritabani/<tablo_adi>/sil", methods=["POST"])
@admin_required
def admin_veritabani_satir_sil(tablo_adi):
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        valid_tables = _get_dbo_tables(cursor)
        if tablo_adi not in valid_tables:
            flash("Geçersiz tablo adı.", "error")
            return redirect(url_for("admin_veritabani"))

        columns = _get_table_columns(cursor, tablo_adi)
        pk_cols = [c for c in columns if c["is_pk"]]
        if not pk_cols:
            raise ValueError("Birincil anahtarı olmayan tablodan satır silinemez.")
        pk_col = pk_cols[0]

        pk_val = _coerce_column_value(pk_col, request.form.get("pk_value", ""), tablo_adi)
        if pk_val is None:
            raise ValueError("Silinecek kayıt kimliği geçersiz.")

        if tablo_adi == "Kullanicilar" and str(pk_val) == str(session.get("kullanici_id")):
            raise ValueError("Aktif yönetici hesabınızı silemezsiniz.")

        cursor.execute(
            f"DELETE FROM [dbo].[{tablo_adi}] WHERE [{pk_col['name']}] = ?",
            pk_val,
        )
        conn.commit()
        flash(f"'{tablo_adi}' tablosundan #{pk_val} numaralı kayıt silindi.", "success")

    except ValueError as error:
        if conn:
            conn.rollback()
        flash(str(error), "error")
    except pyodbc.Error as db_err:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır silme SQL hatası.")
        flash(f"Kayıt silinemedi (ilişkili kayıtlar bulunabilir): {db_err.args[-1] if db_err.args else db_err}", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("Veritabanı satır silme hatası.")
        flash("Kayıt silinemedi.", "error")
    finally:
        if conn:
            conn.close()

    return redirect(url_for("admin_veritabani", tablo=tablo_adi))


@app.route("/admin/veritabani/sql", methods=["GET", "POST"])
@admin_required
def admin_veritabani_sql():
    if request.method == "GET":
        return redirect(url_for("admin_veritabani", sekme="sql"))

    sql_query = request.form.get("sql_query", "").strip()
    confirm_write = request.form.get("confirm_write") == "1"

    conn = None
    tables_info = []
    db_name = ""
    sql_result = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        cursor.execute("SELECT DB_NAME()")
        db_name = cursor.fetchone()[0]

        for tname in _get_dbo_tables(cursor):
            cursor.execute(f"SELECT COUNT(*) FROM [dbo].[{tname}]")
            tables_info.append({"name": tname, "count": cursor.fetchone()[0]})

        if not sql_query:
            raise ValueError("Lütfen çalıştırmak istediğiniz SQL sorgusunu yazın.")

        if BLOCKED_SQL_PATTERN.search(sql_query):
            raise ValueError("Güvenlik nedeniyle veritabanını/sunucuyu yok edebilecek sistem komutları engellendi.")

        first_token_match = re.match(r"^\s*(?:--[^\n]*\n|\s)*([A-Za-z]+)", sql_query)
        first_token = first_token_match.group(1).upper() if first_token_match else ""
        is_read_only = first_token in ("SELECT", "WITH")

        if not is_read_only and not confirm_write:
            raise ValueError(
                "INSERT, UPDATE, DELETE veya şema değişikliği sorgularını çalıştırmak için "
                "'Veritabanında değişiklik yapmayı onaylıyorum' kutucuğunu işaretlemelisiniz."
            )

        cursor.execute(sql_query)

        if cursor.description:
            result_cols = [desc[0] for desc in cursor.description]
            fetched = cursor.fetchmany(501)
            truncated = len(fetched) > 500
            fetched = fetched[:500]
            result_rows = [
                [_serialize_cell(val, result_cols[i]) for i, val in enumerate(row)]
                for row in fetched
            ]
            if not is_read_only:
                conn.commit()
            sql_result = {
                "type": "table",
                "columns": result_cols,
                "rows": result_rows,
                "count": len(result_rows),
                "truncated": truncated,
            }
        else:
            affected = cursor.rowcount
            conn.commit()
            sql_result = {
                "type": "message",
                "affected": affected,
                "message": f"Sorgu başarıyla çalıştırıldı. Etkilenen satır sayısı: {affected if affected >= 0 else 0}",
            }
            # Satır sayılarını güncelle
            tables_info = []
            for tname in _get_dbo_tables(cursor):
                cursor.execute(f"SELECT COUNT(*) FROM [dbo].[{tname}]")
                tables_info.append({"name": tname, "count": cursor.fetchone()[0]})

    except ValueError as error:
        if conn:
            conn.rollback()
        flash(str(error), "error")
    except pyodbc.Error as db_err:
        if conn:
            conn.rollback()
        flash(f"SQL Çalıştırma Hatası: {db_err.args[-1] if db_err.args else db_err}", "error")
    except Exception:
        if conn:
            conn.rollback()
        app.logger.exception("SQL konsolu hatası.")
        flash("Sorgu çalıştırılırken beklenmeyen bir hata oluştu.", "error")
    finally:
        if conn:
            conn.close()

    return render_template(
        "admin/veritabani.html",
        active_nav="veritabani",
        db_name=db_name,
        tables_info=tables_info,
        selected_table=tables_info[0]["name"] if tables_info else "",
        columns=[],
        pk_col=None,
        rows=[],
        search="",
        page=1,
        total_pages=1,
        total_rows=0,
        tab="sql",
        sql_query=sql_query,
        sql_result=sql_result,
    )


# ==========================================
# VERİTABANI TESTİ (YALNIZCA YÖNETİCİ)
# ==========================================

@app.route("/db-test")
@admin_required
def db_test():
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT DB_NAME()")
        db_name = cursor.fetchone()[0]
        return f"Veritabanı bağlantısı başarılı! Veritabanı: {db_name}"
    except Exception:
        app.logger.exception("Bağlantı hatası")
        return "Veritabanı bağlantısı kurulamadı. Sunucu loglarını kontrol edin.", 500
    finally:
        if conn:
            conn.close()


# ==========================================
# UYGULAMAYI ÇALIŞTIR
# ==========================================

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "1") == "1")
