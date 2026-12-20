
from flask import Flask, render_template, request, redirect, url_for, flash
from dotenv import load_dotenv
from werkzeug.utils import secure_filename
from decimal import Decimal, InvalidOperation
import pyodbc
import os
import uuid

load_dotenv()

app = Flask(__name__)

app.secret_key = "kitapci-gelistirme-anahtari"

# Görsel yükleme ayarları
app.config["UPLOAD_FOLDER"] = os.path.join(app.static_folder, "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png", "webp"}


# VERİTABANI BAĞLANTISI
def get_db_connection():

    connection_string = os.getenv("DB_CONNECTION_STRING")

    if not connection_string:
        raise RuntimeError("Veritabanı bağlantı bilgisi bulunamadı.")

    return pyodbc.connect(connection_string, timeout=5)


# FORM İÇİN GEREKLİ SEÇENEKLERİ GETİR
def get_form_options(cursor):

    cursor.execute(
        "SELECT KategoriID, KategoriAdi FROM Kategoriler ORDER BY KategoriAdi"
    )
    kategoriler = cursor.fetchall()

    cursor.execute(
        "SELECT YazarID, YazarAdi FROM Yazarlar ORDER BY YazarAdi"
    )
    yazarlar = cursor.fetchall()

    cursor.execute(
        "SELECT YayineviID, YayineviAdi FROM Yayinevleri ORDER BY YayineviAdi"
    )
    yayinevleri = cursor.fetchall()

    return kategoriler, yazarlar, yayinevleri


# ANA SAYFA
@app.route("/")
def index():

    conn = None
    books = []
    db_error = False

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
                k.KapakResmi
            FROM Kitaplar k
            INNER JOIN Yazarlar y ON k.YazarID = y.YazarID
            INNER JOIN Kategoriler kat ON k.KategoriID = kat.KategoriID
            INNER JOIN Yayinevleri yay ON k.YayineviID = yay.YayineviID
            ORDER BY k.KitapAdi
        """)

        for row in cursor.fetchall():

            books.append({
                "id": row[0],
                "title": row[1],
                "author": row[2],
                "category": row[3],
                "publisher": row[4],
                "price": f"{row[5]:.2f}",
                "stock": row[6],
                "cover": row[7]
            })

    except Exception:
        app.logger.exception("Kitaplar yüklenemedi.")
        db_error = True

    finally:
        if conn:
            conn.close()

    return render_template(
        "index.html",
        books=books,
        db_error=db_error
    )


# YENİ KİTAP EKLEME
@app.route("/admin/kitap-ekle", methods=["GET", "POST"])
def kitap_ekle():

    conn = None
    saved_file = None

    kategoriler = []
    yazarlar = []
    yayinevleri = []

    try:
        conn = get_db_connection()
        cursor = conn.cursor()

        kategoriler, yazarlar, yayinevleri = get_form_options(cursor)

        if request.method == "POST":

            kitap_adi = request.form.get("kitap_adi", "").strip()

            try:
                yazar_id = int(request.form.get("yazar_id", ""))
                kategori_id = int(request.form.get("kategori_id", ""))
                yayinevi_id = int(request.form.get("yayinevi_id", ""))

                fiyat = Decimal(
                    request.form.get("fiyat", "").replace(",", ".")
                )

                stok = int(request.form.get("stok", ""))

            except (ValueError, InvalidOperation):
                raise ValueError("Lütfen bütün alanları doğru doldurun.")

            if not kitap_adi or len(kitap_adi) > 255:
                raise ValueError("Kitap adı boş olamaz ve 255 karakteri aşamaz.")

            if not fiyat.is_finite() or fiyat < 0:
                raise ValueError("Fiyat sıfır veya daha büyük olmalıdır.")

            if stok < 0:
                raise ValueError("Stok miktarı negatif olamaz.")

            # Görsel yükleme
            kapak = request.files.get("kapak")
            kapak_yolu = None

            if kapak and kapak.filename:

                guvenli_ad = secure_filename(kapak.filename)
                uzanti = os.path.splitext(guvenli_ad)[1].lower().lstrip(".")

                if uzanti not in ALLOWED_EXTENSIONS:
                    raise ValueError(
                        "Sadece JPG, JPEG, PNG ve WEBP görselleri yükleyebilirsin."
                    )

                dosya_adi = f"{uuid.uuid4().hex}.{uzanti}"

                os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

                saved_file = os.path.join(
                    app.config["UPLOAD_FOLDER"],
                    dosya_adi
                )

                kapak.save(saved_file)

                # SQL Server'a kaydedilecek görsel yolu
                kapak_yolu = f"uploads/{dosya_adi}"

            # Kitabı SQL Server'a kaydet
            cursor.execute("""
                INSERT INTO Kitaplar
                (
                    KitapAdi,
                    YazarID,
                    KategoriID,
                    YayineviID,
                    Fiyat,
                    StokMiktari,
                    KapakResmi
                )
                OUTPUT INSERTED.KitapID
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
                kitap_adi,
                yazar_id,
                kategori_id,
                yayinevi_id,
                fiyat,
                stok,
                kapak_yolu
            )

            yeni_id = cursor.fetchone()[0]

            conn.commit()

            flash(
                f"{kitap_adi} başarıyla eklendi! Kitap numarası: {yeni_id}",
                "success"
            )

            return redirect(url_for("kitap_ekle"))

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
        flash("Kitap eklenirken bir hata oluştu. Terminali kontrol et.", "error")

    finally:
        if conn:
            conn.close()

    return render_template(
        "kitap_ekle.html",
        kategoriler=kategoriler,
        yazarlar=yazarlar,
        yayinevleri=yayinevleri
    )


# VERİTABANI TESTİ
@app.route("/db-test")
def db_test():

    conn = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT DB_NAME()")

        return f"Veritabanı bağlantısı başarılı! Veritabanı: {cursor.fetchone()[0]}"

    except Exception as error:
        app.logger.exception("Bağlantı hatası")
        return f"Bağlantı başarısız: {error}", 500

    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    app.run(debug=True)
