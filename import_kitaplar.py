
import os
import re
import argparse
import requests
import pyodbc
import xml.etree.ElementTree as ET

from decimal import Decimal, InvalidOperation
from datetime import datetime
from collections import Counter
from dotenv import load_dotenv


load_dotenv()

XML_URL = (
    "https://static.arkadas.com.tr/"
    "ProductImages/XML/MS001_Basic2.xml"
)


# ---------------------------------
# YARDIMCI FONKSİYONLAR
# ---------------------------------

def temizle(metin):
    return re.sub(r"\s+", " ", (metin or "").strip())


def anahtar(metin):
    return temizle(metin).casefold()


def isbn_duzenle(isbn):

    isbn = re.sub(r"[^0-9Xx]", "", isbn or "").upper()

    # ISBN-13 kontrolü
    if len(isbn) == 13 and isbn.isdigit():

        toplam = sum(
            int(rakam) * (1 if i % 2 == 0 else 3)
            for i, rakam in enumerate(isbn[:12])
        )

        kontrol = (10 - toplam % 10) % 10

        if kontrol == int(isbn[-1]):
            return isbn

    # ISBN-10 kontrolü ve ISBN-13'e dönüştürme
    elif len(isbn) == 10:

        if not isbn[:9].isdigit():
            return None

        if not (isbn[-1].isdigit() or isbn[-1] == "X"):
            return None

        toplam = sum(
            int(rakam) * (10 - i)
            for i, rakam in enumerate(isbn[:9])
        )

        son_rakam = 10 if isbn[-1] == "X" else int(isbn[-1])

        if (toplam + son_rakam) % 11 != 0:
            return None

        yeni_isbn = "978" + isbn[:9]

        toplam = sum(
            int(rakam) * (1 if i % 2 == 0 else 3)
            for i, rakam in enumerate(yeni_isbn)
        )

        kontrol = (10 - toplam % 10) % 10

        return yeni_isbn + str(kontrol)

    return None


def fiyat_oku(deger):

    try:
        deger = temizle(deger)

        if not deger:
            return None

        if "," in deger and "." in deger:
            deger = deger.replace(".", "").replace(",", ".")

        elif "," in deger:
            deger = deger.replace(",", ".")

        fiyat = Decimal(deger)

        if not fiyat.is_finite() or fiyat <= 0:
            return None

        return fiyat.quantize(Decimal("0.01"))

    except (InvalidOperation, ValueError):
        return None


def stok_oku(deger):

    try:
        stok = Decimal(temizle(deger))

        if not stok.is_finite() or stok < 0:
            return 0

        return int(stok)

    except (InvalidOperation, ValueError):
        return 0


def xml_kitaplarini_al():

    print("XML kataloğu indiriliyor...")

    response = requests.get(
        XML_URL,
        timeout=60,
        headers={"User-Agent": "KitapciYonetimSistemi/1.0"}
    )

    response.raise_for_status()

    root = ET.fromstring(response.content)

    kitaplar = []

    for item in root.iter():

        if item.tag.split("}")[-1] != "Item":
            continue

        bilgiler = {}

        for alan in item:

            alan_adi = alan.tag.split("}")[-1]
            bilgiler[alan_adi] = temizle(
                "".join(alan.itertext())
            )

        kitaplar.append(bilgiler)

    return kitaplar


# ---------------------------------
# VERİTABANI İŞLEMLERİ
# ---------------------------------

def veritabani_baglan():

    connection_string = os.getenv("DB_CONNECTION_STRING")

    if not connection_string:
        raise RuntimeError(
            ".env dosyasında DB_CONNECTION_STRING bulunamadı."
        )

    return pyodbc.connect(connection_string, timeout=10)


def isim_eslestir(cursor, tablo, id_alani, isim_alani):

    cursor.execute(
        f"SELECT {id_alani}, {isim_alani} FROM {tablo}"
    )

    return {
        anahtar(row[1]): row[0]
        for row in cursor.fetchall()
        if row[1]
    }


def id_getir(cursor, tablo, id_alani, isim_alani, isim, eslesmeler):

    isim = temizle(isim)

    if not isim:
        raise ValueError(f"{tablo} için isim boş olamaz.")

    key = anahtar(isim)

    if key in eslesmeler:
        return eslesmeler[key]

    cursor.execute(
        f"""
        INSERT INTO {tablo} ({isim_alani})
        OUTPUT INSERTED.{id_alani}
        VALUES (?)
        """,
        isim
    )

    yeni_id = cursor.fetchone()[0]

    eslesmeler[key] = yeni_id

    return yeni_id


# ---------------------------------
# XML VERİLERİNİ HAZIRLA
# ---------------------------------

def kitaplari_duzenle(xml_kitaplar):

    hazirlanan = []
    sayac = Counter()

    for book in xml_kitaplar:

        kitap_adi = temizle(book.get("Title"))
        isbn = isbn_duzenle(book.get("StockCode"))

        if not kitap_adi:
            sayac["kitap_adi_eksik"] += 1
            continue

        if not isbn:
            sayac["gecersiz_isbn"] += 1
            continue

        currency = temizle(
            book.get("Currency", "")
        ).upper()

        if currency not in ("TL", "TRY"):
            sayac["uygun_olmayan_para_birimi"] += 1
            continue

        fiyat = fiyat_oku(book.get("MarketPrice", ""))

        if fiyat is None:
            sayac["fiyati_eksik_veya_gecersiz"] += 1
            continue

        yayin_yili = temizle(book.get("PublishYear"))
        yayin_ayi = temizle(book.get("PublishMonth"))

        if yayin_yili.isdigit():

            if yayin_ayi.isdigit() and 1 <= int(yayin_ayi) <= 12:
                yayin_tarihi = (
                    f"{yayin_yili}-{int(yayin_ayi):02d}"
                )
            else:
                yayin_tarihi = yayin_yili

        else:
            yayin_tarihi = None

        hazirlanan.append({
            "isbn": isbn,
            "ad": kitap_adi,
            "yazar": temizle(book.get("Author")) or "Bilinmeyen Yazar",
            "yayinevi": temizle(book.get("Publisher")) or "Bilinmeyen Yayınevi",
            "kategori": temizle(book.get("MainCategory")) or "Diğer",
            "fiyat": fiyat,
            "tedarikci_stok": stok_oku(book.get("StockAmount")),
            "kapak": temizle(book.get("ImagePath")) or None,
            "aciklama": temizle(book.get("Description")) or None,
            "yayin_tarihi": yayin_tarihi
        })

    sayac["kaynak_toplami"] = len(xml_kitaplar)
    sayac["uygun_kayit"] = len(hazirlanan)

    return hazirlanan, sayac


# ---------------------------------
# AKTARIM ÖNCESİ KONTROL
# ---------------------------------

def mevcut_kayitlari_al(cursor):

    cursor.execute("""
        SELECT ISBN
        FROM Kitaplar
        WHERE ISBN IS NOT NULL
    """)

    mevcut_isbnler = {
        isbn_duzenle(row[0])
        for row in cursor.fetchall()
    }

    cursor.execute("""
        SELECT k.KitapAdi, y.YazarAdi, k.ISBN
        FROM Kitaplar k
        LEFT JOIN Yazarlar y ON k.YazarID = y.YazarID
    """)

    eski_kayitlar = set()

    for row in cursor.fetchall():

        # ISBN'siz eski kayıtlarla olası tekrarları önle
        if not row[2] and row[0] and row[1]:
            eski_kayitlar.add(
                (anahtar(row[0]), anahtar(row[1]))
            )

    return mevcut_isbnler, eski_kayitlar


# ---------------------------------
# TOPLU AKTARIM
# ---------------------------------

def katalog_aktar(gercek_aktarim=False):

    conn = None

    try:

        xml_kitaplar = xml_kitaplarini_al()

        kitaplar, sayac = kitaplari_duzenle(xml_kitaplar)

        if not kitaplar:
            print("Aktarılabilecek kitap bulunamadı.")
            return

        conn = veritabani_baglan()
        cursor = conn.cursor()

        mevcut_isbnler, eski_kayitlar = mevcut_kayitlari_al(cursor)

        aktarilacaklar = []
        kaynak_tekrar = set()

        for book in kitaplar:

            isbn = book["isbn"]

            if isbn in kaynak_tekrar:
                sayac["kaynak_tekrari"] += 1
                continue

            kaynak_tekrar.add(isbn)

            if isbn in mevcut_isbnler:
                sayac["veritabaninda_mevcut"] += 1
                continue

            eski_anahtar = (
                anahtar(book["ad"]),
                anahtar(book["yazar"])
            )

            if eski_anahtar in eski_kayitlar:
                sayac["eski_kayit_eslesmesi"] += 1
                continue

            aktarilacaklar.append(book)

        print("\n" + "=" * 45)
        print("TOPLU KİTAP AKTARIM RAPORU")
        print("=" * 45)

        print("XML toplam kitap:", sayac["kaynak_toplami"])
        print("ISBN ve fiyat kontrolünden geçen:", sayac["uygun_kayit"])
        print("Geçersiz ISBN:", sayac["gecersiz_isbn"])
        print("Eksik/geçersiz fiyat:", sayac["fiyati_eksik_veya_gecersiz"])
        print("TL dışında para birimi:", sayac["uygun_olmayan_para_birimi"])
        print("Veritabanında mevcut:", sayac["veritabaninda_mevcut"])
        print("Eski kayıtlarla eşleşen:", sayac["eski_kayit_eslesmesi"])
        print("XML içi tekrar:", sayac["kaynak_tekrari"])

        print("\nYENİ AKTARILACAK KİTAP SAYISI:", len(aktarilacaklar))

        print("\nİLK 5 KAYIT")

        for book in aktarilacaklar[:5]:

            print("-" * 40)
            print("ISBN:", book["isbn"])
            print("Kitap:", book["ad"])
            print("Yazar:", book["yazar"])
            print("Yayınevi:", book["yayinevi"])
            print("Fiyat:", book["fiyat"], "TL")
            print("Tedarikçi stoğu:", book["tedarikci_stok"])
            print("Kapak:", book["kapak"])

        if not gercek_aktarim:

            conn.rollback()

            print("\nDENEME MODU:")
            print("SQL Server üzerinde hiçbir kayıt değiştirilmedi.")
            print("Gerçek aktarım için: python import_kitaplar.py --apply")

            return

        if not aktarilacaklar:

            print("\nYeni aktarılacak kitap bulunmuyor.")
            conn.rollback()
            return

        # Mevcut isim listelerini yükle
        yazarlar = isim_eslestir(
            cursor, "Yazarlar", "YazarID", "YazarAdi"
        )

        yayinevleri = isim_eslestir(
            cursor, "Yayinevleri", "YayineviID", "YayineviAdi"
        )

        kategoriler = isim_eslestir(
            cursor, "Kategoriler", "KategoriID", "KategoriAdi"
        )

        eklenen = 0

        for book in aktarilacaklar:

            yazar_id = id_getir(
                cursor, "Yazarlar", "YazarID",
                "YazarAdi", book["yazar"], yazarlar
            )

            yayinevi_id = id_getir(
                cursor, "Yayinevleri", "YayineviID",
                "YayineviAdi", book["yayinevi"], yayinevleri
            )

            kategori_id = id_getir(
                cursor, "Kategoriler", "KategoriID",
                "KategoriAdi", book["kategori"], kategoriler
            )

            cursor.execute("""
                INSERT INTO Kitaplar
                (
                    KitapAdi,
                    YazarID,
                    KategoriID,
                    YayineviID,
                    Fiyat,
                    StokMiktari,
                    KapakResmi,
                    ISBN,
                    Aciklama,
                    YayinTarihi,
                    TedarikciStokMiktari,
                    FiyatGuncellemeTarihi
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
                book["ad"],
                yazar_id,
                kategori_id,
                yayinevi_id,
                book["fiyat"],
                0,
                book["kapak"],
                book["isbn"],
                book["aciklama"],
                book["yayin_tarihi"],
                book["tedarikci_stok"],
                datetime.now()
            )

            eklenen += 1

        # Bütün kayıtları tek işlemde onayla
        conn.commit()

        print("\n" + "=" * 45)
        print("AKTARIM BAŞARIYLA TAMAMLANDI!")
        print("Eklenen kitap sayısı:", eklenen)
        print("Kendi mağaza stoğu: Başlangıçta 0")
        print("Tedarikçi stoğu: XML'den aktarıldı")
        print("=" * 45)

    except Exception as error:

        if conn:
            conn.rollback()

        print("\nAKTARIM HATASI:", error)
        print("İşlem geri alındı. Kısmi kayıt bırakılmadı.")
        raise

    finally:

        if conn:
            conn.close()


if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="XML kitap kataloğunu SQL Server'a aktarır."
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Gerçek SQL aktarımını gerçekleştir."
    )

    args = parser.parse_args()

    katalog_aktar(gercek_aktarim=args.apply)
