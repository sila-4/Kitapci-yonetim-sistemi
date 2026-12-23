"""
Yönetici hesabı oluşturma veya mevcut kullanıcıyı Yönetici yapma aracı.

Kullanım:
    python create_admin.py
    python create_admin.py --email admin@kitaplik.com --name "Site Yöneticisi" --password "Sifre1234!"
"""

import argparse
import getpass
import os
import pyodbc
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()


def get_connection():
    conn_str = os.getenv("DB_CONNECTION_STRING")
    if not conn_str:
        raise RuntimeError(".env dosyasında DB_CONNECTION_STRING bulunamadı.")
    return pyodbc.connect(conn_str, timeout=5)


def main():
    parser = argparse.ArgumentParser(description="Kitaplık yönetici hesabı oluşturur veya günceller.")
    parser.add_argument("--email", help="Yönetici e-posta adresi")
    parser.add_argument("--name", help="Ad Soyad (yeni hesap oluşturuluyorsa)")
    parser.add_argument("--password", help="Şifre (en az 8 karakter)")
    args = parser.parse_args()

    email = (args.email or input("Yönetici e-posta adresi: ")).strip().lower()
    if not email or "@" not in email:
        print("Hata: Geçerli bir e-posta adresi girin.")
        return

    conn = None
    try:
        conn = get_connection()
        cursor = conn.cursor()

        cursor.execute(
            "SELECT KullaniciID, AdSoyad, Rol FROM Kullanicilar WHERE Email = ?",
            email
        )
        existing = cursor.fetchone()

        if existing:
            cursor.execute(
                "UPDATE Kullanicilar SET Rol = N'Yönetici' WHERE KullaniciID = ?",
                existing[0]
            )
            if args.password:
                if len(args.password) < 8:
                    print("Hata: Şifre en az 8 karakter olmalıdır.")
                    conn.rollback()
                    return
                cursor.execute(
                    "UPDATE Kullanicilar SET Sifre = ? WHERE KullaniciID = ?",
                    generate_password_hash(args.password),
                    existing[0]
                )
            conn.commit()
            print(f"Başarılı: '{existing[1]}' ({email}) kullanıcısı 'Yönetici' rolüne yükseltildi.")
        else:
            name = (args.name or input("Ad Soyad: ")).strip()
            password = args.password or getpass.getpass("Şifre (en az 8 karakter): ")

            if not name:
                print("Hata: Ad Soyad boş olamaz.")
                return
            if len(password) < 8:
                print("Hata: Şifre en az 8 karakter olmalıdır.")
                return

            cursor.execute(
                """
                INSERT INTO Kullanicilar (AdSoyad, Email, Sifre, Rol)
                OUTPUT INSERTED.KullaniciID
                VALUES (?, ?, ?, N'Yönetici')
                """,
                name,
                email,
                generate_password_hash(password)
            )
            new_id = cursor.fetchone()[0]
            conn.commit()
            print(f"Başarılı: Yeni yönetici oluşturuldu (ID: {new_id}, E-posta: {email}).")

    except Exception as exc:
        if conn:
            conn.rollback()
        print(f"Hata: {exc}")
    finally:
        if conn:
            conn.close()


if __name__ == "__main__":
    main()
