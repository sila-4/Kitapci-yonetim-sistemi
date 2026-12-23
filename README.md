
# Kitaplık — Online Kitapçı & Yönetim Sistemi

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web%20Framework-000000?style=flat-square&logo=flask&logoColor=white)
![SQL Server](https://img.shields.io/badge/Microsoft%20SQL%20Server-T--SQL-CC2927?style=flat-square&logo=microsoftsqlserver&logoColor=white)
![pyodbc](https://img.shields.io/badge/Database-pyodbc-FF4FA3?style=flat-square)

**Kitaplık**, bir kitapçıyı uçtan uca dijital ortama taşıyan; **Python (Flask)** ve **Microsoft SQL Server** tabanlı modern bir e-ticaret ve mağaza yönetim sistemidir. Koyu gece mavisi ve sıcak pembe (`#10121b` & `#FF4FA3`) temasıyla hem müşteriler için akıcı bir alışveriş deneyimi hem de yöneticiler için doğrudan veritabanı erişimli kapsamlı bir yönetim paneli sunar.

---

##  Özellikler

### Mağaza & Müşteri Arayüzü
- **Katalog, Arama & Sıralama:** Kitap adı, yazar veya ISBN ile arama; isme ve fiyata göre sıralama; sayfalanmış kitap listesi.
- **Kitap Detay Sayfası:** Kapak görseli, yazar, kategori, yayınevi, ISBN, yayın tarihi, açıklama ve canlı stok durumu.
- **Alışveriş Sepeti:** Oturum tabanlı sepet, stok sınırına duyarlı miktar güncelleme ve ürün çıkarma.
- **Demo Ödeme Entegrasyonu:** İleride gerçek ödeme kuruluşlarına (iyzico, PayTR, Stripe vb.) kolayca uyarlanabilen `DemoPaymentProvider` katmanı üzerinden Kredi/Banka Kartı (interaktif kart önizleme + test kartı doldurma), Havale/EFT ve Kapıda Ödeme (Demo) seçenekleri.
- **Siparişlerim & Takip:** Ana sayfada son sipariş özeti, `/siparislerim` sayfasında harcama/durum istatistikleri, duruma göre filtreleme, sipariş detayları ve uygun durumdaki siparişler için **otomatik stok iadeli iptal**.

###  Yönetici Paneli (`/admin`)
- **Genel Bakış (Dashboard):** Toplam kitap, sipariş, ciro, kullanıcı, bekleyen sipariş ve kritik stok (`< 5`) göstergeleri; son siparişler, kategori dağılımı ve tek tıkla kritik stok güncelleme.
- **Kitap Yönetimi:** Arama, kategori ve stok durumu filtreleme, tablo içi hızlı fiyat/stok güncelleme, kitap ekleme/düzenleme/silme, kapak görseli yükleme (`JPG/JPEG/PNG/WEBP`) veya harici URL desteği.
- **Sipariş Yönetimi:** Tüm müşteri siparişlerini listeleme, teslimat ve ödeme detaylarını inceleme, sipariş durumunu güncelleme (`Onay Bekliyor` → `Ödendi` → `Hazırlanıyor` → `Kargoda` → `Teslim Edildi` / `İptal Edildi`) ve iptal durumunda otomatik stok iadesi.
- **Veri Tabloları Yönetimi:** Kategoriler, Yazarlar, Yayınevleri, Kullanıcılar (rol yönetimi: `Müşteri` / `Yönetici`) ve Ödemeler için tam ekleme, düzenleme ve silme işlemleri.
- **Doğrudan Veritabanı Gezgini & SQL Konsolu (`/admin/veritabani`):**
  - SQL Server'daki tüm `dbo` tablolarını ve satır sayılarını dinamik olarak listeler.
  - Sütun şemasını (`PK`, veri tipi, `IDENTITY`) gösterir; seçilen herhangi bir tabloda doğrudan **satır ekleme (`INSERT`)**, **güncelleme (`UPDATE`)** ve **silme (`DELETE`)** yapılabilir.
  - Dahili **T-SQL Sorgu Konsolu** ile hazır sorgular veya özel sorgular çalıştırılabilir (yazma sorguları için açık onay kutucuğu ve yıkıcı sistem komutlarına karşı koruma içerir).

### Toplu Katalog Aktarımı
- `import_kitaplar.py` aracı ile harici XML kitap kataloğu ISBN-10/ISBN-13 ve fiyat doğrulamasından geçirilerek önce deneme modunda incelenebilir, `--apply` bayrağıyla tek işlem (transaction) içinde SQL Server'a aktarılabilir.

### Güvenlik Önlemleri
- **CSRF Koruması:** Tüm `POST` formlarında oturum tabanlı CSRF token doğrulaması.
- **Yetkilendirme & Oturum Güvenliği:** Parolalar `Werkzeug` ile hashlenir; `@admin_required` yetkisi her istekte veritabanından canlı olarak doğrulanır; `HttpOnly` ve `SameSite=Lax` çerez ayarları aktiftir.
- **IDOR & Açık Yönlendirme Koruması:** Müşteriler yalnızca kendi siparişlerini görüntüleyip iptal edebilir; giriş sonrası `next` yönlendirmeleri yalnızca güvenli iç yollarla sınırlandırılır.
- **Dosya & URL Doğrulama:** Yüklenen kapak görsellerinde uzantı + dosya başlığı (magic-byte) kontrolü ve 5 MB boyut sınırı uygulanır.
- **SQL Injection Koruması & HTTP Başlıkları:** Uygulama genelinde parametreli sorgular (`?`) kullanılır; `X-Content-Type-Options`, `X-Frame-Options` ve `Referrer-Policy` başlıkları otomatik eklenir.

---

## Kullanılan Teknolojiler

| Katman | Teknoloji |
| :--- | :--- |
| **Backend** | Python 3, Flask, Werkzeug |
| **Veritabanı** | Microsoft SQL Server, T-SQL (Triggers & Views), `pyodbc` |
| **Frontend** | HTML5, CSS3 (Özel Koyu Tema), Jinja2, Vanilla JavaScript |
| **Yardımcı Araçlar** | `python-dotenv`, `requests` |

---

## Proje Dizin Yapısı

```text
kitapci-kurtarma/
├── app.py                     # Ana Flask uygulaması, mağaza & yönetici rotaları
├── payment.py                 # Demo ödeme sağlayıcı katmanı (DemoPaymentProvider)
├── create_admin.py            # Yönetici hesabı oluşturma / rol yükseltme CLI aracı
├── import_kitaplar.py         # XML kataloğundan toplu kitap aktarım betiği
├── KitapSatisDB.sql           # SQL Server tablo, trigger ve view oluşturma betiği
├── requirements.txt           # Python bağımlılıkları
├── static/
│   └── css/
│       └── style.css          # Mağaza ve yönetici paneli stilleri
└── templates/
    ├── index.html             # Ana sayfa ve üye son sipariş özeti
    ├── kitap_detay.html       # Kitap detay sayfası
    ├── sepet.html             # Alışveriş sepeti
    ├── siparis_tamamla.html   # Teslimat ve demo ödeme ekranı
    ├── siparis_basarili.html  # Sipariş onay sayfası
    ├── siparislerim.html      # Üye sipariş geçmişi
    ├── siparis_detay.html     # Üye sipariş detayı
    ├── giris.html / kayit.html# Giriş ve üyelik sayfaları
    ├── partials/              # Ortak navbar ve flash bildirim şablonları
    └── admin/                 # Yönetici paneli ve veritabanı gezgini şablonları
```

---

## Veritabanı Mimarisi

`KitapSatisDB.sql` dosyası aşağıdaki ilişkisel yapıyı otomatik oluşturur:

- **Tablolar:** `Kullanicilar`, `Kategoriler`, `Yazarlar`, `Yayinevleri`, `Kitaplar`, `Siparisler`, `SiparisDetaylari`, `Odemeler`
- **Trigger'lar:**
  - `trg_StokKontrolVeDusur`: Sipariş detayı eklendiğinde yeterli stok olup olmadığını kontrol eder ve stoğu otomatik düşürür.
  - `trg_SiparisToplamTutarGuncelle`: Sipariş kalemleri değiştikçe `Siparisler.ToplamTutar` değerini otomatik hesaplar.
  - `trg_OdemeAlindiSiparisGuncelle`: Ödeme kaydı girildiğinde sipariş durumunu otomatik olarak `Ödendi` yapar.
- **View:**
  - `vw_SiparisOzetleri`: Müşteri adı, sipariş tarihi, tutar, durum ve kitap çeşidi özet görünümü.

---

## Kurulum ve Çalıştırma

### 1. Projeyi Klonlayın ve Sanal Ortamı Kurun
```powershell
git clone https://github.com/KULLANICI_ADINIZ/Kitapci-yonetim-sistemi.git
cd Kitapci-yonetim-sistemi

python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Veritabanını Oluşturun
1. **SQL Server Management Studio (SSMS)** üzerinden SQL Server örneğinize bağlanın.
2. `KitapSatisDB` adında yeni bir veritabanı oluşturun.
3. Proje içindeki `KitapSatisDB.sql` dosyasını bu veritabanı üzerinde çalıştırın.

### 3. `.env` Dosyasını Hazırlayın
Proje ana dizininde `.env` dosyası oluşturup kendi SQL Server bilgilerinizi girin:
```env
DB_CONNECTION_STRING="DRIVER={ODBC Driver 18 for SQL Server};SERVER=.\SQLEXPRESS;DATABASE=KitapSatisDB;Trusted_Connection=yes;TrustServerCertificate=yes"
SECRET_KEY="guclu-ve-rastgele-bir-gizli-anahtar"
```
> **Not:** Varsayılan SQL Server örneği kullanıyorsanız `SERVER=.` yazabilirsiniz. `.env` dosyası güvenlik gereği `.gitignore` içindedir ve GitHub'a gönderilmez.

### 4. Yönetici Hesabı Oluşturun
```powershell
.\.venv\Scripts\python.exe create_admin.py
```
*(Mevcut bir üyenin e-postasını girerseniz hesabını `Yönetici` rolüne yükseltir; yeni e-posta girerseniz sıfırdan yönetici hesabı oluşturur.)*

### 5. Uygulamayı Başlatın
```powershell
.\.venv\Scripts\python.exe app.py
```
Tarayıcıdan `http://127.0.0.1:5000` adresini açarak uygulamayı kullanmaya başlayabilirsiniz.

---

## Başlıca Rotalar

| Rota | Açıklama | Erişim |
| :--- | :--- | :--- |
| `/` | Ana sayfa, arama, sıralama ve kitap kataloğu | Herkes |
| `/kitap/<id>` | Kitap detay sayfası | Herkes |
| `/sepet` | Alışveriş sepeti | Herkes |
| `/siparis/tamamla` | Teslimat bilgileri ve demo ödeme adımı | Üye |
| `/siparislerim` | Müşteri sipariş geçmişi ve iptal işlemleri | Üye |
| `/admin` | Yönetici paneli genel bakış | Yönetici |
| `/admin/kitaplar` | Kitap listeleme, ekleme, düzenleme, silme | Yönetici |
| `/admin/siparisler` | Tüm siparişleri görüntüleme ve durum yönetimi | Yönetici |
| `/admin/veritabani` | Doğrudan tablo gezgini (`INSERT`/`UPDATE`/`DELETE`) ve SQL Konsolu | Yönetici |

---

## Demo Ödeme Notu
Ödeme ekranı geliştirme ve sunum amaçlı **demo modunda** çalışmaktadır. Gerçek banka/kart tahsilatı yapılmaz ve girilen test kartı numaraları veritabanında saklanmaz.
