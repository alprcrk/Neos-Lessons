# Moviex

[![Moviex testleri](https://github.com/alprcrk/Neos-Lessons/actions/workflows/moviex.yml/badge.svg)](https://github.com/alprcrk/Neos-Lessons/actions/workflows/moviex.yml)
![Django 5.2 LTS](https://img.shields.io/badge/Django-5.2_LTS-0C4B33?logo=django)
![Python 3.11](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)

Neos Yazılım Akademisi'nde ekip olarak geliştirdiğimiz, Django tabanlı film ve dizi izleme platformu.

**Canlı demo:** https://moviex-nfo5.onrender.com — `demo@moviex.com` / `Demo1234`
(Ücretsiz sunucuda çalışır; bir süre kullanılmadıysa ilk açılış ~1 dakika sürebilir. Ödeme demo modunda simüle edilir.)

![Moviex ana sayfa](docs/anasayfa.jpg)

| Detay sayfası | Mobil |
| --- | --- |
| ![Detay](docs/detay.jpg) | ![Mobil görünüm](docs/mobil.jpg) |

## Özellikler

- Kayıt, e-posta ile hesap aktivasyonu ve e-postayla şifre sıfırlama bağlantısı
- Hesap başına en fazla 5 profil; profil başına yaş ayarı (çocuk profili yalnızca yaşına uygun içeriği görür, uygun olmayan sayfalar açılmaz)
- Ana sayfada öne çıkanlar vitrini, "İzlemeye devam et", Listem, yeni eklenenler, en yüksek puanlılar, canlı yayınlar ve tür satırları
- Film / dizi sayfalarında tür filtresi ve sıralama (en yeni, puan, A→Z)
- Başlık, oyuncu, yönetmen ve türde arama; Türkçe karakter duyarlı, yazarken canlı öneri
- Sayfa yenilemeden Listeme ekle / çıkar
- İzleme geçmişi ve ilerleme: video kaldığın saniyeden açılır, kartlarda ilerleme çubuğu görünür; dizide bölüm bitince sonraki bölüme geri sayım
- İzleme geçmişi ve Listem'deki türlere göre "Sana özel" öneriler
- Yorum ve 1–5 yıldız puanlama, puan dağılımı, kendi yorumunu silme
- Canlı TV kanalları (HLS), kanal geçişi
- Yeni film/dizi eklendiğinde otomatik bildirim
- İletişim formu (mesajlar admin panelinde), özel 404 / 500 sayfaları
- iyzico ile aylık / yıllık abonelik ödemesi (test ortamı); izleme sayfaları yalnızca aktif abonelere açık
- Gelişmiş admin paneli: görsel önizleme, arama, filtreler, puan sütunu
- Güvenlik: giriş denemesi sınırı (15 dakikada 5 hatalı deneme), şifre sıfırlama isteği sınırı, HSTS ve güvenlik başlıkları, kullanıcılar yalnızca kendi profil/liste/yorumlarına erişebilir

## Katalog ve lisanslar

Demo katalogdaki açık lisanslı içerikler Blender Vakfı'nın Creative Commons Attribution (CC BY) lisanslı filmleridir;
videolar resmi YouTube kanallarından gömülü oynatılır, sunucuya video yüklenmez. Her içeriğin detay sayfasında lisans,
atıf ve kaynak bağlantısı gösterilir.

| İçerik | Yıl | Lisans |
| --- | --- | --- |
| Elephants Dream | 2006 | CC BY 2.5 |
| Big Buck Bunny | 2008 | CC BY 3.0 |
| Sintel | 2010 | CC BY 3.0 |
| Tears of Steel | 2012 | CC BY 3.0 |
| Caminandes (dizi, 3 bölüm) | 2013–2016 | CC BY |
| Cosmos Laundromat | 2015 | CC BY |
| Agent 327: Operation Barbershop | 2017 | CC BY |
| Spring | 2019 | CC BY 4.0 |
| Coffee Run | 2020 | CC BY 4.0 |
| Sprite Fright | 2021 | CC BY |
| Charge | 2022 | CC BY |

Atıf: (CC) Blender Foundation | studio.blender.org. Diğer içerikler ekibin orijinal projesinden gelmektedir.
Yaş sınırları içerik incelenerek tarafımızca belirlenmiştir.

Yönetici panelinden yeni içerik eklerken videonun YouTube veya Vimeo adresini girmek yeterlidir; afiş yüklenmezse
YouTube kapak görseli otomatik kullanılır. Lisanslı içerik eklerken **Lisans**, **Yapımcı / atıf** ve **Kaynak** alanlarını doldurun.

## Arayüz

Tek bir tasarım sistemi (`appMy/static/moviex/app.css` + `app.js`) kullanılır; Bootstrap/jQuery bağımlılığı yoktur.
Koyu tema, mobilde alt menü, yatay kaydırılan içerik satırları ve erişilebilir formlar içerir.

## Testler

```bash
python manage.py test appUser appMy   # 56 test
```

Her push'ta GitHub Actions testleri hem SQLite hem PostgreSQL üzerinde çalıştırır ve eksik migration olup olmadığını kontrol eder.

## Mimari

| Katman | Kullanılan |
| --- | --- |
| Backend | Django 5.2 LTS, uygulamalar: `appMy` (katalog, izleme), `appUser` (hesap, profil, abonelik), `appCategory`, `appProfile` |
| Katalog sorguları | `appMy/catalog.py`: yaş filtresi, puan hesaplama, arama, öneri tek yerde |
| Arayüz | Django şablonları + `static/moviex/app.css`, `app.js`, `player.js` (framework yok) |
| Veritabanı | Yerelde SQLite, canlıda `DATABASE_URL` ile PostgreSQL |
| Yayın | Render (gunicorn + whitenoise), `render.yaml` Blueprint |

## Kurulum

```bash
python -m venv myenv
source myenv/bin/activate        # Windows: myenv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env              # değerleri doldurun (isteğe bağlı)
python manage.py migrate
python manage.py loaddata demo_data.json
python manage.py createsuperuser  # admin paneli için
python manage.py runserver
```

- `EMAIL_HOST_PASSWORD` boşsa aktivasyon ve şifre sıfırlama e-postaları terminale yazılır; bağlantıyı oradan açabilirsiniz.
- Ödemeyi denemek için iyzico **sandbox** anahtarlarını `.env` dosyasına girin. Anahtar yoksa ödeme adımı uyarı verir.
- Admin (staff) kullanıcılar abonelik olmadan da içerikleri izleyebilir.

## Ortam değişkenleri

| Değişken | Açıklama |
| --- | --- |
| `DJANGO_SECRET_KEY` | Zorunlu (canlıda) |
| `DJANGO_DEBUG` | `0` canlı, `1` geliştirme |
| `DATABASE_URL` | PostgreSQL adresi (ör. Neon). Boşsa SQLite kullanılır |
| `MOVIEX_DEMO_MODE` | `1`: e-postasız kayıt, simüle ödeme, giriş sayfasında demo hesap |
| `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD` | Aktivasyon ve şifre sıfırlama e-postaları |
| `IYZICO_API_KEY`, `IYZICO_SECRET_KEY` | iyzico sandbox anahtarları |

### Render'da kalıcı veritabanı

Ücretsiz Render sunucusunda SQLite dosyası her yeni yüklemede sıfırlanır. Verilerin kalıcı olması için:

1. [neon.tech](https://neon.tech) üzerinde ücretsiz bir PostgreSQL projesi oluşturun ve bağlantı adresini kopyalayın (`postgresql://...`).
2. Render → moviex servisi → **Environment** → `DATABASE_URL` değerine bu adresi yapıştırın ve kaydedin.
3. Render yeniden yükleme yapar; tablolar, demo içerik ve demo hesap otomatik oluşturulur.

## Güvenlik notları

- Şifreler yalnızca Django'nun hash'lenmiş şifre alanında tutulur; düz metin şifre saklanmaz ve e-postayla gönderilmez.
- Kullanıcılar yalnızca kendi profillerine, listelerine ve hesaplarına erişebilir.
- Gizli anahtarlar koda yazılmaz; `.env` / ortam değişkenlerinden okunur. `db.sqlite3` ve `.env` repoya eklenmez.
