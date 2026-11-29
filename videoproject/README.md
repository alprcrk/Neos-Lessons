# Moviex

Neos Yazılım Akademisi'nde ekip olarak geliştirdiğimiz, Django tabanlı film ve dizi izleme platformu.

## Özellikler

- Kayıt, e-posta ile hesap aktivasyonu ve e-postayla şifre sıfırlama bağlantısı
- Hesap başına en fazla 5 profil (çocuk profili dahil)
- Film / dizi listeleme, arama, "Listem"
- Yorum ve 1–5 yıldız puanlama
- Canlı yayınlar
- iyzico ile aylık / yıllık abonelik ödemesi (test ortamı); izleme sayfaları yalnızca aktif abonelere açık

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

## Güvenlik notları

- Şifreler yalnızca Django'nun hash'lenmiş şifre alanında tutulur; düz metin şifre saklanmaz ve e-postayla gönderilmez.
- Kullanıcılar yalnızca kendi profillerine, listelerine ve hesaplarına erişebilir.
- Gizli anahtarlar koda yazılmaz; `.env` / ortam değişkenlerinden okunur. `db.sqlite3` ve `.env` repoya eklenmez.
