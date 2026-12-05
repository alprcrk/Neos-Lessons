# Moviex

Neos Yazılım Akademisi'nde ekip olarak geliştirdiğimiz, Django tabanlı film ve dizi izleme platformu.

## Özellikler

- Kayıt, e-posta ile hesap aktivasyonu ve e-postayla şifre sıfırlama bağlantısı
- Hesap başına en fazla 5 profil; profil başına yaş ayarı (çocuk profili yalnızca yaşına uygun içeriği görür, uygun olmayan sayfalar açılmaz)
- Ana sayfada öne çıkanlar vitrini, "İzlemeye devam et", Listem, yeni eklenenler, en yüksek puanlılar, canlı yayınlar ve tür satırları
- Film / dizi sayfalarında tür filtresi ve sıralama (en yeni, puan, A→Z)
- Başlık, oyuncu, yönetmen ve türde arama; Türkçe karakter duyarlı, yazarken canlı öneri
- Sayfa yenilemeden Listeme ekle / çıkar
- İzleme geçmişi; dizilerde kaldığın bölüm, önceki / sonraki bölüm
- Yorum ve 1–5 yıldız puanlama, puan dağılımı, kendi yorumunu silme
- Canlı TV kanalları (HLS), kanal geçişi
- Yeni film/dizi eklendiğinde otomatik bildirim
- İletişim formu (mesajlar admin panelinde), özel 404 / 500 sayfaları
- iyzico ile aylık / yıllık abonelik ödemesi (test ortamı); izleme sayfaları yalnızca aktif abonelere açık
- Gelişmiş admin paneli: görsel önizleme, arama, filtreler, puan sütunu

## Arayüz

Tek bir tasarım sistemi (`appMy/static/moviex/app.css` + `app.js`) kullanılır; Bootstrap/jQuery bağımlılığı yoktur.
Koyu tema, mobilde alt menü, yatay kaydırılan içerik satırları ve erişilebilir formlar içerir.

## Testler

```bash
python manage.py test appUser appMy
```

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
