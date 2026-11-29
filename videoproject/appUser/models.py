from django.db import models
from django.contrib.auth.models import User
from appMy.models import *
from datetime import date, timedelta
# from creditcards.models import CardNumberField, CardExpiryField, SecurityCodeField
# from creditcards import types

# profil-edit select
SPECTATOR = (
    ('Genel izleyici', 'Genel izleyici'),
    ('7+', '7+'),
    ('13+', '13+'),
    ('18+', '18+'),
)

LANGUAGE = (
    ('Türkçe', 'Türkçe'),
    ('English', 'English'),
)

# assert types.get_type('4444333322221111') == types.CC_TYPE_VISA
# assert types.get_type('343434343434343') == types.CC_TYPE_AMEX
# assert types.get_type('0000000000000000') == types.CC_TYPE_GENERIC

class PackageType(models.Model):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE, null=True)
    title= models.CharField(("Paket Adı"),max_length=50, null=True)

    def __str__(self):
        return self.title

class UserInfo(models.Model):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE)
    tel = models.CharField(max_length=12)
    # Not: Şifreler yalnızca Django'nun User modelinde, hash'lenmiş olarak tutulur.
    dogum_tarihi = models.DateField(("Doğum Tarihi"),blank=True,null=True)
    package = models.CharField(("Paket Tipi"), max_length=50,null=True,blank=True)
    end_package = models.DateField(("Bitiş Tarihi"), null=True, blank=True)

    def has_active_package(self):
        return bool(self.package) and self.end_package is not None and self.end_package >= date.today()

    def days_remaining(self):
        if not self.end_package:
            return 0
        return max((self.end_package - date.today()).days, 0)


class PaymentAttempt(models.Model):
    """iyzico ödeme formu başlatıldığında oluşturulur; geri dönüşte token ile eşleştirilir."""
    STATUS = (
        ('pending', 'Bekliyor'),
        ('success', 'Başarılı'),
        ('failure', 'Başarısız'),
    )
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE)
    token = models.CharField(("iyzico Token"), max_length=255, unique=True)
    plan = models.CharField(("Paket"), max_length=20)
    amount = models.DecimalField(("Tutar"), max_digits=8, decimal_places=2)
    status = models.CharField(("Durum"), max_length=10, choices=STATUS, default='pending')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.user} - {self.plan} - {self.status}"


class Profil(models.Model):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE)
    name = models.CharField(("Profil Adı"), max_length=50,blank=True,)
    image = models.FileField(("Profil Fotoğrafı"), upload_to='', max_length=100)
    spectator=models.CharField(("İzleyici Kitlesi"), max_length=50, choices=SPECTATOR, null=True)
    language=models.CharField(("Dil Seçimi"), max_length=50, choices=LANGUAGE, null=True)
    def __str__(self):
        return self.name

class ProfilFoto(models.Model):
    image = models.FileField(("Profil Fotoğrafı"), upload_to='', max_length=100)

class Mylist(models.Model):
    profil=models.ForeignKey(Profil, verbose_name=("Profil"), on_delete=models.CASCADE)
    movies= models.ForeignKey(Movie, verbose_name=("Filmler"), on_delete=models.CASCADE, null=True)
    series=models.ForeignKey(Series, verbose_name=("Diziler"), on_delete=models.CASCADE, null=True)

class Bildirim(models.Model):
    name = models.CharField(("Name"), max_length=50)
    description = models.TextField(("Açıklama"), max_length=500)

# class CreditCard(models.Model):
#     cc_number = CardNumberField(('Kart Numarası'))
#     cc_date = CardExpiryField(('Son Kullanma Tarihi'))
#     cc_code = SecurityCodeField(('Güvenlik Kodu'))

# class Film (models.Model):
#     adi = models.CharField(max_length=100)

#     @classmethod
#     def add_film(cls, film_adi):
#         film = cls(adi=film_adi)
#         film.save()
#         return film
    
#     def __str__(self):
#         return self.adi

# class Contact(models.Model):
#     name = models.CharField(("İsim"), max_length=50)
#     email = models.EmailField(("Email"), max_length=254)
#     title = models.CharField(("Konu"), max_length=50)
#     text = models.TextField(("Mesaj"), max_length=500)
    
#     def __str__(self):
#         return self.name
from django.db import models
class Notification(models.Model):
    message = models.CharField(max_length=255)
    
    def __str__(self):
        return self.message[:50]



    

