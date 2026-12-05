import datetime
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.contrib.auth.models import User
from django.utils.text import slugify
from appCategory.models import *
import re

from embed_video.fields import EmbedVideoField
from django.db.models.signals import pre_save
from django.dispatch import receiver

def current_year():
    return datetime.date.today().year


def max_value_current_year(value):
    return MaxValueValidator(current_year())(value)

class SeriesVideo(models.Model):
    title = models.CharField(("Dizi Adı"), max_length=50,null=True)
    url = EmbedVideoField(null=True)
    sezon = models.CharField(("Sezon"), max_length=50)
    bölüm = models.CharField(("Bölüm"), max_length=50)
    def __str__(self):
        return self.title

class MoviesVideo(models.Model):
    title = models.CharField(("Film Adı"), max_length=50,null=True)
    url = EmbedVideoField(null=True)
    def __str__(self):
        return self.title

class CanlıVideo(models.Model):
    title = models.CharField(("Kanal Adı"), max_length=50,null=True)
    image = models.ImageField(("Kanal Resmi"), upload_to="CanlıYayın")
    url = models.CharField(("Url"), max_length=150)
    def __str__(self):
        return self.title

#Film işaretcileri
class MovieMaker(models.Model):
    title = models.CharField(("Başlığı"), max_length=50,blank=True,null=True)
    text = models.TextField(("Açıklaması"),max_length=250,blank=True,null=True)
    image = models.ImageField(("Sembol"), upload_to=None,blank=True,null=True)

    AGE_MARKERS = {'genelizleyici': 0, '7+': 7, '13+': 13, '18+': 18}

    class Meta:
        verbose_name = "İzleyici işaretçisi"
        verbose_name_plural = "İzleyici işaretçileri"

    @property
    def age(self):
        """Yaş sınırı işaretçisiyse yaşı (0/7/13/18), değilse None döner."""
        key = (self.title or '').replace(' ', '').lower().replace('i̇', 'i')
        return self.AGE_MARKERS.get(key)

    def __str__(self):
        return self.title or ''

_YT_RE = re.compile(r'(?:youtube(?:-nocookie)?\.com/(?:watch\?(?:.*&)?v=|embed/|shorts/)|youtu\.be/)([A-Za-z0-9_-]{11})')


def youtube_id(url):
    """YouTube adresinden 11 karakterlik video kimliğini döndürür; YouTube değilse None."""
    m = _YT_RE.search(url or '')
    return m.group(1) if m else None


class OpenContentMixin(models.Model):
    """Açık lisanslı içerikler için uzak afiş ve lisans bilgisi.

    Afiş önceliği: yüklenen görsel > poster_url > videonun YouTube kapak görseli.
    """
    poster_url = models.URLField(("Afiş adresi (isteğe bağlı)"), blank=True)
    license = models.CharField(("Lisans"), max_length=80, blank=True,
                               help_text="Ör. CC BY 4.0. Doluysa detay sayfasında gösterilir.")
    credit = models.CharField(("Yapımcı / atıf"), max_length=120, blank=True,
                              help_text="Ör. (CC) Blender Foundation | studio.blender.org")
    source_url = models.URLField(("Kaynak sayfası"), blank=True)

    class Meta:
        abstract = True

    def _video_url(self):
        raise NotImplementedError

    @property
    def youtube_id(self):
        return youtube_id(self._video_url())

    @property
    def poster_src(self):
        if self.image:
            return self.image.url
        if self.poster_url:
            return self.poster_url
        if self.youtube_id:
            return f'https://i.ytimg.com/vi/{self.youtube_id}/maxresdefault.jpg'
        return ''

    @property
    def poster_fallback(self):
        """Yüksek çözünürlüklü kapak yoksa kullanılacak, her videoda bulunan kapak."""
        if not self.image and not self.poster_url and self.youtube_id:
            return f'https://i.ytimg.com/vi/{self.youtube_id}/hqdefault.jpg'
        return ''

    @property
    def is_remote_poster(self):
        return not self.image and bool(self.poster_src)


# FİLM CLASS
class Movie(OpenContentMixin):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE, null=True)
    title = models.CharField(("Film Adı"), max_length=50)
    text = models.TextField(("Film Açıklama"), max_length=500, blank=True)
    image = models.ImageField(("Film Resim"), upload_to=None, blank=True, null=True)
    yil = models.PositiveIntegerField(default=current_year, validators=[MinValueValidator(1984), max_value_current_year])
    category = models.ForeignKey(Category, verbose_name=("Category"), on_delete=models.CASCADE, blank=True, null=True)
    subcategory = models.ManyToManyField(Subcategory, verbose_name=("Alt Category"), blank=True)
    cast = models.TextField(("Oyuncular"), max_length=500, blank=True)
    director = models.CharField(("Yönetmen"), max_length=50, blank=True)
    writers = models.CharField(("Senarist"), max_length=50, blank=True)
    slug = models.SlugField(("Slug Film"), blank=True, null=True)
    moviemaker = models.ManyToManyField(MovieMaker, verbose_name=("İzleyici İşaretçileri"))
    fragman = models.FileField(("Frgaman"), upload_to=None, max_length=100, null=True, blank=True)
    url = models.ForeignKey(MoviesVideo, verbose_name=("Film"), on_delete=models.CASCADE, null=True)
    duration = models.PositiveSmallIntegerField(("Süre (dk)"), blank=True, null=True)

    kind = 'film'

    class Meta:
        verbose_name = "Film"
        verbose_name_plural = "Filmler"

    @property
    def release_year(self):
        return self.yil

    def _video_url(self):
        return self.url.url if self.url_id and self.url else ''

    def __str__(self):
        return self.title

# ********************
# DİZİ CLASS
class Series(OpenContentMixin):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE,null=True)
    title=models.CharField(("Dizi Adı"), max_length=50)
    text=models.TextField(("Dizi Açıklama"),max_length=500)
    image=models.ImageField(("Dizi Resim"), upload_to=None, blank=True)
    category=models.ForeignKey(Category, verbose_name=("Category"), on_delete=models.CASCADE)
    subcategory=models.ManyToManyField(Subcategory, verbose_name=("Alt Category"),blank=True)
    year=models.PositiveIntegerField(default=current_year, validators=[MinValueValidator(1984), max_value_current_year])
    cast=models.TextField(("Oyuncular"),max_length=500, blank=True)
    director=models.CharField(("Yönetmen"), max_length=50, blank=True)
    writers=models.CharField(("Senarist"), max_length=50, blank=True)
    slug=models.SlugField(("Slug Dizi"),blank=True,null=True)
    moviemaker=models.ManyToManyField(MovieMaker, verbose_name=("İzleyici İşaretçileri"),blank=True)
    fragman = models.FileField(("Frgaman"), upload_to=None, max_length=100,null=True, blank=True)
    url = models.ManyToManyField(SeriesVideo, verbose_name=("Dizi"))

    kind = 'dizi'

    class Meta:
        verbose_name = "Dizi"
        verbose_name_plural = "Diziler"

    def save(self, *args, **kwargs):
        self.slug = slugify(self.title)
        super(Series, self).save(*args, **kwargs)

    @property
    def release_year(self):
        return self.year

    def _video_url(self):
        eps = self.episodes()
        return eps[0].url if eps else ''

    def episodes(self):
        """Bölümleri sezon/bölüm numarasına göre (sayısal) sıralı döndürür."""
        def key(ep):
            def num(v):
                try:
                    return int(v)
                except (TypeError, ValueError):
                    return 0
            return (num(ep.sezon), num(ep.bölüm), ep.id)
        return sorted(self.url.all(), key=key)

    def __str__(self):
        return self.title


class Comment(models.Model):
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.CASCADE)
    movie = models.ForeignKey(Movie, verbose_name=("Film"), blank=True, null=True, on_delete=models.CASCADE)
    series = models.ForeignKey(Series, verbose_name=("Dizi"), blank=True, null=True, on_delete=models.CASCADE)
    text = models.TextField(("Yorum"),max_length=800)
    date_now = models.DateTimeField(("Tarih ve Saat"), auto_now_add=True) 
    star = models.IntegerField(("Yorum Puanı"),default=5)

    class Meta:
        ordering = ['-date_now']
        verbose_name = "Yorum"
        verbose_name_plural = "Yorumlar"

    def __str__(self):
        return f"{self.user} - {self.movie or self.series}"






class ContactMessage(models.Model):
    """İletişim formundan gelen mesajlar; admin panelinden okunur."""
    user = models.ForeignKey(User, verbose_name=("Kullanıcı"), on_delete=models.SET_NULL, null=True, blank=True)
    name = models.CharField(("Ad Soyad"), max_length=80)
    email = models.EmailField(("E-posta"))
    subject = models.CharField(("Konu"), max_length=120)
    message = models.TextField(("Mesaj"), max_length=2000)
    created_at = models.DateTimeField(("Tarih"), auto_now_add=True)
    is_read = models.BooleanField(("Okundu"), default=False)

    class Meta:
        ordering = ['-created_at']
        verbose_name = "İletişim mesajı"
        verbose_name_plural = "İletişim mesajları"

    def __str__(self):
        return f"{self.name} - {self.subject}"
