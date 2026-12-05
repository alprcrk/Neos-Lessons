"""Yeni film/dizi eklendiğinde kullanıcılara bildirim oluşturur."""
from django.db.models.signals import post_save
from django.dispatch import receiver

from appMy.models import Movie, Series

from .models import Bildirim


def _announce(kind, instance, created, raw=False, **kwargs):
    # loaddata (raw) ile yüklenen demo verisi için bildirim üretilmez
    if created and not raw:
        Bildirim.objects.create(name=f"Yeni {kind}: {instance.title}"[:50],
                                description=f"{instance.title} kataloğa eklendi. Hemen göz at!")


@receiver(post_save, sender=Movie)
def movie_added(sender, instance, created, raw=False, **kwargs):
    _announce('film', instance, created, raw)


@receiver(post_save, sender=Series)
def series_added(sender, instance, created, raw=False, **kwargs):
    _announce('dizi', instance, created, raw)
