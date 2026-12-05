from django import template
from django.urls import reverse

from appMy.catalog import age_of

register = template.Library()


@register.simple_tag
def detail_url(item, pid):
    name = 'ContentDetail' if item.kind == 'film' else 'SeriesDetail'
    return reverse(name, args=[pid, item.id])


@register.simple_tag
def play_url(item, pid):
    """İçeriğin oynatma adresi; dizide ilk bölüm. Video yoksa boş döner."""
    if item.kind == 'film':
        return reverse('WatchMovie', args=[pid, item.url_id]) if item.url_id else ''
    episodes = item.episodes()
    return reverse('WatchSeries', args=[pid, episodes[0].id]) if episodes else ''


@register.filter
def in_list(item, keys):
    return f"{item.kind}:{item.id}" in (keys or ())


@register.filter
def age_label(item):
    age = age_of(item)
    if age is None:
        return ''
    return 'Genel' if age == 0 else f'{age}+'


@register.filter
def genres(item, count=3):
    return ', '.join(g.title for g in list(item.subcategory.all())[:int(count)])


@register.filter
def stars(value):
    """Ortalama puanı (1-5) tam yıldız sayısına çevirir."""
    try:
        return int(round(float(value)))
    except (TypeError, ValueError):
        return 0


@register.filter
def split_people(value):
    """'Ad Soyad, Ad Soyad' metnini listeye çevirir."""
    return [p.strip() for p in (value or '').split(',') if p.strip()]


@register.filter
def fmt_duration(minutes):
    if not minutes:
        return ''
    h, m = divmod(int(minutes), 60)
    return f'{h} sa {m} dk' if h else f'{m} dk'


@register.filter
def img_url(field, fallback='img/profile/logo-p1.png'):
    """Dosya alanının adresi; dosya yoksa statik yedek görsel."""
    from django.templatetags.static import static
    try:
        if field:
            return field.url
    except ValueError:
        pass
    return static(fallback)


@register.filter
def mmss(seconds):
    """Saniyeyi 1:05:09 / 12:30 biçimine çevirir."""
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return ''
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f'{h}:{m:02d}:{s:02d}' if h else f'{m}:{s:02d}'
