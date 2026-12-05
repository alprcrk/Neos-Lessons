"""Katalog sorguları: profil yaş filtresi, puan, arama ve satır (rail) verileri.

View'ler içeriği doğrudan Movie/Series.objects ile değil buradan alır; böylece
çocuk profili filtresi, ortalama puan ve sorgu optimizasyonu tek yerde kalır.
"""
from django.db.models import Avg, Count

from appCategory.models import Subcategory

from .models import Movie, MovieMaker, Series

# Profil ayarı -> izleyebileceği en yüksek yaş sınırı
SPECTATOR_MAX_AGE = {'Genel izleyici': 0, '7+': 7, '13+': 13, '18+': 18}
ADULT = 18


def max_age(profil):
    if profil is None:
        return ADULT
    return SPECTATOR_MAX_AGE.get(profil.spectator, ADULT)


def _age_filter(qs, profil):
    limit = max_age(profil)
    if limit >= ADULT:
        return qs
    allowed, blocked = [], []
    for marker in MovieMaker.objects.all():
        if marker.age is None:
            continue
        (allowed if marker.age <= limit else blocked).append(marker.id)
    # Kısıtlı profilde yaş işaretçisi olmayan içerik de gösterilmez.
    return qs.filter(moviemaker__in=allowed).exclude(moviemaker__in=blocked).distinct()


def _decorate(qs):
    return (qs.annotate(rating=Avg('comment__star'), rating_count=Count('comment', distinct=True))
              .prefetch_related('subcategory', 'moviemaker'))


def movies(profil=None):
    return _decorate(_age_filter(Movie.objects.all(), profil)).select_related('url', 'category')


def series(profil=None):
    return _decorate(_age_filter(Series.objects.all(), profil)).select_related('category')


def can_view(profil, item):
    """Profil bu içeriği yaş sınırı açısından görebilir mi?"""
    qs = Movie.objects.filter(id=item.id) if item.kind == 'film' else Series.objects.filter(id=item.id)
    return _age_filter(qs, profil).exists()


def age_of(item):
    ages = [m.age for m in item.moviemaker.all() if m.age is not None]
    return max(ages) if ages else None


def newest(profil, limit=None):
    items = sorted(list(movies(profil)) + list(series(profil)),
                   key=lambda i: (i.release_year or 0, i.id), reverse=True)
    return items[:limit] if limit else items


def top_rated(profil, limit=12):
    items = [i for i in list(movies(profil)) + list(series(profil)) if i.rating]
    items.sort(key=lambda i: (i.rating, i.rating_count), reverse=True)
    return items[:limit]


def by_genre(profil):
    """[(Subcategory, [içerikler])] — boş türler atlanır."""
    all_items = list(movies(profil)) + list(series(profil))
    rows = []
    for genre in Subcategory.objects.all().order_by('title'):
        items = [i for i in all_items if any(g.id == genre.id for g in i.subcategory.all())]
        if items:
            rows.append((genre, items))
    return rows


def featured(profil, limit=6):
    """Vitrin: fragmanlı en yeni içerikler ile açık lisanslı (YouTube) içerikler sırayla karışık."""
    items = newest(profil)
    with_trailer = [i for i in items if i.fragman]
    open_items = [i for i in items if not i.fragman and i.youtube_id]
    mixed = []
    for pair in zip(with_trailer, open_items):
        mixed.extend(pair)
    longer = with_trailer if len(with_trailer) > len(open_items) else open_items
    mixed.extend(longer[min(len(with_trailer), len(open_items)):])
    return mixed[:limit]


def similar(profil, item, limit=8):
    genre_ids = {g.id for g in item.subcategory.all()}
    pool = [i for i in list(movies(profil)) + list(series(profil))
            if not (i.kind == item.kind and i.id == item.id)]
    scored = [(len(genre_ids & {g.id for g in i.subcategory.all()}), i) for i in pool]
    scored = [s for s in scored if s[0] > 0]
    scored.sort(key=lambda s: (s[0], s[1].rating or 0), reverse=True)
    return [i for _, i in scored[:limit]]


def _fold(text):
    """Türkçe karakterlere duyarlı, büyük/küçük harf bağımsız karşılaştırma için."""
    return (text or '').replace('İ', 'i').replace('I', 'ı').lower()


def search(profil, query, limit=None):
    """Başlık, oyuncu, yönetmen, senarist ve türde arar. Başlık eşleşmesi öne alınır.

    SQLite'ta icontains Türkçe karakterlerde büyük/küçük harf ayırdığı için
    eşleşme Python tarafında yapılır; katalog boyutu için yeterince hızlıdır.
    """
    q = _fold(query).strip()
    if not q:
        return []
    results = []
    for item in list(movies(profil)) + list(series(profil)):
        title = _fold(item.title)
        if q in title:
            score = 3 if title.startswith(q) else 2
        elif q in _fold(f"{item.cast} {item.director} {item.writers}"):
            score = 1
        elif any(q in _fold(g.title) for g in item.subcategory.all()):
            score = 0.5
        else:
            continue
        results.append((score, item))
    results.sort(key=lambda r: (r[0], r[1].rating or 0), reverse=True)
    items = [i for _, i in results]
    return items[:limit] if limit else items


def for_you(profil, history, list_items, limit=12):
    """İzleme geçmişi ve Listem'deki türlere göre öneri.

    Her türe, o türdeki izlenen/listelenen içerik sayısı kadar ağırlık verilir;
    profilin zaten izlediği veya listesine eklediği içerikler önerilmez.
    Geçmiş yoksa boş liste döner (satır gösterilmez).
    """
    seen = {(i.kind, i.id) for i in list(history) + list(list_items)}
    if not seen:
        return []
    weights = {}
    for item in list(history) + list(list_items):
        for g in item.subcategory.all():
            weights[g.id] = weights.get(g.id, 0) + 1
    scored = []
    for item in list(movies(profil)) + list(series(profil)):
        if (item.kind, item.id) in seen:
            continue
        score = sum(weights.get(g.id, 0) for g in item.subcategory.all())
        if score:
            scored.append((score, item.rating or 0, item))
    scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
    return [i for *_, i in scored[:limit]]
