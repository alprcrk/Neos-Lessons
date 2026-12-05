from django.contrib import messages
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import cache_control
from django.views.decorators.http import require_POST

from appCategory.models import Subcategory
from appUser.models import Mylist, Profil, WatchHistory
from appUser.utils import get_own_profil, subscription_required
from . import catalog
from .models import CanlıVideo, Comment, ContactMessage, Movie, MoviesVideo, Series, SeriesVideo, youtube_id

from appUser import signals  # noqa: F401  (sinyallerin yüklenmesi için)

LOGIN = "/LoginUser/"


# ---------------------------------------------------------------------------
# Yardımcılar
# ---------------------------------------------------------------------------

def _list_keys(profil):
    """Profilin listesindeki içerikler: {'film:3', 'dizi:4'} — kartlarda 'listede' durumu için."""
    keys = set()
    for row in Mylist.objects.filter(profil=profil).values('movies_id', 'series_id'):
        if row['movies_id']:
            keys.add(f"film:{row['movies_id']}")
        if row['series_id']:
            keys.add(f"dizi:{row['series_id']}")
    return keys


def _base_context(profil, **extra):
    ctx = {'profil': profil, 'list_keys': _list_keys(profil)}
    ctx.update(extra)
    return ctx


def _add_to_mylist(request, profil, **item):
    _, created = Mylist.objects.get_or_create(profil=profil, **item)
    if not created:
        messages.info(request, "Bu içerik zaten listenizde.")


def _is_ajax(request):
    return request.headers.get('x-requested-with') == 'XMLHttpRequest' or \
        'application/json' in request.headers.get('accept', '')


def _guard_age(request, profil, item):
    """Çocuk profilinde yaşa uygun olmayan içeriğe erişimi engeller."""
    if catalog.can_view(profil, item):
        return None
    messages.warning(request, "Bu içerik profilinizin yaş ayarına uygun değil.")
    return redirect('index', pid=profil.id)


# ---------------------------------------------------------------------------
# Herkese açık sayfalar
# ---------------------------------------------------------------------------

def indexPage(request):
    if request.user.is_authenticated:
        return redirect('ProfileUser')
    posters = [i for i in catalog.newest(None) if i.poster_src][:12]
    return render(request, 'index.html', {'posters': posters})


def ContactUs(request, pid=None):
    profil = None
    if pid and request.user.is_authenticated:
        profil = Profil.objects.filter(id=pid, user=request.user).first()
    user = request.user if request.user.is_authenticated else None
    form = {'name': user.get_full_name() if user else '', 'email': user.email if user else '',
            'title': '', 'text': ''}

    if request.method == "POST":
        form = {k: (request.POST.get(k) or '').strip() for k in ('name', 'email', 'title', 'text')}
        if request.POST.get('website'):  # bot tuzağı: gerçek kullanıcı bu gizli alanı doldurmaz
            return redirect(request.path)
        try:
            validate_email(form['email'])
            email_ok = True
        except ValidationError:
            email_ok = False
        if not all(form.values()):
            messages.warning(request, "Lütfen tüm alanları doldurun.")
        elif not email_ok:
            messages.warning(request, "Geçerli bir e-posta adresi girin.")
        else:
            ContactMessage.objects.create(user=user, name=form['name'][:80], email=form['email'],
                                          subject=form['title'][:120], message=form['text'][:2000])
            messages.success(request, "Mesajınız bize ulaştı. En kısa sürede dönüş yapacağız.")
            return redirect(request.path)
    return render(request, 'contact.html', {"profil": profil, 'form': form})


def SssPage(request, pid=None):
    profil = None
    if pid and request.user.is_authenticated:
        profil = Profil.objects.filter(id=pid, user=request.user).first()
    return render(request, 'sss.html', {"profil": profil})


# ---------------------------------------------------------------------------
# Keşfet
# ---------------------------------------------------------------------------

@login_required(login_url=LOGIN)
def index(request, pid, slug="all"):
    profil = get_own_profil(request, pid)
    history = (WatchHistory.objects.filter(profil=profil)
               .select_related('movie', 'series', 'episode')[:12])
    continue_items = [h for h in history if h.item and catalog.can_view(profil, h.item)]
    my_list = [m.item for m in Mylist.objects.filter(profil=profil).select_related('movies', 'series') if m.item]
    my_list = [i for i in my_list if catalog.can_view(profil, i)]

    unfinished = [h for h in continue_items if not h.finished or h.episode]
    context = _base_context(
        profil,
        title="Anasayfa",
        hero=catalog.featured(profil),
        continue_items=unfinished,
        for_you=catalog.for_you(profil, [h.item for h in continue_items], my_list),
        my_list=my_list,
        newest=catalog.newest(profil, 15),
        top_rated=catalog.top_rated(profil),
        genre_rows=catalog.by_genre(profil),
        canli=CanlıVideo.objects.all(),
    )
    return render(request, 'girisli_index.html', context)


def _browse(request, profil, kind):
    items = list(catalog.movies(profil)) if kind == 'film' else list(catalog.series(profil))
    genre_slug = request.GET.get('tur') or ''
    sort = request.GET.get('sirala') or 'yeni'

    # Sadece bu türde içerik olan alt kategoriler filtre olarak gösterilir
    genre_ids = {g.id for i in items for g in i.subcategory.all()}
    genres = [g for g in Subcategory.objects.all().order_by('title') if g.id in genre_ids]
    active_genre = next((g for g in genres if str(g.id) == genre_slug), None)
    if active_genre:
        items = [i for i in items if any(g.id == active_genre.id for g in i.subcategory.all())]

    if sort == 'puan':
        items.sort(key=lambda i: (i.rating or 0, i.rating_count), reverse=True)
    elif sort == 'az':
        items.sort(key=lambda i: i.title.lower())
    else:
        sort = 'yeni'
        items.sort(key=lambda i: (i.release_year or 0, i.id), reverse=True)

    return _base_context(
        profil,
        kind=kind,
        title="Filmler" if kind == 'film' else "Diziler",
        items=items,
        genres=genres,
        active_genre=active_genre,
        sort=sort,
        hero=[i for i in items if i.fragman or i.youtube_id][:1],
    )


@login_required(login_url=LOGIN)
def Dizindex(request, pid):
    profil = get_own_profil(request, pid)
    if request.method == "POST" and request.POST.get('submit') == "myListSeries":
        dizi = get_object_or_404(Series, id=request.POST.get('movieid'))
        _add_to_mylist(request, profil, series=dizi)
        return redirect('Dizindex', pid=profil.id)
    return render(request, 'browse.html', _browse(request, profil, 'dizi'))


@login_required(login_url=LOGIN)
def Filmindex(request, pid):
    profil = get_own_profil(request, pid)
    if request.method == "POST" and request.POST.get('submit') == "myListMovies":
        film = get_object_or_404(Movie, id=request.POST.get('movieid'))
        _add_to_mylist(request, profil, movies=film)
        return redirect('Filmindex', pid=profil.id)
    return render(request, 'browse.html', _browse(request, profil, 'film'))


@login_required(login_url=LOGIN)
def searchMovies(request, pid):
    profil = get_own_profil(request, pid)
    q = (request.GET.get('q') or '').strip()
    if not q:
        # Boş arama: arama sayfası ve tür kısayolları gösterilir (mobil "Ara" sekmesi)
        genres = Subcategory.objects.filter(movie__isnull=False).distinct() | \
            Subcategory.objects.filter(series__isnull=False).distinct()
        return render(request, 'search_results.html', _base_context(
            profil, q='', items=[], title='Ara', genres=genres.distinct().order_by('title')))
    results = catalog.search(profil, q)
    return render(request, 'search_results.html', _base_context(profil, q=q, items=results, title=f'"{q}" araması'))


@login_required(login_url=LOGIN)
def search_suggest(request, pid):
    """Başlıktaki arama kutusu için canlı öneriler (JSON)."""
    profil = get_own_profil(request, pid)
    q = (request.GET.get('q') or '').strip()
    data = []
    if len(q) >= 2:
        for item in catalog.search(profil, q, limit=6):
            name = 'ContentDetail' if item.kind == 'film' else 'SeriesDetail'
            data.append({
                'title': item.title,
                'kind': 'Film' if item.kind == 'film' else 'Dizi',
                'year': item.release_year,
                'image': item.image.url if item.image else '',
                'url': reverse(name, args=[profil.id, item.id]),
            })
    return JsonResponse({'results': data})


# ---------------------------------------------------------------------------
# Listem
# ---------------------------------------------------------------------------

@login_required(login_url=LOGIN)
@require_POST
def toggle_mylist(request, pid, kind, item_id):
    """Listeme ekle/çıkar. AJAX'ta JSON döner, normal formda geri yönlendirir."""
    profil = get_own_profil(request, pid)
    if kind == 'film':
        item = get_object_or_404(Movie, id=item_id)
        lookup = {'movies': item}
    elif kind == 'dizi':
        item = get_object_or_404(Series, id=item_id)
        lookup = {'series': item}
    else:
        return JsonResponse({'error': 'geçersiz tür'}, status=400)

    existing = Mylist.objects.filter(profil=profil, **lookup)
    if existing.exists():
        existing.delete()
        in_list, msg = False, f"{item.title} listenden çıkarıldı."
    else:
        Mylist.objects.create(profil=profil, **lookup)
        in_list, msg = True, f"{item.title} listene eklendi."

    if _is_ajax(request):
        return JsonResponse({'in_list': in_list, 'message': msg,
                             'count': Mylist.objects.filter(profil=profil).count()})
    messages.success(request, msg)
    next_url = request.POST.get('next')
    if next_url and next_url.startswith('/') and not next_url.startswith('//'):
        return redirect(next_url)
    return redirect('index', pid=profil.id)


# ---------------------------------------------------------------------------
# Detay ve yorumlar
# ---------------------------------------------------------------------------

def _handle_comment(request, **target):
    """Yorum + 1-5 arası puan kaydeder. Geçerliyse True döner."""
    text = (request.POST.get("text") or "").strip()
    try:
        star = int(request.POST.get("star"))
    except (TypeError, ValueError):
        star = 0
    if not text:
        messages.warning(request, "Yorum boş olamaz.")
        return False
    if not 1 <= star <= 5:
        messages.warning(request, "Lütfen 1 ile 5 arasında bir puan seçin.")
        return False
    Comment.objects.create(user=request.user, text=text[:800], star=star, **target)
    messages.success(request, "Yorumunuz eklendi.")
    return True


def _detail_context(request, profil, item, comments):
    comments = list(comments.select_related('user'))
    rating = round(sum(c.star for c in comments) / len(comments), 1) if comments else None
    distribution = [(s, sum(1 for c in comments if c.star == s)) for s in range(5, 0, -1)]
    return _base_context(
        profil,
        item=item,
        comments=comments,
        rating=rating,
        rating_stars=int(round(rating)) if rating else 0,
        distribution=[(s, n, int(n * 100 / len(comments)) if comments else 0) for s, n in distribution],
        similar=catalog.similar(profil, item),
        age=catalog.age_of(item),
        last_watch=WatchHistory.objects.filter(profil=profil, **{
            'movie' if item.kind == 'film' else 'series': item}).select_related('episode').first(),
    )


@login_required(login_url=LOGIN)
def ContentDetail(request, pid, sid):
    profil = get_own_profil(request, pid)
    movie = get_object_or_404(Movie.objects.prefetch_related('subcategory', 'moviemaker'), id=sid)
    blocked = _guard_age(request, profil, movie)
    if blocked:
        return blocked

    if request.method == "POST" and request.POST.get("submit") == "comment":
        _handle_comment(request, movie=movie)
        return redirect(reverse('ContentDetail', args=[profil.id, movie.id]) + '#yorumlar')

    context = _detail_context(request, profil, movie, Comment.objects.filter(movie=movie))
    return render(request, 'detail.html', context)


@login_required(login_url=LOGIN)
def SeriesDetail(request, pid, sid):
    profil = get_own_profil(request, pid)
    series = get_object_or_404(Series.objects.prefetch_related('subcategory', 'moviemaker', 'url'), id=sid)
    blocked = _guard_age(request, profil, series)
    if blocked:
        return blocked

    if request.method == "POST" and request.POST.get("submit") == "comment":
        _handle_comment(request, series=series)
        return redirect(reverse('SeriesDetail', args=[profil.id, series.id]) + '#yorumlar')

    context = _detail_context(request, profil, series, Comment.objects.filter(series=series))
    episodes = series.episodes()
    seasons = {}
    for ep in episodes:
        seasons.setdefault(ep.sezon, []).append(ep)
    context.update(episodes=episodes, seasons=seasons)
    return render(request, 'detail.html', context)


@login_required(login_url=LOGIN)
@require_POST
def comment_delete(request, cid):
    """Kullanıcı yalnızca kendi yorumunu silebilir."""
    comment = get_object_or_404(Comment, id=cid, user=request.user)
    comment.delete()
    messages.success(request, "Yorumunuz silindi.")
    next_url = request.POST.get('next') or '/'
    if not next_url.startswith('/') or next_url.startswith('//'):
        next_url = '/'
    return redirect(next_url)


# ---------------------------------------------------------------------------
# İzleme
# ---------------------------------------------------------------------------

@subscription_required
def WatchMovie(request, mid, pid):
    profil = get_own_profil(request, pid)
    video = get_object_or_404(MoviesVideo, id=mid)
    movie = Movie.objects.filter(url=video).first()
    if movie:
        blocked = _guard_age(request, profil, movie)
        if blocked:
            return blocked
        history, _ = WatchHistory.objects.update_or_create(profil=profil, movie=movie, defaults={})
    else:
        history = None
    return render(request, 'watch.html', {
        "video": video, 'profil': profil, 'item': movie,
        'resume_at': history.resume_at if history else 0,
        'progress_url': reverse('save_progress', args=[profil.id]),
        'progress_kind': 'film', 'progress_id': video.id,
        'yt_id': youtube_id(video.url),
        'back_url': reverse('ContentDetail', args=[profil.id, movie.id]) if movie else reverse('index', args=[profil.id]),
    })


@subscription_required
@cache_control(private=True, max_age=3600)  # yalnızca kullanıcının tarayıcısında önbelleğe alınır
def WatchSeries(request, mid, pid):
    profil = get_own_profil(request, pid)
    video = get_object_or_404(SeriesVideo, id=mid)
    series = video.series_set.first()
    prev_ep = next_ep = None
    resume_at = 0
    if series:
        blocked = _guard_age(request, profil, series)
        if blocked:
            return blocked
        history = WatchHistory.objects.filter(profil=profil, series=series).first()
        if history is None:
            history = WatchHistory.objects.create(profil=profil, series=series, episode=video)
        elif history.episode_id != video.id:
            # Başka bölüme geçildi: ilerleme sıfırlanır
            history.episode, history.position, history.duration = video, 0, 0
            history.save()
        else:
            history.save(update_fields=['watched_at'])
        resume_at = history.resume_at
        episodes = series.episodes()
        idx = next((n for n, ep in enumerate(episodes) if ep.id == video.id), None)
        if idx is not None:
            prev_ep = episodes[idx - 1] if idx > 0 else None
            next_ep = episodes[idx + 1] if idx + 1 < len(episodes) else None
    return render(request, 'watch.html', {
        "video": video, "videos": video, "profil": profil, 'item': series, 'episode': video,
        'prev_ep': prev_ep, 'next_ep': next_ep, 'resume_at': resume_at,
        'progress_url': reverse('save_progress', args=[profil.id]),
        'progress_kind': 'dizi', 'progress_id': video.id,
        'yt_id': youtube_id(video.url),
        'back_url': reverse('SeriesDetail', args=[profil.id, series.id]) if series else reverse('index', args=[profil.id]),
    })


@login_required(login_url=LOGIN)
@require_POST
def save_progress(request, pid):
    """Oynatıcıdan gelen ilerlemeyi (saniye) kaydeder. Yalnızca mevcut geçmiş kaydı güncellenir."""
    profil = get_own_profil(request, pid)
    try:
        position = max(0, int(float(request.POST.get('position', 0))))
        duration = max(0, int(float(request.POST.get('duration', 0))))
        video_id = int(request.POST.get('id'))
    except (TypeError, ValueError):
        return JsonResponse({'error': 'geçersiz veri'}, status=400)
    kind = request.POST.get('kind')
    if kind == 'film':
        qs = WatchHistory.objects.filter(profil=profil, movie__url_id=video_id)
    elif kind == 'dizi':
        qs = WatchHistory.objects.filter(profil=profil, episode_id=video_id)
    else:
        return JsonResponse({'error': 'geçersiz tür'}, status=400)
    if duration:
        position = min(position, duration)
    updated = qs.update(position=position, duration=duration, watched_at=timezone.now())
    if not updated:
        return JsonResponse({'error': 'kayıt yok'}, status=404)
    return JsonResponse({'ok': True, 'position': position})


# ---------------------------------------------------------------------------
# Hata sayfaları
# ---------------------------------------------------------------------------

def page_not_found(request, exception=None):
    return render(request, '404.html', status=404)


def server_error(request):
    return render(request, '500.html', status=500)
