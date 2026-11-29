import random

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Avg
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.cache import cache_control

from appCategory.models import *
from appUser.models import Mylist, Profil
from appUser.utils import get_own_profil, subscription_required
from .models import *

from appUser import signals  # noqa: F401  (sinyallerin yüklenmesi için)


def _random_subcategories(count=5):
    subcategories = list(Subcategory.objects.all())
    return random.sample(subcategories, min(count, len(subcategories)))


def indexPage(request):
    if request.user.is_authenticated:
        return redirect('ProfileUser')
    context = {
        'series': Series.objects.all(),
        'movies': Movie.objects.all(),
    }
    return render(request, 'index.html', context)


def ContactUs(request, pid=None):
    profil = None
    if pid and request.user.is_authenticated:
        profil = Profil.objects.filter(id=pid, user=request.user).first()
    return render(request, 'contact.html', {"profil": profil})


@login_required(login_url="/LoginUser/")
def index(request, pid, slug="all"):
    profil = get_own_profil(request, pid)

    movies, series = None, None
    if slug == 'all':
        movies = Movie.objects.all().order_by('-id')
        series = Series.objects.all().order_by('-id')
    elif slug == 'dizi':
        series = Series.objects.all().order_by('-id')
    elif slug == 'film':
        movies = Movie.objects.all().order_by('-id')

    context = {
        "title": "Anasayfa",
        "series": series,
        "movies": movies,
        'profil': profil,
        'subcategory': Subcategory.objects.all(),
        'categorys': Category.objects.all(),
        'mylist': Mylist.objects.filter(profil=profil),
        'seriesvideo': SeriesVideo.objects.all(),
        "moviesvideo": MoviesVideo.objects.all(),
        'canli': CanlıVideo.objects.all(),
    }
    return render(request, 'girisli_index.html', context)


def _add_to_mylist(request, profil, **item):
    _, created = Mylist.objects.get_or_create(profil=profil, **item)
    if not created:
        messages.info(request, "Bu içerik zaten listenizde.")


@login_required(login_url="/LoginUser/")
def Dizindex(request, pid):
    profil = get_own_profil(request, pid)

    if request.method == "POST" and request.POST.get('submit') == "myListSeries":
        dizi = get_object_or_404(Series, id=request.POST.get('movieid'))
        _add_to_mylist(request, profil, series=dizi)
        return redirect('Dizindex', pid=profil.id)

    context = {
        "title": "Anasayfa",
        "series": Series.objects.all(),
        'profil': profil,
        'subcategory': _random_subcategories(),
        'categorys': Category.objects.all(),
        'mylist': Mylist.objects.filter(profil=profil),
        'seriesvideo': SeriesVideo.objects.all(),
        'moviesvideo': MoviesVideo.objects.all(),
    }
    return render(request, 'Dizi.html', context)


@login_required(login_url="/LoginUser/")
def Filmindex(request, pid):
    profil = get_own_profil(request, pid)

    if request.method == "POST" and request.POST.get('submit') == "myListMovies":
        film = get_object_or_404(Movie, id=request.POST.get('movieid'))
        _add_to_mylist(request, profil, movies=film)
        return redirect('Filmindex', pid=profil.id)

    context = {
        "title": "Anasayfa",
        'profil': profil,
        'subcategory': _random_subcategories(),
        'categorys': Category.objects.all(),
        'movies': Movie.objects.all(),
        'mylist': Mylist.objects.filter(profil=profil),
        'seriesvideo': SeriesVideo.objects.all(),
        'moviesvideo': MoviesVideo.objects.all(),
    }
    return render(request, 'Film.html', context)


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


def _rating(comments):
    avg = comments.aggregate(avg=Avg('star'))['avg']
    return round(avg, 1) if avg is not None else None


@login_required(login_url="/LoginUser/")
def ContentDetail(request, pid, sid):
    profil = get_own_profil(request, pid)
    movies = get_object_or_404(Movie, id=sid)

    if request.method == "POST" and request.POST.get("submit") == "comment":
        _handle_comment(request, movie=movies)
        return redirect('ContentDetail', pid=profil.id, sid=movies.id)

    comments = Comment.objects.filter(movie=movies).select_related('user')
    rating = _rating(comments)
    context = {
        "movies": movies,
        "profil": profil,
        'categorys': Category.objects.all(),
        'video': MoviesVideo.objects.all(),
        'comments': comments,
        'rating': rating,
        'rating_stars': int(round(rating)) if rating else 0,
    }
    return render(request, 'movie-detail.html', context)


@login_required(login_url="/LoginUser/")
def SeriesDetail(request, pid, sid):
    profil = get_own_profil(request, pid)
    series = get_object_or_404(Series, id=sid)

    if request.method == "POST" and request.POST.get("submit") == "comment":
        _handle_comment(request, series=series)
        return redirect('SeriesDetail', pid=profil.id, sid=series.id)

    comments = Comment.objects.filter(series=series).select_related('user')
    rating = _rating(comments)
    context = {
        "series": series,
        "profil": profil,
        'categorys': Category.objects.all(),
        'video': SeriesVideo.objects.all(),
        'comments': comments,
        'rating': rating,
        'rating_stars': int(round(rating)) if rating else 0,
    }
    return render(request, 'series-detail.html', context)


@login_required(login_url="/LoginUser/")
def searchMovies(request, pid):
    profil = get_own_profil(request, pid)
    q = (request.GET.get('q') or '').strip()
    if not q:
        return redirect('index', pid=profil.id)
    return render(request, 'girisli_index.html', {
        'series': Series.objects.filter(title__icontains=q),
        'movies': Movie.objects.filter(title__icontains=q),
        'profil': profil,
        'subcategory': Subcategory.objects.all(),
        'categorys': Category.objects.all(),
        'mylist': Mylist.objects.filter(profil=profil),
        'q': q,
    })


def SssPage(request, pid=None):
    profil = None
    if pid and request.user.is_authenticated:
        profil = Profil.objects.filter(id=pid, user=request.user).first()
    return render(request, 'sss.html', {"profil": profil})


@subscription_required
def WatchMovie(request, mid, pid):
    profil = get_own_profil(request, pid)
    video = get_object_or_404(MoviesVideo, id=mid)
    return render(request, 'watch-movie.html', {"video": video, 'profil': profil})


@subscription_required
@cache_control(private=True, max_age=3600)  # yalnızca kullanıcının tarayıcısında önbelleğe alınır
def WatchSeries(request, mid, pid):
    profil = get_own_profil(request, pid)
    videos = get_object_or_404(SeriesVideo, id=mid)
    return render(request, 'watch-series.html', {"videos": videos, "profil": profil})
