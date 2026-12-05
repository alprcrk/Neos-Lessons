from django.test import TestCase
from django.urls import reverse

from appCategory.models import Subcategory
from appUser.models import Bildirim, Mylist, WatchHistory
from appUser.tests import make_user

from .models import Comment, ContactMessage, Movie, MovieMaker, MoviesVideo, Series, SeriesVideo


class CatalogFixture(TestCase):
    """Ortak test verisi: iki kullanıcı, yaş işaretli filmler ve sıralanacak bölümlü bir dizi."""

    def setUp(self):
        self.user, self.profil = make_user("ayse", package_days=30)
        self.kid = self.user.profil_set.get(name="Çocuk")
        self.kid.spectator = '7+'
        self.kid.save()
        self.other, self.other_profil = make_user("mehmet", package_days=30)

        self.genel = MovieMaker.objects.create(title="Genel İzleyici")
        self.yas13 = MovieMaker.objects.create(title="13 +")
        self.komedi = Subcategory.objects.create(title="Komedi")
        self.korku = Subcategory.objects.create(title="Korku")

        self.video = MoviesVideo.objects.create(title="v1", url="https://vimeo.com/834569121")
        self.family = Movie.objects.create(title="Çılgın Aile", yil=2023, cast="Şafak Sezer, İsmail Hacıoğlu",
                                           director="Kamil Çetin", url=self.video)
        self.family.moviemaker.add(self.genel)
        self.family.subcategory.add(self.komedi)
        self.scary = Movie.objects.create(title="Gece Yarısı", yil=2022, director="John Doe",
                                          url=MoviesVideo.objects.create(title="v2", url="https://vimeo.com/1"))
        self.scary.moviemaker.add(self.yas13)
        self.scary.subcategory.add(self.korku)

        self.ep1 = SeriesVideo.objects.create(title="s", url="https://vimeo.com/2", sezon="1", bölüm="2")
        self.ep2 = SeriesVideo.objects.create(title="s", url="https://vimeo.com/3", sezon="1", bölüm="10")
        self.ep0 = SeriesVideo.objects.create(title="s", url="https://vimeo.com/4", sezon="1", bölüm="1")
        self.series = Series.objects.create(title="Uzun Dizi", text="x", image="x.jpg", category=self._cat(),
                                            year=2022, cast="A", director="B", writers="C")
        self.series.url.add(self.ep1, self.ep2, self.ep0)
        self.series.moviemaker.add(self.yas13)
        self.client.force_login(self.user)

    def _cat(self):
        from appCategory.models import Category
        return Category.objects.create(title="Dizi")



class CatalogFeatureTests(CatalogFixture):
    """Katalog özellikleri: yaş filtresi, listem, izleme geçmişi, arama, yorum silme, iletişim."""

    # --- Yaş filtresi -------------------------------------------------------
    def test_kid_profile_sees_only_age_appropriate_content(self):
        resp = self.client.get(reverse('Filmindex', args=[self.kid.id]))
        titles = [i.title for i in resp.context['items']]
        self.assertEqual(titles, ["Çılgın Aile"])
        resp = self.client.get(reverse('Filmindex', args=[self.profil.id]))
        self.assertEqual(len(resp.context['items']), 2)

    def test_kid_profile_cannot_open_restricted_detail_or_watch(self):
        resp = self.client.get(reverse('ContentDetail', args=[self.kid.id, self.scary.id]))
        self.assertRedirects(resp, reverse('index', args=[self.kid.id]), fetch_redirect_response=False)
        resp = self.client.get(reverse('WatchMovie', args=[self.kid.id, self.scary.url_id]))
        self.assertRedirects(resp, reverse('index', args=[self.kid.id]), fetch_redirect_response=False)
        self.assertFalse(WatchHistory.objects.filter(profil=self.kid).exists())

    # --- Listem --------------------------------------------------------------
    def test_toggle_mylist_ajax(self):
        url = reverse('toggle_mylist', args=[self.profil.id, 'film', self.family.id])
        resp = self.client.post(url, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assertEqual(resp.json()['in_list'], True)
        resp = self.client.post(url, HTTP_X_REQUESTED_WITH='XMLHttpRequest')
        self.assertEqual(resp.json()['in_list'], False)
        self.assertFalse(Mylist.objects.filter(profil=self.profil).exists())

    def test_toggle_mylist_other_users_profile_404(self):
        url = reverse('toggle_mylist', args=[self.other_profil.id, 'film', self.family.id])
        self.assertEqual(self.client.post(url).status_code, 404)
        self.assertEqual(self.client.get(reverse('toggle_mylist', args=[self.profil.id, 'film', self.family.id])).status_code, 405)

    def test_toggle_mylist_rejects_external_next(self):
        url = reverse('toggle_mylist', args=[self.profil.id, 'film', self.family.id])
        resp = self.client.post(url, {'next': '//evil.example.com'})
        self.assertRedirects(resp, reverse('index', args=[self.profil.id]), fetch_redirect_response=False)

    def test_mylist_page_lists_items(self):
        Mylist.objects.create(profil=self.profil, series=self.series)
        resp = self.client.get(reverse('AddList', args=[self.profil.id]))
        self.assertContains(resp, "Uzun Dizi")

    # --- İzleme geçmişi -----------------------------------------------------
    def test_watching_records_history_and_continue_row(self):
        self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep1.id]))
        self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep2.id]))
        history = WatchHistory.objects.filter(profil=self.profil)
        self.assertEqual(history.count(), 1)  # aynı dizi tek kayıt
        self.assertEqual(history.first().episode, self.ep2)
        resp = self.client.get(reverse('index', args=[self.profil.id]))
        self.assertEqual([h.item for h in resp.context['continue_items']], [self.series])

    def test_episodes_sorted_numerically_with_next_prev(self):
        self.assertEqual(self.series.episodes(), [self.ep0, self.ep1, self.ep2])
        resp = self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep1.id]))
        self.assertEqual(resp.context['prev_ep'], self.ep0)
        self.assertEqual(resp.context['next_ep'], self.ep2)

    # --- Arama ---------------------------------------------------------------
    def test_search_turkish_case_insensitive_and_people(self):
        url = reverse('searchMovies', args=[self.profil.id])
        self.assertEqual([i.title for i in self.client.get(url, {'q': 'ÇILGIN'}).context['items']], ["Çılgın Aile"])
        self.assertEqual([i.title for i in self.client.get(url, {'q': 'şafak'}).context['items']], ["Çılgın Aile"])
        self.assertEqual([i.title for i in self.client.get(url, {'q': 'korku'}).context['items']], ["Gece Yarısı"])

    def test_search_suggest_api_respects_age(self):
        url = reverse('search_suggest', args=[self.kid.id])
        self.assertEqual(self.client.get(url, {'q': 'gece'}).json()['results'], [])
        data = self.client.get(reverse('search_suggest', args=[self.profil.id]), {'q': 'gece'}).json()['results']
        self.assertEqual(data[0]['title'], "Gece Yarısı")

    # --- Keşfet ---------------------------------------------------------------
    def test_browse_genre_filter_and_sort(self):
        url = reverse('Filmindex', args=[self.profil.id])
        resp = self.client.get(url, {'tur': self.korku.id})
        self.assertEqual([i.title for i in resp.context['items']], ["Gece Yarısı"])
        Comment.objects.create(user=self.user, movie=self.family, text="iyi", star=5)
        resp = self.client.get(url, {'sirala': 'puan'})
        self.assertEqual(resp.context['items'][0], self.family)

    def test_home_page_renders_rows(self):
        resp = self.client.get(reverse('index', args=[self.profil.id]))
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Yeni eklenenler")
        self.assertTrue(any(g.title == "Komedi" for g, _ in resp.context['genre_rows']))

    # --- Yorumlar --------------------------------------------------------------
    def test_user_can_delete_only_own_comment(self):
        mine = Comment.objects.create(user=self.user, movie=self.family, text="benim", star=4)
        theirs = Comment.objects.create(user=self.other, movie=self.family, text="onun", star=2)
        self.assertEqual(self.client.post(reverse('comment_delete', args=[theirs.id])).status_code, 404)
        self.client.post(reverse('comment_delete', args=[mine.id]))
        self.assertFalse(Comment.objects.filter(id=mine.id).exists())
        self.assertTrue(Comment.objects.filter(id=theirs.id).exists())

    # --- İletişim / bildirim ---------------------------------------------------
    def test_contact_form_saves_message(self):
        self.client.post(reverse('ContactUs'), {'name': 'Ayşe', 'email': 'a@example.com', 'title': 'Soru', 'text': 'Merhaba'})
        self.assertEqual(ContactMessage.objects.count(), 1)
        self.client.post(reverse('ContactUs'), {'name': 'Bot', 'email': 'b@example.com', 'title': 'x', 'text': 'y', 'website': 'spam'})
        self.client.post(reverse('ContactUs'), {'name': 'X', 'email': 'gecersiz', 'title': 'x', 'text': 'y'})
        self.assertEqual(ContactMessage.objects.count(), 1)

    def test_new_movie_creates_notification(self):
        Movie.objects.create(title="Yepyeni Film", yil=2024)
        self.assertTrue(Bildirim.objects.filter(name__contains="Yepyeni Film").exists())
        resp = self.client.get(reverse('notifications'))
        self.assertEqual(resp.json()['notifications'][0]['baslik'], "Yeni film: Yepyeni Film")

    def test_custom_404_page(self):
        resp = self.client.get('/olmayan-sayfa/')
        self.assertEqual(resp.status_code, 404)

    def test_public_pages_render(self):
        self.client.logout()
        for name in ('indexPage', 'LoginUser', 'RegisterUser', 'SssPage', 'ContactUs', 'sifreunutma'):
            self.assertEqual(self.client.get(reverse(name)).status_code, 200, name)


class ProgressAndRecommendationTests(CatalogFixture):
    """İzleme ilerlemesi (saniye) ve 'Sana özel' önerileri."""

    def _progress(self, kind, vid, position, duration, profil=None):
        return self.client.post(reverse('save_progress', args=[(profil or self.profil).id]),
                                {'kind': kind, 'id': vid, 'position': position, 'duration': duration})

    def test_movie_progress_saved_and_resumed(self):
        self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))
        self.assertEqual(self._progress('film', self.video.id, 754.6, 5400).json()['position'], 754)
        h = WatchHistory.objects.get(profil=self.profil, movie=self.family)
        self.assertEqual((h.position, h.duration, h.percent), (754, 5400, 13))
        resp = self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))
        self.assertEqual(resp.context['resume_at'], 754)
        self.assertContains(resp, 'data-resume="754"')
        resp = self.client.get(reverse('ContentDetail', args=[self.profil.id, self.family.id]))
        self.assertContains(resp, "Devam et · 12:34")

    def test_finished_movie_starts_over_and_leaves_continue_row(self):
        self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))
        self._progress('film', self.video.id, 5395, 5400)
        resp = self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))
        self.assertEqual(resp.context['resume_at'], 0)
        resp = self.client.get(reverse('index', args=[self.profil.id]))
        self.assertEqual(resp.context['continue_items'], [])

    def test_new_episode_resets_progress(self):
        self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep1.id]))
        self._progress('dizi', self.ep1.id, 300, 1500)
        resp = self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep1.id]))
        self.assertEqual(resp.context['resume_at'], 300)
        resp = self.client.get(reverse('WatchSeries', args=[self.profil.id, self.ep2.id]))
        self.assertEqual(resp.context['resume_at'], 0)
        # Eski bölüme ait ilerleme artık yeni bölüme yazılamaz
        self.assertEqual(self._progress('dizi', self.ep1.id, 400, 1500).status_code, 404)

    def test_progress_requires_own_profile_and_valid_data(self):
        self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))
        self.assertEqual(self._progress('film', self.video.id, 10, 100, profil=self.other_profil).status_code, 404)
        self.assertEqual(self._progress('film', 'abc', 10, 100).status_code, 400)
        self.assertEqual(self._progress('x', self.video.id, 10, 100).status_code, 400)
        self.assertEqual(self.client.get(reverse('save_progress', args=[self.profil.id])).status_code, 405)

    def test_for_you_recommends_unwatched_same_genre(self):
        other_comedy = Movie.objects.create(title="Komik Film", yil=2021)
        other_comedy.subcategory.add(self.komedi)
        resp = self.client.get(reverse('index', args=[self.profil.id]))
        self.assertEqual(resp.context['for_you'], [])  # geçmiş yokken öneri yok
        self.client.get(reverse('WatchMovie', args=[self.profil.id, self.video.id]))  # Çılgın Aile (Komedi)
        resp = self.client.get(reverse('index', args=[self.profil.id]))
        self.assertEqual([i.title for i in resp.context['for_you']], ["Komik Film"])


class OpenContentTests(CatalogFixture):
    """Açık lisanslı (YouTube) içerik: afiş, lisans, oynatıcı."""

    def setUp(self):
        super().setUp()
        self.yt_video = MoviesVideo.objects.create(title="Sintel", url="https://www.youtube.com/watch?v=eRsGyueVLvQ")
        self.open_movie = Movie.objects.create(title="Sintel", yil=2010, url=self.yt_video, license="CC BY 3.0",
                                               credit="(CC) Blender Foundation | studio.blender.org",
                                               source_url="https://durian.blender.org/")
        self.open_movie.moviemaker.add(self.yas13)

    def test_youtube_id_parsing(self):
        from .models import youtube_id
        for url in ("https://www.youtube.com/watch?v=eRsGyueVLvQ", "https://youtu.be/eRsGyueVLvQ",
                    "https://www.youtube.com/embed/eRsGyueVLvQ?rel=0", "https://www.youtube.com/watch?list=x&v=eRsGyueVLvQ"):
            self.assertEqual(youtube_id(url), "eRsGyueVLvQ", url)
        self.assertIsNone(youtube_id("https://vimeo.com/834569121"))
        self.assertIsNone(youtube_id(None))

    def test_poster_falls_back_to_youtube_thumbnail(self):
        m = self.open_movie
        self.assertEqual(m.poster_src, "https://i.ytimg.com/vi/eRsGyueVLvQ/maxresdefault.jpg")
        self.assertEqual(m.poster_fallback, "https://i.ytimg.com/vi/eRsGyueVLvQ/hqdefault.jpg")
        self.assertTrue(m.is_remote_poster)
        m.poster_url = "https://example.com/afis.jpg"
        self.assertEqual((m.poster_src, m.poster_fallback), ("https://example.com/afis.jpg", ""))
        self.assertEqual(self.family.poster_src, "")  # görseli ve YouTube videosu olmayan

    def test_series_poster_uses_first_episode(self):
        ep = SeriesVideo.objects.create(title="x", url="https://www.youtube.com/watch?v=Z4C82eyhwgU", sezon="1", bölüm="0")
        self.series.url.add(ep)
        self.series.image = ""
        self.assertEqual(self.series.youtube_id, "Z4C82eyhwgU")

    def test_detail_shows_license_and_youtube_watch_page(self):
        resp = self.client.get(reverse('ContentDetail', args=[self.profil.id, self.open_movie.id]))
        self.assertContains(resp, "Açık lisanslı içerik · CC BY 3.0")
        self.assertContains(resp, 'https://durian.blender.org/')
        self.assertContains(resp, 'i.ytimg.com/vi/eRsGyueVLvQ/maxresdefault.jpg')
        resp = self.client.get(reverse('WatchMovie', args=[self.profil.id, self.yt_video.id]))
        self.assertEqual(resp.context['yt_id'], "eRsGyueVLvQ")
        self.assertContains(resp, 'youtube-nocookie.com/embed/eRsGyueVLvQ?enablejsapi=1')
        self.assertContains(resp, 'youtube.com/iframe_api')

    def test_youtube_resume_uses_start_param(self):
        self.client.get(reverse('WatchMovie', args=[self.profil.id, self.yt_video.id]))
        self.client.post(reverse('save_progress', args=[self.profil.id]),
                         {'kind': 'film', 'id': self.yt_video.id, 'position': 321, 'duration': 888})
        resp = self.client.get(reverse('WatchMovie', args=[self.profil.id, self.yt_video.id]))
        self.assertContains(resp, 'start=321')

    def test_featured_mixes_trailer_and_open_content(self):
        from . import catalog
        self.family.fragman = "fragman.mp4"
        self.family.save()
        titles = [i.title for i in catalog.featured(self.profil)]
        self.assertEqual(titles, ["Çılgın Aile", "Sintel"])


class DemoFixtureTests(TestCase):
    def test_demo_fixture_loads_open_catalog(self):
        from django.core.management import call_command
        call_command('loaddata', 'demo_data.json', verbosity=0)
        self.assertEqual(Movie.objects.exclude(license='').count(), 10)
        caminandes = Series.objects.get(title="Caminandes")
        self.assertEqual([e.bölüm for e in caminandes.episodes()], ['1', '2', '3'])
        self.assertTrue(all(m.youtube_id for m in Movie.objects.exclude(license='')))
