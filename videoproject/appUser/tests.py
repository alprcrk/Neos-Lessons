import datetime
import json
import re
from unittest import mock

from django.contrib.auth.models import User
from django.core import mail
from django.test import TestCase, override_settings
from django.urls import reverse

from appMy.models import Comment, Movie, MoviesVideo
from appUser.models import Mylist, PaymentAttempt, Profil, UserInfo


def make_user(username, password="Sifre123", active=True, package_days=None, email=None):
    user = User.objects.create_user(username=username, password=password,
                                    email=email or f"{username}@example.com",
                                    first_name=username.title(), last_name="Test", is_active=active)
    info = UserInfo.objects.create(user=user, tel=str(5000000000 + user.id))
    if package_days is not None:
        info.package = "Aylık Ödeme Planı"
        info.end_package = datetime.date.today() + datetime.timedelta(days=package_days)
        info.save()
    profil = Profil.objects.create(user=user, name=username, image="")
    Profil.objects.create(user=user, name="Çocuk", image="")
    return user, profil


class FakeIyzicoResponse:
    def __init__(self, data):
        self._data = json.dumps(data).encode()

    def read(self):
        return self._data


class SecurityTests(TestCase):
    def setUp(self):
        self.alice, self.alice_profil = make_user("alice", package_days=10)
        self.bob, self.bob_profil = make_user("bob")
        self.movie = Movie.objects.create(title="Test Film", yil=2020, image="test.jpg", fragman="test.mp4")
        self.video = MoviesVideo.objects.create(title="Test Video", url="https://www.youtube.com/watch?v=dQw4w9WgXcQ") \
            if hasattr(MoviesVideo, 'url') else None

    # --- Şifreler ---------------------------------------------------------
    def test_no_plaintext_password_field(self):
        self.assertFalse(any(f.name == 'password' for f in UserInfo._meta.get_fields()))

    def test_forgot_password_sends_link_not_password(self):
        resp = self.client.post(reverse('sifreunutma'), {'email': 'alice@example.com'})
        self.assertRedirects(resp, reverse('LoginUser'), fetch_redirect_response=False)
        self.assertEqual(len(mail.outbox), 1)
        body = mail.outbox[0].body
        self.assertNotIn("Sifre123", body)
        link = re.search(r"/sifre-sifirla/[^/]+/[^/\s]+/", body).group(0)
        resp = self.client.post(link, {'password1': 'YeniSifre9', 'password2': 'YeniSifre9'})
        self.assertRedirects(resp, reverse('LoginUser'), fetch_redirect_response=False)
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('YeniSifre9'))

    def test_forgot_password_unknown_email_does_not_crash_or_leak(self):
        resp = self.client.post(reverse('sifreunutma'), {'email': 'yok@example.com'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(len(mail.outbox), 0)

    def test_password_change_requires_old_password(self):
        self.client.force_login(self.alice)
        url = reverse('Account', args=[self.alice_profil.id])
        self.client.post(url, {'submit': 'edit-password', 'old-password': 'YANLIS',
                               'new-password': 'Hacked123', 'new-password1': 'Hacked123'})
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('Sifre123'))
        self.client.post(url, {'submit': 'edit-password', 'old-password': 'Sifre123',
                               'new-password': 'Yeni12345', 'new-password1': 'Yeni12345'})
        self.alice.refresh_from_db()
        self.assertTrue(self.alice.check_password('Yeni12345'))

    # --- Başkasının verisine erişim (IDOR) ------------------------------------
    def test_cannot_access_other_users_profile_pages(self):
        self.client.force_login(self.bob)
        pid = self.alice_profil.id
        for name in ['Account', 'ProfileEdit', 'AddList', 'Filmindex', 'Dizindex', 'index']:
            resp = self.client.get(reverse(name, args=[pid]))
            self.assertEqual(resp.status_code, 404, name)

    def test_cannot_delete_other_users_profile_or_account(self):
        self.client.force_login(self.bob)
        self.client.post(reverse('ProfileDel', args=[self.alice_profil.id]))
        self.assertTrue(Profil.objects.filter(id=self.alice_profil.id).exists())
        self.client.post(reverse('UserDelete', args=[self.alice.id]), {'password': 'Sifre123'})
        self.assertTrue(User.objects.filter(id=self.alice.id).exists())
        # GET ile silme artık mümkün değil
        self.assertEqual(self.client.get(reverse('ProfileDel', args=[self.bob_profil.id])).status_code, 405)
        self.assertEqual(self.client.get(reverse('UserDelete', args=[self.bob.id])).status_code, 405)

    def test_user_can_delete_own_account_with_password(self):
        self.client.force_login(self.bob)
        self.client.post(reverse('UserDelete', args=[self.bob.id]), {'password': 'Sifre123'})
        self.assertFalse(User.objects.filter(id=self.bob.id).exists())

    def test_cannot_delete_other_users_list_item(self):
        item = Mylist.objects.create(profil=self.alice_profil, movies=self.movie)
        self.client.force_login(self.bob)
        self.assertEqual(self.client.get(reverse('ListDel', args=[item.id])).status_code, 404)
        self.assertTrue(Mylist.objects.filter(id=item.id).exists())

    def test_mylist_has_no_duplicates(self):
        self.client.force_login(self.alice)
        url = reverse('Filmindex', args=[self.alice_profil.id])
        for _ in range(2):
            self.client.post(url, {'submit': 'myListMovies', 'movieid': self.movie.id})
        self.assertEqual(Mylist.objects.filter(profil=self.alice_profil, movies=self.movie).count(), 1)

    # --- Abonelik ------------------------------------------------------------
    def test_watch_requires_login_and_active_subscription(self):
        if self.video is None:
            self.skipTest("MoviesVideo alanları farklı")
        url = reverse('WatchMovie', args=[self.bob_profil.id, self.video.id])
        self.assertRedirects(self.client.get(url), reverse('LoginUser'), fetch_redirect_response=False)
        self.client.force_login(self.bob)  # abonelik yok
        self.assertRedirects(self.client.get(url), reverse('Abonelik'), fetch_redirect_response=False)
        self.client.force_login(self.alice)  # aktif abonelik
        url = reverse('WatchMovie', args=[self.alice_profil.id, self.video.id])
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_selecting_plan_does_not_grant_subscription(self):
        self.client.force_login(self.bob)
        self.client.post(reverse('Abonelik'), {'aylik': 'aylikbuton', 'aylikid': 'Aylık Ödeme Planı'})
        self.assertFalse(UserInfo.objects.get(user=self.bob).has_active_package())

    @override_settings(IYZICO_API_KEY='k', IYZICO_SECRET_KEY='s')
    def test_successful_payment_activates_subscription_for_right_user(self):
        self.client.force_login(self.bob)
        session = self.client.session
        session['selected_plan'] = 'yillik'
        session.save()
        init = FakeIyzicoResponse({'status': 'success', 'token': 'tok-bob', 'checkoutFormContent': '<div>form</div>'})
        with mock.patch('iyzipay.CheckoutFormInitialize.create', return_value=init) as create:
            resp = self.client.get(reverse('payment'))
        self.assertEqual(resp.status_code, 200)
        sent = create.call_args[0][0]
        self.assertEqual(sent['buyer']['email'], 'bob@example.com')
        self.assertEqual(sent['paidPrice'], '478.80')

        retrieve = FakeIyzicoResponse({'status': 'success', 'paymentStatus': 'SUCCESS', 'paidPrice': '478.80'})
        with mock.patch('iyzipay.CheckoutForm.retrieve', return_value=retrieve):
            resp = self.client.post(reverse('result'), {'token': 'tok-bob'})
        self.assertRedirects(resp, reverse('success'), fetch_redirect_response=False)
        info = UserInfo.objects.get(user=self.bob)
        self.assertTrue(info.has_active_package())
        self.assertEqual(info.days_remaining(), 365)
        self.assertEqual(PaymentAttempt.objects.get(token='tok-bob').status, 'success')

    def test_failed_or_unknown_payment_does_not_activate(self):
        PaymentAttempt.objects.create(user=self.bob, token='tok-x', plan='aylik', amount='49.90')
        failed = FakeIyzicoResponse({'status': 'success', 'paymentStatus': 'FAILURE', 'paidPrice': '0'})
        with mock.patch('iyzipay.CheckoutForm.retrieve', return_value=failed):
            resp = self.client.post(reverse('result'), {'token': 'tok-x'})
        self.assertRedirects(resp, reverse('failure'), fetch_redirect_response=False)
        resp = self.client.post(reverse('result'), {'token': 'uydurma'})
        self.assertRedirects(resp, reverse('failure'), fetch_redirect_response=False)
        self.assertFalse(UserInfo.objects.get(user=self.bob).has_active_package())

    # --- Giriş / kayıt -----------------------------------------------------
    def test_login_with_any_email_domain(self):
        user, _ = make_user("ayse", email="ayse@firma.com.tr")
        resp = self.client.post(reverse('LoginUser'), {'username': 'ayse@firma.com.tr', 'password': 'Sifre123'})
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(int(self.client.session['_auth_user_id']), user.id)

    def test_inactive_account_gets_clear_message(self):
        make_user("pasif", active=False)
        resp = self.client.post(reverse('LoginUser'), {'username': 'pasif', 'password': 'Sifre123'}, follow=True)
        self.assertContains(resp, "henüz aktif değil")

    def test_register_activation_flow(self):
        resp = self.client.post(reverse('RegisterUser'), {
            'name': 'Yeni', 'surname': 'Kisi', 'username': 'yeni', 'email': 'yeni@example.com',
            'tel': '5551112233', 'password1': 'Guclu123', 'password2': 'Guclu123', 'birthdate': '2000-01-01'})
        self.assertRedirects(resp, reverse('LoginUser'), fetch_redirect_response=False)
        user = User.objects.get(username='yeni')
        self.assertFalse(user.is_active)
        self.assertEqual(Profil.objects.filter(user=user).count(), 2)
        link = re.search(r"/activate/[^/]+/[^/\s\"]+/", mail.outbox[0].body).group(0)
        self.client.get(link)
        user.refresh_from_db()
        self.assertTrue(user.is_active)

    def test_invalid_activation_link_does_not_crash(self):
        resp = self.client.get('/activate/xx/yy/')
        self.assertRedirects(resp, reverse('LoginUser'), fetch_redirect_response=False)

    # --- Diğer ----------------------------------------------------------------
    def test_empty_search_shows_search_page(self):
        self.client.force_login(self.alice)
        resp = self.client.get(reverse('searchMovies', args=[self.alice_profil.id]) + '?q=')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, "Ne izlemek istersin?")

    def test_comment_and_rating(self):
        self.client.force_login(self.alice)
        url = reverse('ContentDetail', args=[self.alice_profil.id, self.movie.id])
        self.client.post(url, {'submit': 'comment', 'text': 'Harika', 'star': '4'})
        self.client.post(url, {'submit': 'comment', 'text': 'Puanlamadım'})  # puansız yorum reddedilir
        self.assertEqual(Comment.objects.filter(movie=self.movie).count(), 1)
        resp = self.client.get(url)
        self.assertEqual(resp.context['rating'], 4.0)

    def test_profile_limit_does_not_delete_existing_profiles(self):
        self.client.force_login(self.alice)
        for i in range(6):
            self.client.post(reverse('ProfileUser'), {'submit': 'profile-add', 'profilname': f'P{i}'})
        self.assertEqual(Profil.objects.filter(user=self.alice).count(), 5)
        self.assertTrue(Profil.objects.filter(id=self.alice_profil.id).exists())


@override_settings(DEMO_MODE=True, IYZICO_API_KEY='', IYZICO_SECRET_KEY='')
class DemoModeTests(TestCase):
    def test_register_is_active_without_email(self):
        self.client.post(reverse('RegisterUser'), {
            'name': 'Demo', 'surname': 'Ziyaretci', 'username': 'ziyaretci', 'email': 'z@example.com',
            'tel': '5559998877', 'password1': 'Guclu123', 'password2': 'Guclu123'})
        self.assertTrue(User.objects.get(username='ziyaretci').is_active)
        self.assertEqual(len(mail.outbox), 0)

    def test_payment_is_simulated(self):
        user, _ = make_user("odeme")
        self.client.force_login(user)
        self.client.post(reverse('Abonelik'), {'aylik': 'aylikbuton'})
        resp = self.client.get(reverse('payment'))
        self.assertRedirects(resp, reverse('success'), fetch_redirect_response=False)
        self.assertTrue(UserInfo.objects.get(user=user).has_active_package())

    def test_login_page_shows_demo_account(self):
        self.assertContains(self.client.get(reverse('LoginUser')), 'demo@moviex.com')

    def test_setup_demo_command(self):
        from django.core.management import call_command
        call_command('setup_demo')
        call_command('setup_demo')  # tekrar çalıştırılabilir olmalı
        demo = User.objects.get(username='demo')
        self.assertTrue(demo.check_password('Demo1234'))
        self.assertTrue(UserInfo.objects.get(user=demo).has_active_package())
        self.assertEqual(Profil.objects.filter(user=demo).count(), 2)


class LoginRateLimitTests(TestCase):
    def setUp(self):
        self.user, _ = make_user("zeynep", package_days=30)

    def _login(self, password, ip='10.0.0.1'):
        return self.client.post(reverse('LoginUser'), {'username': 'zeynep', 'password': password},
                                REMOTE_ADDR=ip, follow=True)

    def test_locks_after_five_failures_even_with_correct_password(self):
        for _ in range(5):
            self._login('yanlis')
        resp = self._login('Sifre123')
        self.assertContains(resp, "Çok fazla hatalı giriş denemesi")
        self.assertNotIn('_auth_user_id', self.client.session)
        # Başka IP etkilenmez
        resp = self._login('Sifre123', ip='10.0.0.2')
        self.assertIn('_auth_user_id', self.client.session)

    def test_success_resets_counter(self):
        for _ in range(4):
            self._login('yanlis')
        self._login('Sifre123')
        self.client.logout()
        for _ in range(4):
            self._login('yanlis')
        self._login('Sifre123')
        self.assertIn('_auth_user_id', self.client.session)

    def test_password_reset_is_rate_limited(self):
        for _ in range(5):
            self.client.post(reverse('sifreunutma'), {'email': 'x@example.com'})
        resp = self.client.post(reverse('sifreunutma'), {'email': 'x@example.com'}, follow=True)
        self.assertContains(resp, "Çok fazla istek")
