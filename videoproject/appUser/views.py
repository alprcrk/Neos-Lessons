import datetime
import json
import logging
import uuid
from decimal import Decimal

import iyzipay
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib.auth.tokens import default_token_generator
from django.contrib.sites.shortcuts import get_current_site
from django.core.mail import send_mail
from django.db import transaction
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.template.loader import render_to_string
from django.urls import reverse
from django.utils.encoding import force_bytes, force_str
from django.utils.http import url_has_allowed_host_and_scheme, urlsafe_base64_decode, urlsafe_base64_encode
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

from appCategory.models import *
from appMy.models import *
from .models import *
from . import ratelimit
from .utils import get_own_profil, get_userinfo, is_strong_password, subscription_required

logger = logging.getLogger(__name__)

LOGIN_MAX_FAILS = 5
LOGIN_MAX_FAILS_IP = 30
LOGIN_WINDOW = 15 * 60

MAX_PROFILES = 5
PASSWORD_RULE_MESSAGE = "Şifre en az 6 karakter olmalı, en az bir büyük harf ve bir rakam içermelidir."

# Abonelik paketleri: fiyat ve süre tek yerden yönetilir (abonelik.html ile aynı fiyatlar)
PLANS = {
    'aylik': {'name': 'Aylık Ödeme Planı', 'price': Decimal('49.90'), 'days': 30},
    'yillik': {'name': 'Yıllık Ödeme Planı', 'price': Decimal('478.80'), 'days': 365},
}


def _default_profile_image(foto_id):
    foto = ProfilFoto.objects.filter(id=foto_id).first() or ProfilFoto.objects.first()
    return foto.image if foto else ''


# ---------------------------------------------------------------------------
# E-posta işlemleri
# ---------------------------------------------------------------------------

def send_activation_email(request, user):
    current_site = get_current_site(request)
    message = render_to_string('user/activation_email.html', {
        'user': user,
        'uid': urlsafe_base64_encode(force_bytes(user.pk)),
        'token': default_token_generator.make_token(user),
        'domain': current_site.domain,
    })
    send_mail('Hesabınızı Aktifleştirin', message, settings.DEFAULT_FROM_EMAIL, [user.email])


def sendMail(request):
    """Şifremi unuttum: şifre e-postayla GÖNDERİLMEZ, tek kullanımlık sıfırlama bağlantısı gönderilir."""
    if request.method == 'POST':
        email = (request.POST.get('email') or '').strip()
        ip = ratelimit.client_ip(request)
        # E-posta spam koruması: IP başına saatte 5 sıfırlama isteği
        if ratelimit.hit('reset', ip, window=3600) > 5:
            messages.warning(request, "Çok fazla istek gönderildi. Lütfen bir saat sonra tekrar deneyin.")
            return redirect('sifreunutma')
        current_site = get_current_site(request)
        for user in User.objects.filter(email__iexact=email, is_active=True):
            message = render_to_string('user/password_reset_email.txt', {
                'user': user,
                'domain': current_site.domain,
                'protocol': 'https' if request.is_secure() else 'http',
                'uid': urlsafe_base64_encode(force_bytes(user.pk)),
                'token': default_token_generator.make_token(user),
            })
            try:
                send_mail('Moviex şifre sıfırlama', message, settings.DEFAULT_FROM_EMAIL, [user.email])
            except Exception:
                logger.exception("Şifre sıfırlama e-postası gönderilemedi")
        # E-posta kayıtlı olsun olmasın aynı mesaj: kayıtlı adresler dışarıdan tespit edilemez
        messages.success(request, 'Bu adres kayıtlıysa şifre sıfırlama bağlantısı gönderildi. Lütfen e-postanızı kontrol edin.')
        return redirect('LoginUser')
    return render(request, 'user/sifreunutma.html')


def password_reset_confirm(request, uidb64, token):
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = User.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, User.DoesNotExist):
        user = None

    if user is None or not default_token_generator.check_token(user, token):
        messages.warning(request, 'Şifre sıfırlama bağlantısı geçersiz veya süresi dolmuş. Lütfen yeniden isteyin.')
        return redirect('sifreunutma')

    if request.method == 'POST':
        password1 = request.POST.get('password1')
        password2 = request.POST.get('password2')
        if password1 != password2:
            messages.warning(request, 'Şifreler aynı değil!')
        elif not is_strong_password(password1):
            messages.warning(request, PASSWORD_RULE_MESSAGE)
        else:
            user.set_password(password1)
            user.save()
            messages.success(request, 'Şifreniz güncellendi. Yeni şifrenizle giriş yapabilirsiniz.')
            return redirect('LoginUser')
    return render(request, 'user/sifre_sifirla.html')


def activate_account(request, uidb64, token):
    try:
        uid = force_str(urlsafe_base64_decode(uidb64))
        user = User.objects.get(pk=uid)
    except (TypeError, ValueError, OverflowError, User.DoesNotExist):
        user = None

    if user is not None and default_token_generator.check_token(user, token):
        user.is_active = True
        user.save()
        messages.success(request, 'Hesabınız başarıyla aktifleştirildi. Giriş yapabilirsiniz.')
    else:
        messages.warning(request, 'Aktivasyon bağlantısı geçersiz veya süresi dolmuş.')
    return redirect('LoginUser')


# ---------------------------------------------------------------------------
# Giriş / kayıt
# ---------------------------------------------------------------------------

def LoginUser(request):
    if request.user.is_authenticated:
        return redirect('ProfileUser')
    if request.method == "POST":
        username = (request.POST.get("username") or '').strip()
        password = request.POST.get("password") or ''
        ip = ratelimit.client_ip(request)

        # Kaba kuvvet koruması: aynı IP + hesap için 15 dakikada 5, aynı IP için 30 hatalı deneme
        if ratelimit.is_limited('login', ip, username, limit=LOGIN_MAX_FAILS) or \
                ratelimit.is_limited('login-ip', ip, limit=LOGIN_MAX_FAILS_IP):
            messages.warning(request, "Çok fazla hatalı giriş denemesi. Lütfen 15 dakika sonra tekrar deneyin.")
            return redirect('LoginUser')

        # Kullanıcı adı yerine e-posta girildiyse (ör. .com.tr, .net dahil) kullanıcı adını bul
        if "@" in username:
            account = User.objects.filter(email__iexact=username).first()
            if account is None:
                ratelimit.hit('login', ip, username, window=LOGIN_WINDOW)
                ratelimit.hit('login-ip', ip, window=LOGIN_WINDOW)
                messages.warning(request, "Kullanıcı adı veya şifre yanlış !!")
                return redirect('LoginUser')
            username = account.username

        account = User.objects.filter(username=username).first()
        if account is not None and not account.is_active and account.check_password(password):
            messages.warning(request, "Hesabınız henüz aktif değil. E-postanıza gelen aktivasyon bağlantısına tıklayın.")
            return redirect('LoginUser')

        user = authenticate(request, username=username, password=password)
        if user is not None:
            ratelimit.reset('login', ip, request.POST.get("username", "").strip())
            login(request, user)
            messages.success(request, "Hoşgeldiniz, {} {}".format(user.first_name, user.last_name))
            next_url = request.POST.get('next') or request.GET.get('next')
            if next_url and url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
                return redirect(next_url)
            if get_userinfo(user).has_active_package() or user.is_staff:
                return redirect('ProfileUser')
            return redirect('Abonelik')
        ratelimit.hit('login', ip, request.POST.get("username", "").strip(), window=LOGIN_WINDOW)
        ratelimit.hit('login-ip', ip, window=LOGIN_WINDOW)
        messages.warning(request, "Kullanıcı adı veya şifre yanlış !!")
        return redirect('LoginUser')
    return render(request, 'user/login.html', {'demo_mode': settings.DEMO_MODE})


def RegisterUser(request):
    if request.user.is_authenticated:
        return redirect('ProfileUser')
    if request.method != "POST":
        return render(request, 'user/register.html', {})

    name = request.POST.get("name", "").strip()
    surname = request.POST.get("surname", "").strip()
    username = request.POST.get("username", "").strip()
    email = request.POST.get("email", "").strip()
    tel = request.POST.get("tel", "").strip()
    password1 = request.POST.get("password1")
    password2 = request.POST.get("password2")
    birthdate = request.POST.get("birthdate") or None

    hata = None
    if not (name and username and email and tel):
        messages.warning(request, "Lütfen tüm zorunlu alanları doldurun.")
        hata = "password"
    elif password1 != password2:
        messages.warning(request, "Şifreler aynı değil!")
        hata = "password"
    elif not is_strong_password(password1):
        messages.warning(request, PASSWORD_RULE_MESSAGE)
        hata = "password"
    elif User.objects.filter(username=username).exists():
        messages.warning(request, "Bu kullanıcı adı kullanılıyor!")
        hata = "username"
    elif User.objects.filter(email__iexact=email).exists():
        messages.warning(request, "Bu e-mail kullanılıyor!")
        hata = "email"
    elif UserInfo.objects.filter(tel=tel).exists():
        messages.warning(request, "Bu telefon numarası kullanılıyor!")
        hata = "tel"

    if hata is None:
        with transaction.atomic():
            user = User.objects.create_user(
                username=username,
                password=password1,  # Django şifreyi hash'leyerek saklar
                first_name=name,
                last_name=surname,
                email=email,
                # Canlı demoda e-posta gönderilemediği için hesap doğrudan aktif olur
                is_active=settings.DEMO_MODE,
            )
            UserInfo.objects.create(user=user, tel=tel, dogum_tarihi=birthdate)
            Profil.objects.create(user=user, name=username, image=_default_profile_image(18))
            Profil.objects.create(user=user, name="Çocuk", image=_default_profile_image(19), spectator='7+')
        if settings.DEMO_MODE:
            messages.success(request, 'Kayıt tamamlandı. Demo modunda hesabınız doğrudan aktif, giriş yapabilirsiniz.')
            return redirect("LoginUser")
        try:
            send_activation_email(request, user)
            messages.success(request, 'Kayıt işlemi başarıyla tamamlandı. E-postanızı kontrol ederek hesabınızı aktifleştirin.')
        except Exception:
            logger.exception("Aktivasyon e-postası gönderilemedi")
            messages.warning(request, 'Kaydınız oluşturuldu ancak aktivasyon e-postası gönderilemedi. Lütfen daha sonra tekrar deneyin.')
        return redirect("LoginUser")

    # Hatalı alan dışındaki bilgileri formda geri doldur
    context = {"name": name, "surname": surname, "username": username, "email": email,
               "tel": tel, "birthdate": birthdate, "hata": hata}
    context.pop(hata, None)
    return render(request, 'user/register.html', context)


def LogoutUser(request):
    logout(request)
    return redirect("indexPage")


# ---------------------------------------------------------------------------
# Profiller ve hesap
# ---------------------------------------------------------------------------

@login_required(login_url="/LoginUser/")
def ProfileUser(request):
    profils = Profil.objects.filter(user=request.user)
    profilfoto = ProfilFoto.objects.all()

    if request.method == 'POST' and request.POST.get("submit") == "profile-add":
        name = (request.POST.get('profilname') or '').strip()
        foto = ProfilFoto.objects.filter(id=request.POST.get("profoto")).first() if request.POST.get("profoto") else None
        if profils.count() >= MAX_PROFILES:
            messages.warning(request, f"En fazla {MAX_PROFILES} profil oluşturabilirsiniz.")
        elif not name:
            messages.warning(request, "Profil adı boş bırakılamaz.")
        elif profils.filter(name=name).exists():
            messages.warning(request, "Aynı isimde zaten bir profil var.")
        else:
            Profil.objects.create(user=request.user, name=name,
                                  image=foto.image if foto else _default_profile_image(18))
        return redirect('ProfileUser')

    if request.method == 'POST' and request.POST.get('submit') == "profile-edit":
        profil = get_object_or_404(profils, id=request.POST.get('profilid'))
        name = (request.POST.get('newname') or '').strip()
        image_id = request.POST.get("newimage")
        if image_id:
            foto = ProfilFoto.objects.filter(id=image_id).first()
            if foto:
                profil.image = foto.image
        if name and name != profil.name:
            if profils.filter(name=name).exclude(id=profil.id).exists():
                messages.warning(request, "Aynı isimde zaten bir profil var.")
            else:
                profil.name = name
        profil.save()
        return redirect('ProfileUser')

    context = {
        'profils': profils,
        'profilfoto': profilfoto,
    }
    return render(request, 'user/profile.html', context)


@login_required(login_url="/LoginUser/")
def ProfileEdit(request, pid):
    profil = get_own_profil(request, pid)
    profils = Profil.objects.filter(user=request.user)
    profilfoto = ProfilFoto.objects.all()

    if request.method == "POST" and request.POST.get("submit") == "profileSave":
        name = (request.POST.get('name') or '').strip()
        spectator = request.POST.get("spectator")
        language = request.POST.get("language")
        image_id = request.POST.get("newimage")
        if image_id:
            foto = ProfilFoto.objects.filter(id=image_id).first()
            if foto:
                profil.image = foto.image
        if spectator in dict(SPECTATOR):
            profil.spectator = spectator
        if language in dict(LANGUAGE):
            profil.language = language
        if name:
            if profils.filter(name=name).exclude(id=profil.id).exists():
                messages.warning(request, "Aynı isimde zaten bir profil var.")
            else:
                profil.name = name
        profil.save()
        messages.success(request, "Profil ayarların kaydedildi.")
        return redirect('ProfileEdit', pid=profil.id)

    context = {
        "profil": profil,
        "title": "Profil ayarları",
        'spectators': SPECTATOR,
        'languages': LANGUAGE,
        'profilfoto': profilfoto,
        'categorys': Category.objects.all(),
        'profils': profils,
    }
    return render(request, 'user/profile_edit.html', context)


@login_required(login_url="/LoginUser/")
@require_POST
def ProfileDel(request, pid):
    profil = get_own_profil(request, pid)
    if Profil.objects.filter(user=request.user).count() <= 1:
        messages.warning(request, "Son profilinizi silemezsiniz.")
    else:
        profil.delete()
    return redirect('ProfileUser')


@login_required(login_url="/LoginUser/")
def Account(request, pid):
    profil = get_own_profil(request, pid)
    userinfo = get_userinfo(request.user)
    user = request.user

    if request.method == "POST" and request.POST.get("save") == "accountSave":
        if not user.check_password(request.POST.get("password1") or ''):
            messages.error(request, "Mevcut şifreniz hatalı.")
            return redirect('Account', pid=pid)
        username = (request.POST.get("username-edit") or '').strip()
        email = (request.POST.get("email-edit") or '').strip()
        tel = (request.POST.get("tel-edit") or '').strip()
        dogum_tarihi = request.POST.get("dogum_tarihi") or None
        if not username or not email:
            messages.error(request, "Kullanıcı adı ve e-posta boş bırakılamaz.")
        elif User.objects.filter(username=username).exclude(id=user.id).exists():
            messages.error(request, "Bu kullanıcı adı kullanılıyor.")
        elif User.objects.filter(email__iexact=email).exclude(id=user.id).exists():
            messages.error(request, "Bu e-posta kullanılıyor.")
        elif tel and UserInfo.objects.filter(tel=tel).exclude(id=userinfo.id).exists():
            messages.error(request, "Bu telefon numarası kullanılıyor.")
        else:
            user.username = username
            user.email = email
            user.first_name = (request.POST.get("name-edit") or user.first_name).strip()[:150]
            user.last_name = (request.POST.get("sname-edit") or user.last_name).strip()[:150]
            user.save()
            userinfo.tel = tel
            userinfo.dogum_tarihi = dogum_tarihi
            userinfo.save()
            messages.success(request, "Hesap bilgileriniz güncellendi.")
        return redirect('Account', pid=pid)

    if request.method == "POST" and request.POST.get('submit') == "edit-password":
        oldpassword = request.POST.get('old-password') or ''
        newpassword = request.POST.get('new-password') or ''
        newpassword2 = request.POST.get('new-password1') or ''
        if not user.check_password(oldpassword):
            messages.error(request, 'Mevcut şifreniz hatalı.')
        elif newpassword != newpassword2:
            messages.error(request, 'Şifreler uyumsuz!!')
        elif not is_strong_password(newpassword):
            messages.error(request, PASSWORD_RULE_MESSAGE)
        else:
            user.set_password(newpassword)
            user.save()
            logout(request)
            messages.success(request, 'Şifreniz değiştirildi. Lütfen yeni şifrenizle giriş yapın.')
            return redirect('LoginUser')
        return redirect('Account', pid=pid)

    if request.method == "POST" and request.POST.get('Abonelikİptal') == "AbonelikİptalButon":
        userinfo.package = None
        userinfo.end_package = None
        userinfo.save()
        logout(request)
        return redirect('indexPage')

    context = {
        "title": "Hesap Ayarları",
        "userinfo": userinfo,
        "profil": profil,
        'categorys': Category.objects.all(),
        'user': user,
    }
    return render(request, 'user/account.html', context)


@login_required(login_url="/LoginUser/")
@require_POST
def UserDelete(request, id):
    """Kullanıcı yalnızca KENDİ hesabını, şifresini doğrulayarak silebilir."""
    if str(request.user.id) != str(id) or not request.user.check_password(request.POST.get('password') or ''):
        messages.error(request, "Hesap silinemedi.")
        return redirect('ProfileUser')
    user = request.user
    logout(request)
    user.delete()
    return redirect('indexPage')


# LİSTEYE EKLEME
@login_required(login_url="/LoginUser/")
def AddList(request, pid):
    from appMy import catalog
    profil = get_own_profil(request, pid)
    rows = Mylist.objects.filter(profil=profil).select_related('movies', 'series')
    items = [r.item for r in rows if r.item and catalog.can_view(profil, r.item)]
    context = {
        "profil": profil,
        "title": "Listem",
        "items": items,
        "list_keys": {f"{i.kind}:{i.id}" for i in items},
        'mylist': rows,
    }
    return render(request, 'user/listeme_ekle.html', context)


@login_required(login_url="/LoginUser/")
def ListDel(request, pid):
    # pid burada Listem kaydının id'sidir; yalnızca kullanıcının kendi profillerindeki kayıt silinebilir
    mylist = get_object_or_404(Mylist, id=pid, profil__user=request.user)
    profil_id = mylist.profil.id
    mylist.delete()
    return redirect('AddList', pid=profil_id)


# ---------------------------------------------------------------------------
# Abonelik ve ödeme (iyzico)
# ---------------------------------------------------------------------------

def _iyzico_options():
    return {
        'api_key': settings.IYZICO_API_KEY,
        'secret_key': settings.IYZICO_SECRET_KEY,
        'base_url': settings.IYZICO_BASE_URL,
    }


def _client_ip(request):
    forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
    return forwarded.split(',')[0].strip() if forwarded else request.META.get('REMOTE_ADDR', '127.0.0.1')


def _activate_plan(user, plan_key):
    """Paketi kullanıcıya tanımlar; aktif abonelik varsa süre sonuna eklenir."""
    plan = PLANS[plan_key]
    userinfo = get_userinfo(user)
    start = max(datetime.date.today(), userinfo.end_package or datetime.date.today())
    userinfo.package = plan['name']
    userinfo.end_package = start + datetime.timedelta(days=plan['days'])
    userinfo.save()


@login_required(login_url="/LoginUser/")
def Abonelik(request):
    userinfo = get_userinfo(request.user)
    if userinfo.has_active_package():
        return redirect('ProfileUser')

    if request.method == "POST":
        if request.POST.get('aylik') == "aylikbuton":
            request.session['selected_plan'] = 'aylik'
            return redirect('payment')
        if request.POST.get('yillik') == "yillikbuton":
            request.session['selected_plan'] = 'yillik'
            return redirect('payment')
    # Paket, ödeme başarıyla tamamlanana kadar KULLANICIYA TANIMLANMAZ
    return render(request, 'abonelik.html', {'plans': PLANS, 'userinfo': userinfo})


@login_required(login_url="/LoginUser/")
def payment(request):
    plan_key = request.session.get('selected_plan')
    plan = PLANS.get(plan_key)
    if plan is None:
        messages.warning(request, "Lütfen önce bir paket seçin.")
        return redirect('Abonelik')
    if not (settings.IYZICO_API_KEY and settings.IYZICO_SECRET_KEY):
        if settings.DEMO_MODE:
            # Canlı demo: gerçek ödeme alınmaz, paket simüle edilerek tanımlanır
            _activate_plan(request.user, plan_key)
            request.session.pop('selected_plan', None)
            messages.info(request, "Demo modu: ödeme simüle edildi, aboneliğiniz aktif.")
            return redirect('success')
        messages.error(request, "Ödeme sistemi yapılandırılmamış (IYZICO_API_KEY / IYZICO_SECRET_KEY).")
        return redirect('Abonelik')

    user = request.user
    userinfo = get_userinfo(user)
    price = str(plan['price'])
    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    address = {
        'contactName': f"{user.first_name} {user.last_name}".strip() or user.username,
        'city': 'Istanbul',
        'country': 'Turkey',
        'address': 'Dijital abonelik - adres gerekmez',
    }
    request_data = {
        'locale': 'tr',
        'conversationId': uuid.uuid4().hex,
        'price': price,
        'paidPrice': price,
        'currency': 'TRY',
        'basketId': f"SUB-{user.id}-{plan_key}",
        'paymentGroup': 'SUBSCRIPTION',
        'callbackUrl': request.build_absolute_uri(reverse('result')),
        'enabledInstallments': ['1', '2', '3', '6', '9', '12'],
        'buyer': {
            'id': str(user.id),
            'name': user.first_name or user.username,
            'surname': user.last_name or '-',
            'gsmNumber': ('+90' + userinfo.tel.lstrip('0')) if userinfo.tel else '',
            'email': user.email,
            # TC kimlik no toplanmıyor; iyzico zorunlu tuttuğu için sabit değer gönderilir
            'identityNumber': '11111111111',
            'lastLoginDate': (user.last_login or user.date_joined).strftime('%Y-%m-%d %H:%M:%S'),
            'registrationDate': user.date_joined.strftime('%Y-%m-%d %H:%M:%S'),
            'registrationAddress': address['address'],
            'ip': _client_ip(request),
            'city': address['city'],
            'country': address['country'],
        },
        'billingAddress': address,
        'basketItems': [{
            'id': plan_key,
            'name': f"Moviex {plan['name']}",
            'category1': 'Abonelik',
            'itemType': 'VIRTUAL',
            'price': price,
        }],
    }

    try:
        response = iyzipay.CheckoutFormInitialize().create(request_data, _iyzico_options())
        data = json.loads(response.read().decode('utf-8'))
    except Exception:
        logger.exception("iyzico ödeme formu başlatılamadı")
        messages.error(request, "Ödeme sayfası açılamadı, lütfen tekrar deneyin.")
        return redirect('Abonelik')

    if data.get('status') != 'success' or not data.get('token'):
        logger.warning("iyzico hata: %s", data.get('errorMessage'))
        messages.error(request, "Ödeme sayfası açılamadı: {}".format(data.get('errorMessage', 'bilinmeyen hata')))
        return redirect('Abonelik')

    PaymentAttempt.objects.create(user=user, token=data['token'], plan=plan_key, amount=plan['price'])
    return HttpResponse(data['checkoutFormContent'])


@csrf_exempt  # iyzico bu adrese kendi sunucusundan POST eder
@require_POST
def result(request):
    token = request.POST.get('token')
    attempt = PaymentAttempt.objects.filter(token=token, status='pending').select_related('user').first()
    if attempt is None:
        return redirect('failure')

    try:
        response = iyzipay.CheckoutForm().retrieve(
            {'locale': 'tr', 'conversationId': uuid.uuid4().hex, 'token': token}, _iyzico_options())
        data = json.loads(response.read().decode('utf-8'))
    except Exception:
        logger.exception("iyzico ödeme sonucu alınamadı")
        return redirect('failure')

    paid = (
        data.get('status') == 'success'
        and data.get('paymentStatus') == 'SUCCESS'
        and Decimal(str(data.get('paidPrice', '0'))) >= attempt.amount
    )
    if not paid:
        attempt.status = 'failure'
        attempt.save()
        return redirect('failure')

    with transaction.atomic():
        attempt.status = 'success'
        attempt.save()
        _activate_plan(attempt.user, attempt.plan)
    return redirect('success')


def success(request):
    return render(request, 'ok.html')


def fail(request):
    return render(request, 'fail.html', {'fail': 'İşlem Başarısız'})


@subscription_required
def trt1_canli_yayin(request, cid):
    canli = get_object_or_404(CanlıVideo, id=cid)
    profil = Profil.objects.filter(user=request.user).first()
    return render(request, 'canli_yayin.html', {'canli': canli, 'channels': CanlıVideo.objects.all(), 'profil': profil})
