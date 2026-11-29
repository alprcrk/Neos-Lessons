from functools import wraps

from django.contrib import messages
from django.shortcuts import get_object_or_404, redirect

from .models import Profil, UserInfo


def get_own_profil(request, pid):
    """Yalnızca giriş yapan kullanıcıya ait profili döndürür; başkasınınkine 404 verir."""
    return get_object_or_404(Profil, id=pid, user=request.user)


def get_userinfo(user):
    """Admin panelinden oluşturulan kullanıcılarda UserInfo olmayabilir; yoksa oluşturur."""
    userinfo = UserInfo.objects.filter(user=user).first()
    if userinfo is None:
        userinfo = UserInfo.objects.create(user=user, tel="")
    return userinfo


def is_strong_password(password):
    """Projenin şifre kuralı: en az 6 karakter, en az bir büyük harf ve bir rakam."""
    if not password or len(password) < 6:
        return False
    return any(c.isupper() for c in password) and any(c.isdigit() for c in password)


def subscription_required(view_func):
    """İzleme sayfalarını yalnızca aktif aboneliği olan kullanıcılara açar."""

    @wraps(view_func)
    def wrapper(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return redirect('LoginUser')
        if request.user.is_staff:
            return view_func(request, *args, **kwargs)
        if not get_userinfo(request.user).has_active_package():
            messages.warning(request, "İzlemek için aktif bir aboneliğiniz olmalı.")
            return redirect('Abonelik')
        return view_func(request, *args, **kwargs)

    return wrapper
