from django.conf import settings

from appUser.models import Bildirim, Profil


def moviex(request):
    ctx = {'demo_mode': settings.DEMO_MODE}
    if request.user.is_authenticated:
        ctx['nav_profiles'] = Profil.objects.filter(user=request.user)
        ctx['nav_notifications'] = Bildirim.objects.all()[:6]
    return ctx
