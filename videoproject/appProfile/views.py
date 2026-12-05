from django.contrib.auth.decorators import login_required
from django.http import JsonResponse

from appUser.models import Bildirim


@login_required(login_url="/LoginUser/")
def notifications(request):
    """Son bildirimler (admin panelinden Bildirim olarak eklenir)."""
    data = [{'baslik': b.name, 'icerik': b.description,
             'tarih': b.created_at.strftime('%d.%m.%Y') if b.created_at else ''}
            for b in Bildirim.objects.all()[:6]]
    return JsonResponse({'notifications': data})
