import datetime

from django.contrib.auth.models import User
from django.core.management.base import BaseCommand

from appUser.models import Profil, ProfilFoto, UserInfo

DEMO_USERNAME = "demo"
DEMO_EMAIL = "demo@moviex.com"
DEMO_PASSWORD = "Demo1234"


class Command(BaseCommand):
    help = "Canlı demo için aktif abonelikli demo kullanıcısını oluşturur (tekrar çalıştırılabilir)."

    def handle(self, *args, **options):
        user, created = User.objects.get_or_create(
            username=DEMO_USERNAME,
            defaults={"email": DEMO_EMAIL, "first_name": "Demo", "last_name": "Kullanıcı"},
        )
        user.email = DEMO_EMAIL
        user.is_active = True
        user.set_password(DEMO_PASSWORD)
        user.save()

        info = UserInfo.objects.filter(user=user).first() or UserInfo(user=user, tel="5000000000")
        info.package = "Yıllık Ödeme Planı"
        info.end_package = datetime.date.today() + datetime.timedelta(days=365)
        info.save()

        def image(foto_id):
            foto = ProfilFoto.objects.filter(id=foto_id).first() or ProfilFoto.objects.first()
            return foto.image if foto else ""

        if not Profil.objects.filter(user=user).exists():
            Profil.objects.create(user=user, name="Demo", image=image(18))
            Profil.objects.create(user=user, name="Çocuk", image=image(19), spectator="7+")

        self.stdout.write(self.style.SUCCESS(
            f"Demo kullanıcısı hazır: {DEMO_EMAIL} / {DEMO_PASSWORD} ({'oluşturuldu' if created else 'güncellendi'})"))
