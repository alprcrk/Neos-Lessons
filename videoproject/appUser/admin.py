from django.contrib import admin

from .models import Bildirim, Mylist, PackageType, PaymentAttempt, Profil, ProfilFoto, UserInfo, WatchHistory

admin.site.site_header = "Moviex Yönetim"
admin.site.site_title = "Moviex"
admin.site.index_title = "İçerik ve kullanıcı yönetimi"


@admin.register(Profil)
class ProfilAdmin(admin.ModelAdmin):
    list_display = ('name', 'user', 'spectator', 'language', 'id')
    list_filter = ('spectator', 'language')
    search_fields = ('name', 'user__username', 'user__email')


@admin.register(PackageType)
class PackageTypeAdmin(admin.ModelAdmin):
    list_display = ('title',)


@admin.register(UserInfo)
class UserInfoAdmin(admin.ModelAdmin):
    list_display = ('user', 'tel', 'package', 'end_package', 'aktif')
    list_filter = ('package',)
    search_fields = ('user__username', 'user__email', 'tel')

    @admin.display(boolean=True, description='Aktif')
    def aktif(self, obj):
        return obj.has_active_package()


@admin.register(ProfilFoto)
class ProfilFotoAdmin(admin.ModelAdmin):
    list_display = ('id', 'image')


@admin.register(Mylist)
class MylistAdmin(admin.ModelAdmin):
    list_display = ('profil', 'movies', 'series', 'added_at')
    search_fields = ('profil__name', 'profil__user__username')


@admin.register(WatchHistory)
class WatchHistoryAdmin(admin.ModelAdmin):
    list_display = ('profil', 'movie', 'series', 'episode', 'watched_at')
    list_filter = ('watched_at',)
    search_fields = ('profil__name', 'profil__user__username')


@admin.register(Bildirim)
class BildirimAdmin(admin.ModelAdmin):
    list_display = ('name', 'created_at')
    search_fields = ('name', 'description')


@admin.register(PaymentAttempt)
class PaymentAttemptAdmin(admin.ModelAdmin):
    list_display = ('user', 'plan', 'amount', 'status', 'created_at')
    list_filter = ('status', 'plan')
    readonly_fields = ('token',)
