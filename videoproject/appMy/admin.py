from django.contrib import admin
from django.db.models import Avg
from django.utils.html import format_html

from .models import CanlıVideo, Comment, ContactMessage, Movie, MovieMaker, MoviesVideo, Series, SeriesVideo


def _thumb(obj):
    if getattr(obj, 'image', None):
        return format_html('<img src="{}" style="height:48px;border-radius:4px">', obj.image.url)
    return '—'


_thumb.short_description = 'Görsel'


class _RatingMixin:
    def get_queryset(self, request):
        return super().get_queryset(request).annotate(_rating=Avg('comment__star'))

    @admin.display(description='Puan', ordering='_rating')
    def puan(self, obj):
        return f'{obj._rating:.1f}' if obj._rating else '—'


@admin.register(Movie)
class MovieAdmin(_RatingMixin, admin.ModelAdmin):
    list_display = (_thumb, 'title', 'yil', 'duration', 'director', 'puan')
    list_display_links = ('title',)
    list_filter = ('subcategory', 'moviemaker', 'yil')
    search_fields = ('title', 'cast', 'director', 'writers')
    filter_horizontal = ('subcategory', 'moviemaker')
    autocomplete_fields = ('url',)
    fieldsets = (
        (None, {'fields': ('title', 'text', 'image', 'fragman', 'url')}),
        ('Bilgiler', {'fields': ('yil', 'duration', 'category', 'subcategory', 'moviemaker')}),
        ('Ekip', {'fields': ('cast', 'director', 'writers')}),
    )


@admin.register(Series)
class SeriesAdmin(_RatingMixin, admin.ModelAdmin):
    list_display = (_thumb, 'title', 'year', 'director', 'bolum_sayisi', 'puan')
    list_display_links = ('title',)
    list_filter = ('subcategory', 'moviemaker', 'year')
    search_fields = ('title', 'cast', 'director', 'writers')
    filter_horizontal = ('subcategory', 'moviemaker', 'url')
    exclude = ('slug', 'user')

    @admin.display(description='Bölüm')
    def bolum_sayisi(self, obj):
        return obj.url.count()


@admin.register(CanlıVideo)
class CanliVideoAdmin(admin.ModelAdmin):
    list_display = (_thumb, 'title', 'url')
    list_display_links = ('title',)
    search_fields = ('title',)


@admin.register(MovieMaker)
class MovieMakerAdmin(admin.ModelAdmin):
    list_display = ('title', 'yas_siniri')

    @admin.display(description='Yaş sınırı')
    def yas_siniri(self, obj):
        return '—' if obj.age is None else obj.age


@admin.register(Comment)
class CommentAdmin(admin.ModelAdmin):
    list_display = ('user', 'movie', 'series', 'star', 'short_text', 'date_now')
    list_filter = ('star', 'date_now')
    search_fields = ('text', 'user__username', 'movie__title', 'series__title')

    @admin.display(description='Yorum')
    def short_text(self, obj):
        return obj.text[:60]


@admin.register(MoviesVideo)
class MoviesVideoAdmin(admin.ModelAdmin):
    list_display = ('title', 'url')
    search_fields = ('title',)


@admin.register(SeriesVideo)
class SeriesVideoAdmin(admin.ModelAdmin):
    list_display = ('title', 'sezon', 'bölüm', 'url')
    search_fields = ('title',)


@admin.register(ContactMessage)
class ContactMessageAdmin(admin.ModelAdmin):
    list_display = ('subject', 'name', 'email', 'created_at', 'is_read')
    list_filter = ('is_read', 'created_at')
    search_fields = ('name', 'email', 'subject', 'message')
    list_editable = ('is_read',)
    readonly_fields = ('user', 'name', 'email', 'subject', 'message', 'created_at')
