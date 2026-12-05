from django.contrib import admin
from django.urls import path, re_path
from django.views.static import serve
from django.conf.urls.static import static
from django.conf import settings
from appMy.views import *
from appUser.views import *
from appProfile.views import *
from appUser.views import activate_account, password_reset_confirm
from appVideo.views import *



urlpatterns = [
    path('admin/', admin.site.urls),
    path('', indexPage, name="indexPage"),
    path('Moviex/<pid>/category/all/', index, name="index"),
    path('Moviex/<pid>/Dizi', Dizindex, name="Dizindex"),
    path('Moviex/<pid>/Film', Filmindex, name="Filmindex"),
    path('Moviex/<pid>/ContentDetail/<sid>',ContentDetail, name='ContentDetail'),
    path('Moviex/<pid>/SeriesDetail/<sid>',SeriesDetail, name='SeriesDetail'),
    path('<pid>/ContactUs/', ContactUs, name="ContactUswithpid"),
    path('ContactUs/', ContactUs, name="ContactUs"),
    path('<pid>/Sss/', SssPage, name='SssPagewithpid'),
    path('Sss/', SssPage, name='SssPage'),
    path('Moviex/<pid>/WatchMovie/<mid>', WatchMovie, name='WatchMovie'),
    path('Moviex/<pid>/WatchSeries/<mid>', WatchSeries, name='WatchSeries'),
    # USER
    path('LoginUser/', LoginUser, name="LoginUser"),
    path('logout/', LogoutUser, name="LogoutUser"),
    path('RegisterUser/', RegisterUser, name="RegisterUser"),
    path('ProfileEdit/<pid>', ProfileEdit, name="ProfileEdit"),
    path('ProfileUser/', ProfileUser, name="ProfileUser"),
    path('ProfileDel/<pid>', ProfileDel, name="ProfileDel"),
    path('Account/<pid>', Account, name="Account"),
    path('AddList/<pid>', AddList, name="AddList"),
    path('ListDel/<pid>', ListDel, name="ListDel"),
    path('sifreunutma/', sendMail, name='sifreunutma'),
    path('sifre-sifirla/<str:uidb64>/<str:token>/', password_reset_confirm, name='password_reset_confirm'),
    path('activate/<str:uidb64>/<str:token>/',
         activate_account, name='activate_account'),
    path('UserDelete/<id>', UserDelete, name='UserDelete'),
    path('notifications', notifications, name="notifications"),
    path('searchMovies/<pid>', searchMovies, name="searchMovies"),
    path('api/<pid>/ara/', search_suggest, name="search_suggest"),
    path('Moviex/<pid>/listem/<str:kind>/<int:item_id>/', toggle_mylist, name="toggle_mylist"),
    path('yorum/<int:cid>/sil/', comment_delete, name="comment_delete"),
    path('Moviex/<pid>/ilerleme/', save_progress, name="save_progress"),
    path('abonelik/', Abonelik, name="Abonelik"),
    path('payment/', payment, name='payment'),
    path('success/', success, name='success'),
    path('failure/', fail, name='failure'),
    path('result/', result, name='result'),
    path('canli-yayin/<cid>', trt1_canli_yayin, name='trt1_canli_yayin'),

] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

if not settings.DEBUG:
    # Canlı demoda film görselleri ve fragmanlar (media/) da Django üzerinden sunulur.
    # Kullanıcı yüklemesi olmayan küçük bir demo için yeterlidir.
    urlpatterns += [
        re_path(r'^media/(?P<path>.*)$', serve, {'document_root': settings.MEDIA_ROOT}),
    ]

handler404 = 'appMy.views.page_not_found'
handler500 = 'appMy.views.server_error'
