"""Basit, önbellek tabanlı istek sınırlayıcı (kaba kuvvet / e-posta spam koruması).

Önbellek olarak veritabanı kullanılır (settings.CACHES); böylece birden fazla
gunicorn işçisi aynı sayaçları görür.
"""
import hashlib

from django.core.cache import cache


def client_ip(request):
    # Render vb. proxy arkasında gerçek istemci adresi X-Forwarded-For'un ilk değeridir
    forwarded = request.META.get('HTTP_X_FORWARDED_FOR', '')
    return forwarded.split(',')[0].strip() or request.META.get('REMOTE_ADDR', '')


def _key(scope, *parts):
    raw = '|'.join(str(p).lower() for p in parts)
    return f'rl:{scope}:' + hashlib.sha256(raw.encode()).hexdigest()[:32]


def is_limited(scope, *parts, limit):
    return cache.get(_key(scope, *parts), 0) >= limit


def hit(scope, *parts, window):
    key = _key(scope, *parts)
    if cache.add(key, 1, window):
        return 1
    try:
        return cache.incr(key)
    except ValueError:  # anahtarın süresi bu arada dolduysa
        cache.set(key, 1, window)
        return 1


def reset(scope, *parts):
    cache.delete(_key(scope, *parts))
