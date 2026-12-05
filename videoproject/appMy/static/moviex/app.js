/* Moviex arayüz davranışları — bağımlılıksız. */
(function () {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
  const csrf = () => (document.cookie.match(/csrftoken=([^;]+)/) || [])[1] ||
    ($('input[name=csrfmiddlewaretoken]') || {}).value || '';

  /* ---- Toast ---- */
  function toast(text, level = 'success') {
    let box = $('.toasts');
    if (!box) { box = document.createElement('div'); box.className = 'toasts'; box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
    const el = document.createElement('div');
    el.className = `toast toast--${level}`;
    el.innerHTML = '<p></p><button type="button" aria-label="Kapat"><i class="fa-solid fa-xmark"></i></button>';
    el.querySelector('p').textContent = text;
    box.appendChild(el);
    arm(el);
  }
  function arm(el) {
    const close = () => { el.classList.add('is-leaving'); setTimeout(() => el.remove(), 260); };
    el.querySelector('button')?.addEventListener('click', close);
    setTimeout(close, 5000);
  }
  $$('.toast').forEach(arm);
  window.moviexToast = toast;

  /* ---- Üst menü: kaydırınca opak ---- */
  const nav = $('.nav');
  if (nav && !nav.classList.contains('is-solid')) {
    const onScroll = () => nav.classList.toggle('is-solid', window.scrollY > 24);
    onScroll(); window.addEventListener('scroll', onScroll, { passive: true });
  }

  /* ---- Açılır menüler ---- */
  $$('[data-dropdown]').forEach(dd => {
    const btn = dd.querySelector('[data-dropdown-toggle]');
    btn?.addEventListener('click', e => {
      e.stopPropagation();
      const open = !dd.classList.contains('is-open');
      $$('[data-dropdown].is-open').forEach(o => o.classList.remove('is-open'));
      dd.classList.toggle('is-open', open);
      btn.setAttribute('aria-expanded', open);
      if (open && dd.dataset.seen) { localStore(dd.dataset.seen, dd.dataset.latest); dd.querySelector('.badge-dot')?.remove(); }
    });
  });
  document.addEventListener('click', e => {
    $$('[data-dropdown].is-open').forEach(dd => { if (!dd.contains(e.target)) dd.classList.remove('is-open'); });
  });
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') $$('[data-dropdown].is-open').forEach(dd => dd.classList.remove('is-open'));
  });

  function localStore(key, value) {
    try { if (value === undefined) return localStorage.getItem(key); localStorage.setItem(key, value); } catch (e) { return null; }
  }
  // Bildirim noktası: son görülen bildirimden yeni varsa göster
  $$('[data-seen]').forEach(dd => {
    if (dd.dataset.latest && localStore(dd.dataset.seen) !== dd.dataset.latest) {
      const dot = document.createElement('span'); dot.className = 'badge-dot';
      dd.querySelector('[data-dropdown-toggle]')?.appendChild(dot);
    }
  });

  /* ---- Satır kaydırma okları ---- */
  $$('.rail-wrap').forEach(wrap => {
    const rail = wrap.querySelector('.rail');
    const prev = wrap.querySelector('.rail-btn--prev');
    const next = wrap.querySelector('.rail-btn--next');
    if (!rail || !prev || !next) return;
    const update = () => {
      prev.hidden = rail.scrollLeft < 8;
      next.hidden = rail.scrollLeft + rail.clientWidth >= rail.scrollWidth - 8;
    };
    const step = dir => rail.scrollBy({ left: dir * rail.clientWidth * 0.85, behavior: 'smooth' });
    prev.addEventListener('click', () => step(-1));
    next.addEventListener('click', () => step(1));
    rail.addEventListener('scroll', update, { passive: true });
    window.addEventListener('resize', update);
    update();
  });

  /* ---- Listeme ekle / çıkar ---- */
  document.addEventListener('submit', async e => {
    const form = e.target.closest('form[data-list-toggle]');
    if (!form) return;
    e.preventDefault();
    const btns = $$(`form[data-list-toggle][action="${form.getAttribute('action')}"] button`);
    btns.forEach(b => b.disabled = true);
    try {
      const res = await fetch(form.action, {
        method: 'POST', body: new FormData(form),
        headers: { 'X-Requested-With': 'XMLHttpRequest', 'X-CSRFToken': csrf(), 'Accept': 'application/json' },
      });
      if (!res.ok) throw new Error(res.status);
      const data = await res.json();
      $$(`form[data-list-toggle][action="${form.getAttribute('action')}"]`).forEach(f => {
        const b = f.querySelector('button');
        b.classList.toggle('is-active', data.in_list);
        b.setAttribute('aria-pressed', data.in_list);
        b.title = data.in_list ? 'Listemden çıkar' : 'Listeme ekle';
        const icon = b.querySelector('i');
        if (icon) icon.className = 'fa-solid ' + (data.in_list ? 'fa-check' : 'fa-plus');
        const label = b.querySelector('[data-label]');
        if (label) label.textContent = data.in_list ? 'Listemde' : 'Listeme ekle';
        if (!data.in_list && f.dataset.removeCard !== undefined) f.closest('.card')?.remove();
      });
      toast(data.message, data.in_list ? 'success' : 'info');
      if (!$('.grid .card') && $('[data-empty-target]')) location.reload();
    } catch (err) {
      form.submit();
    } finally {
      btns.forEach(b => b.disabled = false);
    }
  });

  /* ---- Arama önerileri ---- */
  $$('[data-search]').forEach(box => {
    const input = box.querySelector('input[name=q]');
    const panel = box.querySelector('.suggest');
    const url = box.dataset.search;
    if (!input || !panel || !url) return;
    let timer, ctrl, active = -1;
    const close = () => { panel.classList.remove('is-open'); active = -1; };
    const render = (items, q) => {
      panel.innerHTML = '';
      if (!items.length) {
        panel.innerHTML = '<div class="suggest__empty"></div>';
        panel.firstChild.textContent = `"${q}" için sonuç yok`;
      }
      items.forEach(it => {
        const a = document.createElement('a'); a.href = it.url;
        const img = document.createElement('img'); img.src = it.image; img.alt = ''; img.loading = 'lazy';
        const div = document.createElement('div');
        const strong = document.createElement('strong'); strong.textContent = it.title;
        const small = document.createElement('small'); small.textContent = `${it.kind} · ${it.year || ''}`;
        div.append(strong, small); a.append(img, div); panel.appendChild(a);
      });
      panel.classList.add('is-open');
    };
    input.addEventListener('input', () => {
      clearTimeout(timer);
      const q = input.value.trim();
      if (q.length < 2) return close();
      timer = setTimeout(async () => {
        ctrl?.abort(); ctrl = new AbortController();
        try {
          const res = await fetch(`${url}?q=${encodeURIComponent(q)}`, { signal: ctrl.signal, headers: { 'Accept': 'application/json' } });
          const data = await res.json();
          render(data.results || [], q);
        } catch (e) { /* iptal edildi */ }
      }, 180);
    });
    input.addEventListener('keydown', e => {
      const links = $$('a', panel);
      if (!panel.classList.contains('is-open') || !links.length) return;
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        active = (active + (e.key === 'ArrowDown' ? 1 : -1) + links.length) % links.length;
        links.forEach((l, i) => l.classList.toggle('is-active', i === active));
      } else if (e.key === 'Enter' && active >= 0) {
        e.preventDefault(); location.href = links[active].href;
      } else if (e.key === 'Escape') close();
    });
    document.addEventListener('click', e => { if (!box.contains(e.target)) close(); });
  });

  /* ---- Vitrin (hero) döngüsü ---- */
  $$('[data-hero]').forEach(hero => {
    const slides = $$('.hero__slide', hero);
    const dots = $$('.hero__dots button', hero);
    const mute = $('.hero__mute', hero);
    let i = 0, timer;
    const show = n => {
      slides[i]?.querySelector('video')?.pause();
      i = (n + slides.length) % slides.length;
      slides.forEach((s, k) => s.classList.toggle('is-active', k === i));
      dots.forEach((d, k) => d.classList.toggle('is-active', k === i));
      const v = slides[i]?.querySelector('video');
      if (v) { v.currentTime = Number(v.dataset.start || 0); v.play().catch(() => {}); }
    };
    const auto = () => { clearInterval(timer); if (slides.length > 1) timer = setInterval(() => show(i + 1), 12000); };
    dots.forEach((d, k) => d.addEventListener('click', () => { show(k); auto(); }));
    mute?.addEventListener('click', () => {
      const muted = !slides[0].querySelector('video')?.muted;
      slides.forEach(s => { const v = s.querySelector('video'); if (v) v.muted = muted; });
      mute.querySelector('i').className = 'fa-solid ' + (muted ? 'fa-volume-xmark' : 'fa-volume-high');
    });
    // Mobil veri tasarrufu: dar ekranda fragman otomatik oynatılmaz
    if (window.matchMedia('(max-width: 860px)').matches || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      $$('video', hero).forEach(v => {
        v.pause();
        if (v.poster) { const img = new Image(); img.src = v.poster; img.alt = ''; v.replaceWith(img); }
      });
      mute?.remove();
    }
    show(0); auto();
  });

  /* ---- Modal yardımcıları ---- */
  function openDialog(id, fill) {
    const dlg = document.getElementById(id);
    if (!dlg) return;
    if (fill) {
      const data = JSON.parse(fill);
      Object.entries(data).forEach(([name, value]) => {
        $$(`[name="${name}"]`, dlg).forEach(el => {
          if (el.type === 'radio' || el.type === 'checkbox') el.checked = String(el.value) === String(value);
          else el.value = value;
        });
      });
      $$('[data-fill-text]', dlg).forEach(el => { el.textContent = data[el.dataset.fillText] || ''; });
      $$('[data-fill-action]', dlg).forEach(el => { el.action = data[el.dataset.fillAction] || el.action; });
    }
    if (!dlg.open) dlg.showModal();
    const v = dlg.querySelector('video');
    if (v) v.play().catch(() => {});
  }
  $$('[data-open]').forEach(btn => btn.addEventListener('click', e => {
    e.preventDefault();
    openDialog(btn.dataset.open, btn.dataset.fill);
  }));
  $$('dialog.modal').forEach(dlg => {
    dlg.addEventListener('click', e => { if (e.target === dlg) dlg.close(); });
    $$('[data-close]', dlg).forEach(b => b.addEventListener('click', () => dlg.close()));
    dlg.addEventListener('close', () => dlg.querySelector('video')?.pause());
  });

  /* ---- Onay penceresi (silme vb.) ---- */
  const confirmDlg = $('#confirm-dialog');
  document.addEventListener('submit', e => {
    const form = e.target;
    if (!form.dataset.confirm || form.dataset.confirmed || !confirmDlg) return;
    e.preventDefault();
    $('[data-confirm-text]', confirmDlg).textContent = form.dataset.confirm;
    confirmDlg.showModal();
    $('[data-confirm-ok]', confirmDlg).onclick = () => {
      form.dataset.confirmed = '1'; confirmDlg.close();
      if (form.requestSubmit) form.requestSubmit(); else form.submit();
    };
  }, true);

  /* ---- Şifre göster/gizle ---- */
  $$('.toggle-pass').forEach(btn => btn.addEventListener('click', () => {
    const input = btn.parentElement.querySelector('input');
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.querySelector('i').className = 'fa-solid ' + (show ? 'fa-eye-slash' : 'fa-eye');
    btn.setAttribute('aria-label', show ? 'Şifreyi gizle' : 'Şifreyi göster');
  }));

  /* ---- Şifre kuralları canlı kontrol ---- */
  $$('[data-password-rules]').forEach(list => {
    const input = document.getElementById(list.dataset.passwordRules);
    if (!input) return;
    const rules = { len: v => v.length >= 6, num: v => /\d/.test(v), upper: v => /[A-ZÇĞİÖŞÜ]/.test(v) };
    input.addEventListener('input', () => {
      $$('li', list).forEach(li => li.classList.toggle('ok', rules[li.dataset.rule](input.value)));
    });
  });

  /* ---- Profil yönetim modu ---- */
  $('[data-manage-toggle]')?.addEventListener('click', e => {
    const root = $('[data-manage-root]');
    const on = root.classList.toggle('is-managing');
    e.currentTarget.textContent = on ? 'Bitti' : 'Profilleri yönet';
  });
  $$('[data-manage-root] .profile-tile[data-edit]').forEach(tile => tile.addEventListener('click', e => {
    if (!$('[data-manage-root]').classList.contains('is-managing')) return;
    e.preventDefault();
    openDialog('edit-profile', tile.dataset.edit);
  }));

  /* ---- İzleme ekranı: hareketsizken üst çubuğu gizle ---- */
  const watch = $('.watch');
  if (watch) {
    let t;
    const wake = () => { watch.classList.remove('is-idle'); clearTimeout(t); t = setTimeout(() => watch.classList.add('is-idle'), 3000); };
    ['mousemove', 'touchstart', 'keydown'].forEach(ev => window.addEventListener(ev, wake, { passive: true }));
    wake();
  }

  /* ---- YouTube kapakları: yüksek çözünürlüklü kapak yoksa (120px gri yer tutucu) standart kapağa geç ---- */
  $$('img[data-alt-src]').forEach(img => {
    const swap = () => {
      if (img.dataset.swapped) return;
      img.dataset.swapped = '1';
      img.classList.add('is-letterbox');
      img.src = img.dataset.altSrc;
    };
    const check = () => { if (img.naturalWidth && img.naturalWidth <= 120) swap(); };
    if (img.complete) check(); else img.addEventListener('load', check);
    img.addEventListener('error', () => { if (!img.dataset.swapped) swap(); });
  });

  /* ---- Görsel yüklenemezse başlık göster ---- */
  $$('img[data-fallback]').forEach(img => {
    const fail = () => {
      if (img.dataset.altSrc && !img.dataset.swapped) return;  // önce yedek kapak denenir
      img.style.display = 'none'; img.parentElement.querySelector('.card__fallback')?.removeAttribute('hidden');
    };
    if (img.complete && !img.naturalWidth) fail(); else img.addEventListener('error', fail);
  });
})();
