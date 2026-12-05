/* İzleme ilerlemesi: Vimeo oynatıcısından saniyeyi kaydeder, kaldığı yerden başlatır,
   dizide bölüm bitince sonraki bölüme geri sayım gösterir. */
(function () {
  'use strict';
  const box = document.getElementById('player');
  const iframe = box && box.querySelector('iframe');
  if (!box || !iframe || !window.Vimeo || !box.dataset.progressUrl) return;

  const player = new Vimeo.Player(iframe);
  const resume = Number(box.dataset.resume || 0);
  const csrf = (document.querySelector('input[name=csrfmiddlewaretoken]') || {}).value || '';
  let lastSent = -1, duration = 0, lastPos = 0;

  // İstekler sırayla gönderilir; eski bir istek yenisinin üzerine yazamaz
  let chain = Promise.resolve();
  function send(position, useBeacon) {
    position = Math.floor(position);
    if (position === lastSent || (!useBeacon && Math.abs(position - lastSent) < 3)) return;
    lastSent = position;
    const body = new FormData();
    body.append('kind', box.dataset.kind);
    body.append('id', box.dataset.id);
    body.append('position', position);
    body.append('duration', Math.floor(duration));
    body.append('csrfmiddlewaretoken', csrf);
    if (useBeacon && navigator.sendBeacon) { navigator.sendBeacon(box.dataset.progressUrl, body); return; }
    chain = chain.then(() => fetch(box.dataset.progressUrl, {
      method: 'POST', body, headers: { 'X-CSRFToken': csrf }, keepalive: true,
    })).catch(() => {});
  }

  player.getDuration().then(d => { duration = d; }).catch(() => {});
  if (resume > 0) {
    player.setCurrentTime(resume).catch(() => {});
    const note = document.getElementById('resume-note');
    if (note) setTimeout(() => note.remove(), 5000);
  }

  let tick = 0;
  player.on('timeupdate', data => {
    duration = data.duration || duration;
    lastPos = data.seconds;
    if (Date.now() - tick > 10000) { tick = Date.now(); send(data.seconds); }
  });
  player.on('pause', data => { lastPos = data.seconds; send(data.seconds); });
  player.on('seeked', data => { lastPos = data.seconds; send(data.seconds); });
  window.addEventListener('pagehide', () => { if (lastPos) send(lastPos, true); });

  player.on('ended', () => {
    lastPos = duration;
    send(duration);
    const next = box.dataset.next;
    const panel = document.getElementById('up-next');
    if (!next || !panel) return;
    let left = 8;
    const count = document.getElementById('up-next-count');
    document.getElementById('up-next-go').href = next;
    panel.hidden = false;
    const timer = setInterval(() => {
      left -= 1; count.textContent = left;
      if (left <= 0) { clearInterval(timer); location.href = next; }
    }, 1000);
    document.getElementById('up-next-cancel').onclick = () => { clearInterval(timer); panel.hidden = true; };
  });
})();
