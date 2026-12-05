/* İzleme ilerlemesi: oynatıcıdan saniyeyi kaydeder, kaldığı yerden başlatır,
   dizide bölüm bitince sonraki bölüme geri sayım gösterir.
   Vimeo (player.js) ve YouTube (IFrame API) oynatıcılarını destekler. */
(function () {
  'use strict';
  const box = document.getElementById('player');
  if (!box || !box.dataset.progressUrl) return;
  const resume = Number(box.dataset.resume || 0);
  const csrf = (document.querySelector('input[name=csrfmiddlewaretoken]') || {}).value || '';
  let lastSent = -1, duration = 0, lastPos = 0, tick = 0;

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

  // Oynatıcıdan bağımsız olaylar
  const events = {
    time(seconds, total) {
      if (total) duration = total;
      lastPos = seconds;
      if (Date.now() - tick > 10000) { tick = Date.now(); send(seconds); }
    },
    pause(seconds) { lastPos = seconds; send(seconds); },
    ended() {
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
    },
  };
  window.addEventListener('pagehide', () => { if (lastPos) send(lastPos, true); });
  const note = document.getElementById('resume-note');
  if (note) setTimeout(() => note.remove(), 5000);

  /* ---- YouTube ---- */
  const yt = document.getElementById('yt-player');
  if (yt) {
    let poll;
    const start = () => {
      const player = new YT.Player('yt-player', {
        events: {
          onReady: () => { duration = player.getDuration() || 0; },
          onStateChange: e => {
            clearInterval(poll);
            if (e.data === YT.PlayerState.PLAYING) {
              duration = player.getDuration() || duration;
              poll = setInterval(() => events.time(player.getCurrentTime(), player.getDuration()), 1000);
            } else if (e.data === YT.PlayerState.PAUSED) {
              events.pause(player.getCurrentTime());
            } else if (e.data === YT.PlayerState.ENDED) {
              events.ended();
            }
          },
        },
      });
    };
    if (window.YT && window.YT.Player) start();
    else {
      const prev = window.onYouTubeIframeAPIReady;
      window.onYouTubeIframeAPIReady = () => { if (prev) prev(); start(); };
    }
    return;
  }

  /* ---- Vimeo ---- */
  const iframe = box.querySelector('iframe');
  if (!iframe || !window.Vimeo) return;
  const player = new Vimeo.Player(iframe);
  player.getDuration().then(d => { duration = d; }).catch(() => {});
  if (resume > 0) player.setCurrentTime(resume).catch(() => {});
  player.on('timeupdate', data => events.time(data.seconds, data.duration));
  player.on('pause', data => events.pause(data.seconds));
  player.on('seeked', data => events.pause(data.seconds));
  player.on('ended', () => events.ended());
})();
