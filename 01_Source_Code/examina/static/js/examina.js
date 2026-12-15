/* eXamina prototype behaviour. No inline scripts anywhere, so the real app
   can ship a strict Content-Security-Policy (script-src 'self'). */
(function () {
  'use strict';

  /* ---------- Icon sprite (stroke icons, 24px grid) ---------- */
  var ICONS = {
    lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
    receipt: '<path d="M6 3h12v18l-3-2-3 2-3-2-3 2V3z"/><path d="M9 8h6M9 12h6M9 16h3"/>',
    check: '<path d="M5 12l5 5 9-10"/>',
    file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/><path d="M14 3v5h5"/>',
    calendar: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M16 3v4M8 3v4M3 10h18"/>',
    dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
    chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    bell: '<path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.9M16 3.1a4 4 0 0 1 0 7.8"/>',
    book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5v14z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
    flag: '<path d="M4 22V4M4 4h13l-2 4 2 4H4"/>',
    upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="M17 8l-5-5-5 5M12 3v12"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    eye: '<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7S1 12 1 12z"/><circle cx="12" cy="12" r="3"/>',
    alert: '<path d="M10.3 3.9L1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    fingerprint: '<path d="M12 11v4a7 7 0 0 1-1.5 4.3"/><path d="M8 8.5A5 5 0 0 1 17 11v2c0 2-.4 3.9-1.2 5.6"/><path d="M5 12a7 7 0 0 1 12.7-4"/><path d="M8.5 21A9.6 9.6 0 0 0 9 18v-6a3 3 0 0 1 6 0v1"/>',
    link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
    play: '<path d="M6 4l14 8-14 8V4z"/>',
    logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"/>',
    cap: '<path d="M22 10L12 5 2 10l10 5 10-5z"/><path d="M6 12v5c3 2 9 2 12 0v-5"/>',
    key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L21 2M16 7l3 3M14 9l2 2"/>',
    pin: '<path d="M12 21s-7-6-7-11a7 7 0 0 1 14 0c0 5-7 11-7 11z"/><circle cx="12" cy="10" r="2.5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z"/>',
    filter: '<path d="M22 3H2l8 9.5V19l4 2v-8.5L22 3z"/>',
    server: '<rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 6.5h.01M6 17.5h.01"/>',
    bug: '<rect x="8" y="6" width="8" height="14" rx="4"/><path d="M19 7l-3 2M5 7l3 2M19 19l-3-2M5 19l3-2M20 13h-4M4 13h4M10 4l1 2M14 4l-1 2"/>',
    refresh: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
    sparkle:'<path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z"/>'
  };
  var sprite = '<svg xmlns="http://www.w3.org/2000/svg" class="sprite" aria-hidden="true">';
  Object.keys(ICONS).forEach(function (k) { sprite += '<symbol id="i-' + k + '" viewBox="0 0 24 24">' + ICONS[k] + '</symbol>'; });
  sprite += '</svg>';
  document.body.insertAdjacentHTML('afterbegin', sprite);

  /* The X of the wordmark: a cross stroke + a check stroke. */
  document.querySelectorAll('[data-wordmark]').forEach(function (el) {
    el.innerHTML = 'e<svg viewBox="0 0 24 24" fill="none" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path class="x-cross" d="M4.5 3.5L19.5 21"/><path class="x-check" d="M3.5 13.5l5 6.5L20.5 3"/></svg>amina';
    el.setAttribute('aria-label', 'eXamina');
  });

  /* ---------- Countdowns: data-countdown="seconds" ---------- */
  document.querySelectorAll('[data-countdown]').forEach(function (el) {
    var left = parseInt(el.getAttribute('data-countdown'), 10);
    var d = el.querySelector('[data-d]'), h = el.querySelector('[data-h]'), m = el.querySelector('[data-m]'), s = el.querySelector('[data-s]');
    function pad(n) { return (n < 10 ? '0' : '') + n; }
    function set(node, val) {
      if (!node || node.textContent === val) return;
      node.textContent = val;
      node.classList.remove('tick'); void node.offsetWidth; node.classList.add('tick');
    }
    function tick() {
      if (left < 0) left = 0;
      set(d, pad(Math.floor(left / 86400)));
      set(h, pad(Math.floor(left % 86400 / 3600)));
      set(m, pad(Math.floor(left % 3600 / 60)));
      set(s, pad(left % 60));
      left -= 1;
    }
    tick(); setInterval(tick, 1000);
  });

  /* Exam timer: data-timer="seconds" shows mm:ss. data-left (set by the resync) corrects drift. */
  document.querySelectorAll('[data-timer]').forEach(function (el) {
    var left = parseInt(el.getAttribute('data-timer'), 10), fired = false;
    function tick() {
      if (el.hasAttribute('data-left')) { left = parseInt(el.getAttribute('data-left'), 10); el.removeAttribute('data-left'); }
      if (left < 0) left = 0;
      var mm = Math.floor(left / 60), ss = left % 60;
      el.textContent = (mm < 10 ? '0' : '') + mm + ':' + (ss < 10 ? '0' : '') + ss;
      if (left === 0 && !fired) {
        fired = true;
        var f = document.querySelector('[data-submit-form]');
        if (f) f.submit();
      }
      if (left > 0) left -= 1;
    }
    tick(); setInterval(tick, 1000);
  });

  /* ---------- Exam room: real autosave to the server (Step 3) ---------- */
  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  var csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';
  var room = document.querySelector('.exam-room[data-save-url]');
  if (room) {
    var savedEl = room.querySelector('[data-saved]'), answeredEl = room.querySelector('[data-answered]');
    var submitForm = room.querySelector('[data-submit-form]');
    var total = room.querySelectorAll('.qbtn').length;
    function say(t) { if (savedEl) savedEl.textContent = t; }
    function timeUp() { say('Time is up. Submitting…'); if (submitForm) submitForm.submit(); }
    room.querySelectorAll('.options').forEach(function (group) {
      group.addEventListener('click', function (e) {
        var opt = e.target.closest('.option'); if (!opt) return;
        var previous = group.querySelector('.option.selected');
        group.querySelectorAll('.option').forEach(function (o) { o.classList.remove('selected'); o.setAttribute('aria-checked', 'false'); });
        opt.classList.add('selected'); opt.setAttribute('aria-checked', 'true');
        say('Saving…');
        fetch(room.getAttribute('data-save-url'), {
          method: 'POST', credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json', 'Accept': 'application/json', 'X-CSRF-Token': csrfToken },
          body: JSON.stringify({ question_id: parseInt(room.getAttribute('data-question'), 10),
                                 option: parseInt(opt.getAttribute('data-option'), 10) })
        }).then(function (r) { return r.json().then(function (j) { return { status: r.status, body: j }; }); })
          .then(function (res) {
            if (res.body.ok) {
              say('Saved to the server');
              var cur = room.querySelector('.qbtn.current'); if (cur) cur.classList.add('done');
              if (answeredEl) answeredEl.textContent = res.body.saved;
              var bar = room.querySelector('[data-progress]');
              if (bar && total) bar.style.width = Math.round(res.body.saved * 100 / total) + '%';
            } else if (res.status === 409) { timeUp(); }
            else { say(res.body.error || 'Not saved. Try again.'); restore(); }
          })
          .catch(function () { say('Not saved: check your connection'); restore(); });
        function restore() {
          opt.classList.remove('selected'); opt.setAttribute('aria-checked', 'false');
          if (previous) { previous.classList.add('selected'); previous.setAttribute('aria-checked', 'true'); }
        }
      });
    });
    /* The browser timer only displays. The server's clock decides; resync every 30 s. */
    var timerEl = room.querySelector('[data-timer]');
    setInterval(function () {
      fetch(room.getAttribute('data-timer-url'), { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
        .then(function (r) { return r.json(); })
        .then(function (j) { if (j.ok && timerEl) timerEl.setAttribute('data-left', j.seconds_left); if (j.ok && j.seconds_left <= 0) timeUp(); })
        .catch(function () {});
    }, 30000);
    if (submitForm) submitForm.addEventListener('submit', function (e) {
      /* form.submit() from the timer skips this event, so only a click asks */
      if (!window.confirm('Submit the exam now? You cannot change your answers after this.')) e.preventDefault();
    });
  }

  /* Progress bars: width comes from a data attribute (no inline styles: Content-Security-Policy) */
  document.querySelectorAll('[data-progress]').forEach(function (bar) {
    bar.style.width = Math.max(0, Math.min(100, parseInt(bar.getAttribute('data-progress'), 10) || 0)) + '%';
  });

  /* Confirm before destructive actions: <form data-confirm="..."> */
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) { if (!window.confirm(f.getAttribute('data-confirm'))) e.preventDefault(); });
  });

  /* ---------- OTP inputs auto-advance ---------- */
  var otp = document.querySelectorAll('.otp input');
  otp.forEach(function (inp, i) {
    inp.addEventListener('input', function () {
      inp.value = inp.value.replace(/\D/g, '').slice(0, 1);
      if (inp.value && otp[i + 1]) otp[i + 1].focus();
    });
    inp.addEventListener('keydown', function (e) {
      if (e.key === 'Backspace' && !inp.value && otp[i - 1]) otp[i - 1].focus();
    });
  });

  /* ---------- Segmented controls ---------- */
  document.querySelectorAll('.seg').forEach(function (seg) {
    seg.addEventListener('click', function (e) {
      var b = e.target.closest('button'); if (!b) return;
      seg.querySelectorAll('button').forEach(function (x) { x.classList.remove('on'); });
      b.classList.add('on');
    });
  });

  /* ---------- Security Evidence Center: run suite ---------- */
  var run = document.querySelector('[data-run-suite]');
  if (run) {
    run.addEventListener('click', function () {
      var tiles = document.querySelectorAll('.lt');
      var status = document.querySelector('[data-suite-status]');
      run.disabled = true; run.textContent = 'Running…';
      tiles.forEach(function (t) { t.classList.remove('pass'); t.querySelector('.res span').textContent = 'queued'; });
      tiles.forEach(function (t, i) {
        setTimeout(function () { t.classList.add('running'); t.querySelector('.res span').textContent = 'running'; }, i * 450);
        setTimeout(function () {
          t.classList.remove('running'); t.classList.add('pass');
          t.querySelector('.res span').textContent = t.getAttribute('data-score') + ' passed';
          if (i === tiles.length - 1) {
            run.disabled = false; run.textContent = 'Run again';
            if (status) status.textContent = '31 of 31 attacks blocked · just now';
          }
        }, i * 450 + 420);
      });
    });
  }

  /* =================== Motion =================== */
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var calm = !!document.querySelector('.exam-room');   /* exam room: no decorative motion */
  var finePointer = window.matchMedia('(pointer: fine)').matches;

  /* Giant hero word: one span per letter, staggered entrance */
  document.querySelectorAll('.hero .giant').forEach(function (el) {
    var text = el.textContent; el.textContent = '';
    text.split('').forEach(function (c, i) {
      var sp = document.createElement('span'); sp.className = 'ch'; sp.style.setProperty('--i', i); sp.textContent = c; el.appendChild(sp);
    });
  });

  /* Count-up numbers: animate the number found at the start of the text */
  function countUp(el) {
    if (el.dataset.counted) return; el.dataset.counted = '1';
    var raw = el.textContent.trim();
    if (/^\d{4}-\d{2}-\d{2}|^\d{1,2}:\d{2}/.test(raw)) return;   /* a date or a time is not a quantity */
    var m = raw.match(/^([−\-]?)(\d+(?:\.\d+)?)(.*)$/);
    if (!m || reduce) return;
    var sign = m[1], target = parseFloat(m[2]), rest = m[3], dec = (m[2].split('.')[1] || '').length;
    var t0 = null, dur = 1400;
    function frame(t) {
      if (!t0) t0 = t;
      var p = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - p, 3);
      el.textContent = sign + (target * e).toFixed(dec) + rest;
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }

  /* Scroll reveal with stagger among siblings */
  if (!calm) {
    var targets = document.querySelectorAll('.section-head, .step, .feature-strip > .card, .role-card, .stats-band .stat, .cta, .photo-panel, .banner, .lecture-tiles, .grid > *, .split > *');
    var io = 'IntersectionObserver' in window ? new IntersectionObserver(function (entries) {
      entries.forEach(function (en) {
        if (!en.isIntersecting) return;
        en.target.classList.add('in');
        en.target.querySelectorAll('.stats-band b, .metric b, .mini-stat b, .stat b').forEach(countUp);
        if (en.target.matches('.stat')) en.target.querySelectorAll('b').forEach(countUp);
        io.unobserve(en.target);
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -6% 0px' }) : null;
    targets.forEach(function (el) {
      if (el.closest('.hero')) return;
      var sibs = el.parentElement ? Array.prototype.indexOf.call(el.parentElement.children, el) : 0;
      el.style.setProperty('--d', Math.min(sibs, 6) * 0.09 + 's');
      el.classList.add('reveal');
      if (io) io.observe(el); else el.classList.add('in');
    });
    /* banners are above the fold: count their stats right away */
    setTimeout(function () { document.querySelectorAll('.banner .mini-stat b').forEach(countUp); }, 300);
  }

  if (!reduce && finePointer) {
    /* Cursor spotlight + glowing edge on every card */
    document.addEventListener('pointermove', function (e) {
      var card = e.target.closest && e.target.closest('.card');
      if (!card) return;
      var r = card.getBoundingClientRect();
      card.style.setProperty('--mx', (e.clientX - r.left) + 'px');
      card.style.setProperty('--my', (e.clientY - r.top) + 'px');
    }, { passive: true });

    /* 3D tilt on showcase cards */
    if (!calm) document.querySelectorAll('.role-card, .exam-card, .feature-strip > .card').forEach(function (el) {
      el.classList.add('tilt');
      el.addEventListener('pointermove', function (e) {
        var r = el.getBoundingClientRect();
        var x = (e.clientX - r.left) / r.width - .5, y = (e.clientY - r.top) / r.height - .5;
        el.style.setProperty('--ry', (x * 7).toFixed(2) + 'deg');
        el.style.setProperty('--rx', (-y * 7).toFixed(2) + 'deg');
      });
      el.addEventListener('pointerleave', function () { el.style.setProperty('--rx', '0deg'); el.style.setProperty('--ry', '0deg'); });
    });

    /* Magnetic call-to-action buttons */
    document.querySelectorAll('.hero .btn, .cta .btn, [data-run-suite]').forEach(function (b) {
      b.classList.add('magnetic');
      b.addEventListener('pointermove', function (e) {
        var r = b.getBoundingClientRect();
        b.style.transform = 'translate(' + ((e.clientX - r.left - r.width / 2) * .18).toFixed(1) + 'px,' + ((e.clientY - r.top - r.height / 2) * .28).toFixed(1) + 'px)';
      });
      b.addEventListener('pointerleave', function () { b.style.transform = ''; });
    });
  }

  /* Password strength meter (sign-up) */
  var pw = document.querySelector('[data-strength]');
  if (pw) {
    var meter = pw.parentElement.querySelector('.strength'), label = document.querySelector('[data-strength-label]');
    pw.addEventListener('input', function () {
      var v = pw.value, lvl = 0;
      if (v.length >= 8) lvl++;
      if (v.length >= 12) lvl++;
      if (/[A-Z]/.test(v) && /[a-z]/.test(v) && /\d/.test(v)) lvl++;
      if (/[^A-Za-z0-9]/.test(v) && v.length >= 14) lvl++;
      meter.setAttribute('data-level', v ? Math.max(1, lvl) : 0);
      if (label) label.textContent = ['12+ characters', 'Too weak', 'Getting there', 'Strong', 'Excellent'][v ? Math.max(1, lvl) : 0];
    });
  }
})();
