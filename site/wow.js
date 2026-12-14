(function () {
  'use strict';
  var A = window.anime; if (!A) return;
  var animate = A.animate, stagger = A.stagger;
  var reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  var hero = document.querySelector('.hero'); if (!hero) return;
  var COLS = 8, ROWS = 5, S = 38, G = 6, NS = 'http://www.w3.org/2000/svg';
  var box = document.createElement('div'); box.className = 'pf-viz';
  box.innerHTML = '<svg viewBox="0 0 520 ' + (ROWS * S + 34) + '" role="img" aria-label="A grid of requests. A rewrite leaves the allowed set unchanged, then a change widens it and the newly allowed requests light up."><g id="pfCells"></g>' +
    '<text x="2" y="' + (ROWS * S + 24) + '" fill="currentColor" font-size="12" opacity=".6">who asks, across</text><text x="518" y="' + (ROWS * S + 24) + '" text-anchor="end" fill="currentColor" font-size="12" opacity=".6">what they ask for, down</text></svg>' +
    '<div class="pf-cap"><span id="pfTitle">Active policy</span><span class="pf-tag ok" id="pfTag">allowed set</span></div>' +
    '<p class="pf-note">Illustration: each square is a request. Proofgate does this exactly, over the whole request space, in Rust.</p>';
  hero.appendChild(box);
  var g = box.querySelector('#pfCells'), cells = [];
  var css = getComputedStyle(document.documentElement);
  var C = { off: 'rgba(120,113,108,.18)', on: '#0f766e', bad: '#dc2626' };
  for (var r = 0; r < ROWS; r++) for (var c = 0; c < COLS; c++) {
    var e = document.createElementNS(NS, 'rect');
    e.setAttribute('x', 2 + c * ((520 - 4) / COLS)); e.setAttribute('y', r * S); e.setAttribute('width', (520 - 4) / COLS - G); e.setAttribute('height', S - G); e.setAttribute('rx', 8);
    e.setAttribute('fill', C.off); g.appendChild(e); cells.push({ e: e, c: c, r: r });
  }
  var title = box.querySelector('#pfTitle'), tag = box.querySelector('#pfTag');
  var sleep = function (ms) { return new Promise(function (res) { setTimeout(res, ms); }); };
  function paint(fn, delay) {
    cells.forEach(function (k, i) {
      var to = fn(k); if (reduce) { k.e.setAttribute('fill', to); return; }
      animate(k.e, { fill: to, duration: 450, delay: delay === false ? 0 : (k.c + k.r) * 45, ease: 'outQuad' });
    });
  }
  function say(t, cls, text) { title.textContent = t; tag.className = 'pf-tag ' + cls; tag.textContent = text; if (!reduce) animate(tag, { scale: [0.8, 1], duration: 400, ease: 'outBack' }); }
  async function loop() {
    for (;;) {
      paint(function () { return C.off; }, false); say('Active policy', 'ok', 'allowed set'); await sleep(500);
      paint(function (k) { return k.r < 2 ? C.on : C.off; }); await sleep(1800);
      say('Proposed: a tidy-up refactor, rules rewritten', 'ok', 'same allowed set, 0 requests flip');
      if (!reduce) animate(cells.filter(function (k) { return k.r < 2; }).map(function (k) { return k.e; }), { scale: [1, 0.9, 1], duration: 700, delay: stagger(30), ease: 'inOutSine' });
      await sleep(2600);
      say('Proposed: a change that adds a row', 'bad', 'access widens, approval required');
      paint(function (k) { return k.r < 2 ? C.on : k.r === 2 ? C.bad : C.off; }, false);
      if (!reduce) animate(cells.filter(function (k) { return k.r === 2; }).map(function (k) { return k.e; }), { opacity: [0.2, 1], scale: [0.4, 1], duration: 700, delay: stagger(60), ease: 'outBack' });
      await sleep(3200);
      if (reduce) return;
    }
  }
  loop();
  if (reduce) return;
  var sp = A.splitText('.hero h1', { words: true });
  animate(sp.words, { opacity: [0, 1], translateY: [28, 0], filter: ['blur(8px)', 'blur(0px)'], duration: 900, delay: stagger(90), ease: 'outExpo' });
  animate(box, { opacity: [0, 1], translateY: [30, 0], duration: 1000, delay: 600, ease: 'outExpo' });
  var io = new IntersectionObserver(function (es) { es.forEach(function (e) { if (e.isIntersecting) { io.unobserve(e.target); animate(e.target, { opacity: [0, 1], translateY: [24, 0], duration: 800, delay: stagger(120), ease: 'outExpo' }); } }); }, { threshold: 0.2 });
  document.querySelectorAll('.cards .card').forEach(function (n) { n.style.opacity = 0; io.observe(n); });
})();
