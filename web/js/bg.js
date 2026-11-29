// Background animation: drifting hexagon outlines and glowing pollen. Canvas only, pauses when hidden.
(function () {
  const cv = document.getElementById('bg-canvas');
  if (!cv || !cv.getContext) return;
  const ctx = cv.getContext('2d');
  const reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  let W = 0, H = 0, dpr = 1, hexes = [], dots = [], raf = 0, last = 0;
  const rnd = (a, b) => a + Math.random() * (b - a);

  function size() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = window.innerWidth; H = window.innerHeight;
    cv.width = W * dpr; cv.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const small = W < 600;
    hexes = Array.from({ length: small ? 5 : 9 }, () => ({
      x: rnd(0, W), y: rnd(0, H), r: rnd(22, 70), rot: rnd(0, Math.PI),
      vr: rnd(-0.08, 0.08), vx: rnd(-6, 6), vy: rnd(-10, -3), a: rnd(0.05, 0.14),
    }));
    dots = Array.from({ length: small ? 22 : 42 }, () => ({
      x: rnd(0, W), y: rnd(0, H), r: rnd(0.8, 2.4), vy: rnd(-16, -5), sway: rnd(6, 22),
      ph: rnd(0, 6.28), sp: rnd(0.3, 0.9), a: rnd(0.25, 0.7),
    }));
  }

  function hex(x, y, r, rot) {
    ctx.beginPath();
    for (let i = 0; i < 6; i++) {
      const a = rot + i * Math.PI / 3;
      const px = x + r * Math.cos(a), py = y + r * Math.sin(a);
      i ? ctx.lineTo(px, py) : ctx.moveTo(px, py);
    }
    ctx.closePath();
  }

  function frame(t) {
    const dt = Math.min((t - last) / 1000 || 0, 0.05); last = t;
    ctx.clearRect(0, 0, W, H);
    ctx.lineWidth = 1;
    for (const h of hexes) {
      h.x += h.vx * dt; h.y += h.vy * dt; h.rot += h.vr * dt;
      if (h.y < -h.r * 2) { h.y = H + h.r * 2; h.x = rnd(0, W); }
      if (h.x < -h.r * 2) h.x = W + h.r * 2; else if (h.x > W + h.r * 2) h.x = -h.r * 2;
      ctx.strokeStyle = 'rgba(255,184,28,' + h.a + ')';
      hex(h.x, h.y, h.r, h.rot); ctx.stroke();
    }
    for (const d of dots) {
      d.y += d.vy * dt; d.ph += d.sp * dt;
      if (d.y < -10) { d.y = H + 10; d.x = rnd(0, W); }
      const x = d.x + Math.sin(d.ph) * d.sway;
      const tw = 0.6 + 0.4 * Math.sin(d.ph * 2.3);
      ctx.fillStyle = 'rgba(255,200,70,' + (d.a * tw).toFixed(3) + ')';
      ctx.shadowColor = 'rgba(255,184,28,0.8)'; ctx.shadowBlur = 8;
      ctx.beginPath(); ctx.arc(x, d.y, d.r, 0, 6.2832); ctx.fill();
    }
    ctx.shadowBlur = 0;
    if (!reduce) raf = requestAnimationFrame(frame);
  }

  function start() { if (!raf && !reduce) { last = performance.now(); raf = requestAnimationFrame(frame); } }
  function stop() { cancelAnimationFrame(raf); raf = 0; }

  size();
  if (reduce) frame(performance.now()); else start();
  let rt; window.addEventListener('resize', () => { clearTimeout(rt); rt = setTimeout(() => { size(); if (reduce) frame(performance.now()); }, 150); });
  document.addEventListener('visibilitychange', () => document.hidden ? stop() : start());
})();
