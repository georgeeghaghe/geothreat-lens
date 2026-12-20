/* GeoThreatLens - small page behaviours (no inline handlers, so the
   Content-Security-Policy can block injected scripts). Copyright (c) 2026 George Eghaghe - MIT */
document.addEventListener('click', function (e) {
  var printBtn = e.target.closest('[data-print]');
  if (printBtn) { window.print(); return; }
  var busy = e.target.closest('[data-busy]');
  if (busy) { busy.classList.add('busy'); }
  if (e.target.closest('a, button, input, select, textarea, label')) { return; }
  var row = e.target.closest('tr[data-href]');
  if (row) { window.location.href = row.getAttribute('data-href'); }
});
