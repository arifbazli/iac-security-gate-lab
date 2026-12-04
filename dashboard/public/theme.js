/* Applies the saved/system colour theme before first paint (no flash).
   Loaded in <head>; external file because the CSP forbids inline scripts. */
(function () {
  var t = null;
  try { t = localStorage.getItem('dash.theme'); } catch (e) {}
  if (t !== 'light' && t !== 'dark') {
    t = window.matchMedia && matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  document.documentElement.setAttribute('data-theme', t);
})();
