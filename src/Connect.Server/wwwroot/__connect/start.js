// Keep startup recovery independent of the application's module graph.
(() => {
  const panel = document.querySelector('#startup');
  const reload = document.querySelector('#startup-reload');
  reload.addEventListener('click', () => location.reload());
  function failed() {
    document.documentElement.classList.remove('link-opening');
    document.querySelector('#portal').hidden = false;
    document.querySelector('#workspace').hidden = true;
    panel.hidden = false;
    document.querySelector('#startup-title').textContent = 'Link konnte nicht geladen werden';
    document.querySelector('#startup-message').textContent = 'Bitte lade die Seite erneut. Deine gespeicherten Zugänge bleiben in diesem Browser erhalten.';
    reload.hidden = false;
  }
  const timer = setTimeout(failed, 15000);
  import('./app.js?v=43').then(app => app.ready).then(() => {
    clearTimeout(timer); panel.hidden = true;
  }).catch(() => { clearTimeout(timer); failed(); });
})();
