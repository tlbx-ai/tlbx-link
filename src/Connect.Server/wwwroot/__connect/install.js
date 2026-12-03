const button = document.querySelector('#install');
const help = document.querySelector('#install-help');
const mode = matchMedia('(display-mode: standalone), (display-mode: minimal-ui)');
let prompt, installed = false;
function update() { button.hidden = installed || mode.matches || navigator.standalone === true; }
function instructions() {
  const agent = navigator.userAgent;
  if (/iPhone|iPad|iPod/.test(agent) || (/Macintosh/.test(agent) && navigator.maxTouchPoints > 1)) return 'Öffne das Teilen-Menü und wähle „Zum Home-Bildschirm“. Je nach Browser findest du das Teilen-Menü in der Adressleiste oder im Browser-Menü.';
  if (/Edg\//.test(agent)) return 'Öffne in Edge das Menü ⋯ → Weitere Tools → Apps → Diese Website als App installieren. Je nach Edge-Version findest du „Apps“ direkt im Menü. Du kannst auch das App-Symbol in der Adressleiste verwenden.';
  if (/Chrome\//.test(agent)) return 'Öffne in Chrome das Menü ⋮ → Streamen, speichern und teilen → Seite als App installieren. Alternativ nutze das Installationssymbol in der Adressleiste.';
  if (/Safari\//.test(agent)) return 'Öffne in Safari „Ablage“ → „Zum Dock hinzufügen“.';
  return 'Öffne das Browser-Menü und suche nach „App installieren“ oder „Zum Startbildschirm hinzufügen“.';
}
function showHelp() {
  document.querySelector('#install-instructions').textContent = instructions();
  if (!help.open) help.showModal();
}
addEventListener('beforeinstallprompt', event => { event.preventDefault(); prompt = event; update(); });
addEventListener('appinstalled', () => { installed = true; prompt = null; update(); if (help.open) help.close(); });
mode.addEventListener('change', update);
button.addEventListener('click', async () => {
  const available = prompt; prompt = null;
  if (!available) { showHelp(); return; }
  try {
    await available.prompt();
    if ((await available.userChoice).outcome === 'accepted') installed = true;
    update();
  } catch { showHelp(); }
});
document.querySelector('#install-help-close').addEventListener('click', () => help.close());
update();
