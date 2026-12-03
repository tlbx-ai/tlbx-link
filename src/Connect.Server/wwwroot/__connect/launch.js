// Runs in the head before the first paint, independently of modules/storage.
if (location.pathname !== '/' && location.pathname.toLowerCase() !== '/index.html')
  document.documentElement.classList.add('link-opening');
