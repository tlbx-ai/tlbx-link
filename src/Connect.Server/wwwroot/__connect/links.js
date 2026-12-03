const reserved = new Set(['api', 'ws', 'remote', 'p', '__connect', 'index.html', 'workspace.html']);
export function linkSlug(value) {
  const slug = String(value || '').normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
  return slug && slug.length <= 100 && !reserved.has(slug) ? slug : null;
}
export function requestedLink(pathname) {
  if (pathname === '/' || pathname.toLowerCase() === '/index.html') return null;
  try {
    const value = decodeURIComponent(pathname.replace(/^\/|\/$/g, '')).toLowerCase();
    return /^[a-z0-9_-]{1,100}$/.test(value) && !reserved.has(value) ? value : '';
  } catch { return ''; }
}
export function deviceLink(entry, entries, statuses) {
  const status = statuses.get(entry.deviceId);
  const configured = status && Object.hasOwn(status, 'linkSlug') ? status.linkSlug : entry.linkSlug;
  if (configured && linkSlug(configured) === configured) return configured;
  const name = linkSlug(entry.name);
  // Ambiguous names never silently select a different computer.
  return name && entries.filter(other => linkSlug(other.name) === name || (statuses.get(other.deviceId)?.linkSlug ?? other.linkSlug) === name).length === 1
    ? name : `device-${entry.deviceId}`;
}
export function resolveLink(slug, entries, statuses) {
  const matches = entries.filter(entry => deviceLink(entry, entries, statuses) === slug || `device-${entry.deviceId}`.toLowerCase() === slug);
  return matches.length === 1 ? matches[0] : null;
}
