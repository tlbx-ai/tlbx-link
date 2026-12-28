// Per-tab local timings only; never include device IDs, keys or request URLs.
const prefix = 'tlbx-link:';
export function connectionTiming(phase) {
  if (phase === 'selection') {
    for (const type of ['mark', 'measure']) for (const entry of performance.getEntriesByType(type)) {
      if (entry.name.startsWith(prefix)) performance[type === 'mark' ? 'clearMarks' : 'clearMeasures'](entry.name);
    }
  } else if (!performance.getEntriesByName(prefix + 'selection', 'mark').length) return;
  if (performance.getEntriesByName(prefix + phase, 'mark').length) return;
  performance.mark(prefix + phase);
  if (phase === 'workspace-loaded') {
    performance.measure(prefix + 'startup', prefix + 'selection', prefix + phase);
    const marks = performance.getEntriesByType('mark').filter(entry => entry.name.startsWith(prefix));
    const start = marks[0].startTime;
    console.info('[tlbx Link] Connection timings (ms)', JSON.stringify(Object.fromEntries(marks.map(entry => [entry.name.slice(prefix.length), Math.round(entry.startTime - start)]))));
  }
}
