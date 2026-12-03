// Nested frames only see their own layout viewport. Give the workspace the
// outer window's visible height so native tlbx receives real resize/OSK events.
export function trackWorkspaceViewport(workspace) {
  const viewport = window.visualViewport;
  const update = () => {
    const height = Math.max(1, viewport?.height ?? window.innerHeight);
    // With resizes-content, the browser already moves the layout boundary.
    const top = viewport && Math.abs(window.innerHeight - height) > 2
      ? Math.max(0, viewport.offsetTop) : 0;
    workspace.style.setProperty('--link-viewport-height', `${height}px`);
    workspace.style.setProperty('--link-viewport-top', `${top}px`);
  };
  window.addEventListener('resize', update);
  window.addEventListener('pageshow', update);
  viewport?.addEventListener('resize', update);
  viewport?.addEventListener('scroll', update);
  update();
}
