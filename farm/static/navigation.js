(() => {
  if (typeof bindNav === 'function') return;

  const buttons = [...document.querySelectorAll('.sidebar .nav-item[data-view]')];
  const views = document.querySelectorAll('main .view');

  document.addEventListener('click', event => {
    const link = event.target.closest('.sidebar .nav-item[data-view], [data-goto]');
    if (!link) return;

    const name = link.dataset.view || link.dataset.goto;
    const current = buttons.find(button => button.dataset.view === name);
    const panel = document.getElementById('view-' + name);
    if (!current || !panel) return;

    for (const button of buttons) {
      button.classList.toggle('active', button === current);
      if (button === current) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    for (const view of views) view.classList.toggle('active', view === panel);
    document.getElementById('topTitle').textContent = [...current.childNodes]
      .filter(node => node.nodeType === Node.TEXT_NODE)
      .map(node => node.textContent).join('').trim();
    window.scrollTo({ top: 0 });
  });
})();
