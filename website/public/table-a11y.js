function updateScrollableTables() {
  for (const table of document.querySelectorAll('.sl-markdown-content table')) {
    if (table.scrollWidth > table.clientWidth + 1) {
      table.setAttribute('tabindex', '0');
      table.setAttribute('role', 'region');
      if (!table.hasAttribute('aria-label')) {
        table.setAttribute('aria-label', 'Scrollable data table');
      }
    } else {
      table.removeAttribute('tabindex');
      table.removeAttribute('role');
      table.removeAttribute('aria-label');
    }
  }
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', updateScrollableTables);
} else {
  updateScrollableTables();
}
window.addEventListener('resize', updateScrollableTables);
