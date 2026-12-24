const tabs = [...document.querySelectorAll('[role="tab"]')];
const panels = [...document.querySelectorAll('[role="tabpanel"]')];

function activate(name) {
  for (const tab of tabs) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
    tab.tabIndex = active ? 0 : -1;
  }
  for (const panel of panels) {
    panel.classList.toggle('hidden', panel.id !== `panel-${name}`);
  }
  if (window.location.hash !== `#${name}`) {
    history.replaceState(null, '', `#${name}`);
  }
}

for (const tab of tabs) {
  tab.addEventListener('click', () => activate(tab.dataset.tab));
}

const initial = window.location.hash.replace('#', '');
activate(tabs.some((tab) => tab.dataset.tab === initial) ? initial : 'monitor');
