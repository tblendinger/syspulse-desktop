/*
 * Tema claro/oscuro. Script clásico cargado en <head> antes de los módulos:
 * aplica data-theme en <html> lo antes posible para evitar parpadeos y maneja
 * el botón del header cuando el DOM está listo. La preferencia se guarda en
 * localStorage con la clave 'syspulse-theme'.
 */
(function installSyspulseTheme() {
  'use strict';

  const STORAGE_KEY = 'syspulse-theme';
  const root = document.documentElement;
  const media = typeof window.matchMedia === 'function'
    ? window.matchMedia('(prefers-color-scheme: light)')
    : null;

  function readStoredTheme() {
    try {
      const value = window.localStorage.getItem(STORAGE_KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch {
      return null;
    }
  }

  function preferredTheme() {
    return media && media.matches ? 'light' : 'dark';
  }

  function currentTheme() {
    return root.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  }

  function updateButton(theme) {
    const button = document.getElementById('theme-toggle');
    if (!button) return;
    const next = theme === 'light' ? 'oscuro' : 'claro';
    button.textContent = theme === 'light' ? 'Oscuro' : 'Claro';
    button.setAttribute('aria-label', `Cambiar a tema ${next}`);
    button.title = `Cambiar a tema ${next}`;
  }

  function applyTheme(theme, persist) {
    const next = theme === 'light' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    if (persist) {
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // Almacenamiento no disponible: el tema sigue activo en esta sesión.
      }
    }
    updateButton(next);
  }

  function init() {
    applyTheme(readStoredTheme() || preferredTheme(), false);
    const button = document.getElementById('theme-toggle');
    if (button) {
      button.addEventListener('click', () => {
        applyTheme(currentTheme() === 'light' ? 'dark' : 'light', true);
      });
    }
    if (media) {
      const onSystemChange = (event) => {
        if (!readStoredTheme()) applyTheme(event.matches ? 'light' : 'dark', false);
      };
      if (typeof media.addEventListener === 'function') {
        media.addEventListener('change', onSystemChange);
      } else if (typeof media.addListener === 'function') {
        media.addListener(onSystemChange);
      }
    }
  }

  applyTheme(readStoredTheme() || preferredTheme(), false);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
