// Minimal hash router: #/ , #/sample/<sha256> , #/settings
function parse() {
  const h = location.hash.replace(/^#/, '') || '/';
  const parts = h.split('/').filter(Boolean);
  return { path: h, parts };
}

export const route = $state(parse());

window.addEventListener('hashchange', () => Object.assign(route, parse()));

export function go(path) {
  location.hash = path;
}
