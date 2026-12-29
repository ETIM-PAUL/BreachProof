// Hash-routed tabs: #home, #bounties, #post, #track, #hunters.
const views = Array.from(document.querySelectorAll<HTMLElement>(".view"));
const tabs = Array.from(document.querySelectorAll<HTMLAnchorElement>("#tabs [data-tab]"));
const names = views.map((v) => v.dataset.view!);

function current(): string {
  const h = location.hash.replace("#", "");
  if (names.includes(h)) return h;
  if (new URLSearchParams(location.search).get("tx")) return "track";
  return "home";
}

function show() {
  const name = current();
  for (const v of views) v.hidden = v.dataset.view !== name;
  for (const t of tabs) {
    const on = t.dataset.tab === name;
    t.setAttribute("aria-selected", String(on));
    if (on) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
  }
  document.title = (name === "home" ? "Breachproof: prove the break, get paid, then disclose" : `${tabs.find((t) => t.dataset.tab === name)?.textContent} · Breachproof`);
  window.scrollTo(0, 0);
}

window.addEventListener("hashchange", show);
show();
