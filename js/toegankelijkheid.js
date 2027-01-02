/* Toegankelijkheid (Taak 9)
   1. Tekstgrootte-schakelaar A / A+ / A++ (onthoudt de keuze in localStorage).
   2. FAQ-knoppen: aria-expanded bijhouden voor schermlezers.
   3. Decoratieve icoon-emoji: aria-hidden zetten.
   4. Brede tabellen: met het toetsenbord opzij te schuiven. */
(function () {
  var KEY = 'bhz-tekstgrootte';
  var root = document.documentElement;
  // Engelse pagina's krijgen Engelse labels; de knoppen en links blijven gelijk.
  /* Jaartallen die op een vaste dag wisselen (scripts/config-sync.js, data/datums.json) */
  [].forEach.call(document.querySelectorAll('[data-straks]'), function (e) {
    var p = e.getAttribute('data-straks').split('|');
    if (Date.now() >= Date.parse(p[0])) e.textContent = p[1];
  });
  var EN = (root.getAttribute('lang') || '').slice(0, 2) === 'en';

  function apply(scale) {
    if (scale === 'l' || scale === 'xl') root.setAttribute('data-fontscale', scale);
    else root.removeAttribute('data-fontscale');
  }

  // Herstel opgeslagen keuze zo vroeg mogelijk
  var saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) {}
  if (saved) apply(saved);

  function markPressed(group, scale) {
    var btns = group.querySelectorAll('button');
    for (var i = 0; i < btns.length; i++) {
      btns[i].setAttribute('aria-pressed', btns[i].getAttribute('data-scale') === scale ? 'true' : 'false');
    }
  }

  /* De CSS hoort bij dit bestand, niet bij elke pagina apart. Stond eerder
     inline in maar 2 van de 93 pagina's; op de rest was de balk onopgemaakt
     en deed de tekstgrootte-schakelaar niets. */
  function injectCss() {
    if (document.getElementById('bhz-a11y-css')) return;
    var regels = [
    'html[data-fontscale="l"]{font-size:20px}',
    'html[data-fontscale="xl"]{font-size:23px}',
    '.ts-switch{position:fixed;right:16px;bottom:88px;z-index:9998;display:flex;align-items:center;gap:var(--r-1);background:#fff;border:var(--rand);border-radius:var(--radius-pill);padding:var(--r-1) var(--r-2);box-shadow:0 4px 16px rgba(44,37,32,0.18)}',
    '.ts-switch-label{font-size:var(--fs-s);color:#6b5e50}',
    '.ts-switch button{min-width:48px;min-height:48px;border:var(--rand);background:#faf8f4;border-radius:var(--radius-s);font-weight:700;color:#2c2520;cursor:pointer;line-height:1}',
    '.ts-switch button[aria-pressed="true"]{background:#15756a;color:#fff;border-color:#15756a}',
    '.bhz-mobilebar{display:none}',
    '@media(max-width:600px){.ts-switch{right:8px;bottom:80px;padding:var(--r-1) var(--r-1);gap:var(--r-1)}.ts-switch-label{display:none}.ts-switch button{min-width:48px;min-height:48px;font-size:var(--fs-s)}}',
    '@media(max-width:768px){',
    '.bhz-mobilebar{display:flex;align-items:stretch;position:fixed;left:0;right:0;bottom:0;z-index:9997;background:#fff;border-top:var(--rand);box-shadow:0 -2px 12px rgba(44,37,32,0.12)}',
    '.bhz-mobilebar a{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:2px;min-height:56px;padding:var(--r-1) var(--r-1);text-decoration:none;color:#2c2520;font-size:var(--fs-s);font-weight:700}',
    '.bhz-mobilebar a.bel{background:#15756a;color:#fff}',
    '.bhz-mobilebar a.wa{background:#188741;color:#fff}',
    '.bhz-mobilebar .of{align-self:center;position:relative;z-index:1;margin:0 -16px;padding:2px var(--r-1);border-radius:var(--radius-pill);background:#fff;color:#2c2520;font-size:var(--fs-s);font-weight:800;line-height:1;box-shadow:0 1px 4px rgba(44,37,32,0.25)}',
    '.bhz-mobilebar .ic{font-size:var(--fs-l)}',
    'body{padding-bottom:56px}',
    '.wa-float,.boa-zweef{display:none !important}',
    /* boven de balk, hoe hoog die ook is: met A++ is hij hoger (--balk: zie ruimteOnderBalk) */
    '.ts-switch{bottom:calc(var(--balk,72px) + var(--r-2))}',
    '}'
    ].join('');
    var st = document.createElement('style');
    st.id = 'bhz-a11y-css';
    st.textContent = regels;
    document.head.appendChild(st);
  }
  function buildSwitcher() {
    if (document.querySelector('.ts-switch')) return;
    // een <aside> met een naam: een eigen gebied, dat een schermlezer kan aanwijzen
    var box = document.createElement('aside');
    box.className = 'ts-switch';
    box.setAttribute('aria-label', EN ? 'Text size' : 'Tekstgrootte aanpassen');
    box.innerHTML =
      '<span class="ts-switch-label" aria-hidden="true">' + (EN ? 'Text' : 'Tekst') + '</span>' +
      '<button type="button" data-scale="normal" aria-label="' + (EN ? 'A, normal text size' : 'A, normale tekstgrootte') + '">A</button>' +
      '<button type="button" data-scale="l" aria-label="' + (EN ? 'A+, larger text' : 'A+, grotere tekst') + '">A+</button>' +
      '<button type="button" data-scale="xl" aria-label="' + (EN ? 'A++, largest text' : 'A++, grootste tekst') + '">A++</button>';
    box.addEventListener('click', function (e) {
      var b = e.target.closest('button');
      if (!b) return;
      var scale = b.getAttribute('data-scale');
      apply(scale);
      try { localStorage.setItem(KEY, scale); } catch (err) {}
      markPressed(box, scale);
      tabellen();
    });
    document.body.appendChild(box);
    markPressed(box, saved || 'normal');
  }

  function wireFaq() {
    var btns = document.querySelectorAll('.faq-question');
    for (var i = 0; i < btns.length; i++) {
      if (!btns[i].hasAttribute('aria-expanded')) btns[i].setAttribute('aria-expanded', 'false');
      var arrow = btns[i].querySelector('.faq-arrow');
      if (arrow) arrow.setAttribute('aria-hidden', 'true');
    }
    document.addEventListener('click', function (e) {
      var b = e.target.closest('.faq-question');
      if (!b) return;
      // Laat de bestaande toggleFaq eerst lopen, lees dan de status.
      setTimeout(function () {
        var item = b.closest('.faq-item');
        b.setAttribute('aria-expanded', item && item.classList.contains('active') ? 'true' : 'false');
      }, 0);
    });
  }

  function hideDecorativeEmoji() {
    var hasEmoji = /[\u{1F000}-\u{1FAFF}\u{2600}-\u{27BF}\u{2B00}-\u{2BFF}\u{2190}-\u{21FF}\u{2B05}-\u{2B07}]/u;
    var hasText = /[0-9A-Za-zÀ-ɏ]/;
    var els = document.querySelectorAll('div, span');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (el.children.length === 0) {
        var t = (el.textContent || '').trim();
        if (t && t.length <= 6 && hasEmoji.test(t) && !hasText.test(t)) el.setAttribute('aria-hidden', 'true');
      }
    }
  }

  /* Dezelfde twee knoppen als op de pagina: "Bel of app" (links bellen, rechts
     WhatsApp, elk één tik) en "Bel mij terug". Heeft de pagina zelf een
     terugbelformulier, dan gaat die knop daarheen. */
  /* De balk is hoger dan de 56px die de CSS onderaan vrijhoudt (icoon plus
   * tekst; met grotere letters nog hoger). Meet hem en houd precies die
   * ruimte vrij, anders valt de onderkant van elke pagina erachter.
   * De letterknop en de cookiemelding staan erboven en gebruiken --balk. */
  function ruimteOnderBalk(bar) {
    function zet() {
      var h = getComputedStyle(bar).display === 'none' ? 0 : Math.ceil(bar.getBoundingClientRect().height);
      document.body.style.paddingBottom = h ? h + 'px' : '';
      if (h) root.style.setProperty('--balk', h + 'px');
      else root.style.removeProperty('--balk');
    }
    zet();
    window.addEventListener('resize', zet);
    if (window.ResizeObserver) new ResizeObserver(zet).observe(bar);
  }

  function buildMobileBar() {
    var bestaand = document.querySelector('.bhz-mobilebar');
    if (bestaand) { ruimteOnderBalk(bestaand); return; }
    var bar = document.createElement('nav');
    bar.className = 'bhz-mobilebar';
    bar.setAttribute('aria-label', EN ? 'Quick contact' : 'Snel contact');
    var terug = document.getElementById('terugbellen') ? '#terugbellen' : '/contact/#terugbellen';
    bar.innerHTML =
      '<a class="bel" href="tel:+31619711848" rel="nofollow"><i class="ic ic--tel" aria-hidden="true"></i>' + (EN ? 'Call' : 'Bel') + '</a>' +
      '<span class="of" aria-hidden="true">' + (EN ? 'or' : 'of') + '</span>' +
      '<a class="wa" href="https://wa.me/31619711848' + (EN ? '?text=Hi!%20I%20have%20a%20question.' : '') + '" rel="nofollow" aria-label="' + (EN ? 'WhatsApp' : 'App via WhatsApp') + '"><i class="ic ic--app" aria-hidden="true"></i>' + (EN ? 'WhatsApp' : 'App') + '</a>' +
      '<a href="' + terug + '"><i class="ic ic--dag" aria-hidden="true"></i>' + (EN ? 'Call me back' : 'Bel mij terug') + '</a>';
    document.body.appendChild(bar);
    ruimteOnderBalk(bar);
  }

  /* Brede tabellen schuiven op een smal scherm opzij (.tabel-scroll). Past
     een tabel niet, dan krijgt het kader een tabstop en een naam: zo komt
     iemand er met het toetsenbord in (pijltjes) en hoort een schermlezer wat
     het is. Past hij wel, dan geen overbodige tabstop. Opnieuw bij een
     andere schermbreedte en een andere tekstgrootte. */
  function tabellen() {
    var els = document.querySelectorAll('.tabel-scroll');
    for (var i = 0; i < els.length; i++) {
      var el = els[i];
      if (el.scrollWidth > el.clientWidth + 1) {
        // met de titel van de tabel erbij, anders hebben twee tabellen op één pagina dezelfde naam
        var t = el.querySelector('table[aria-labelledby]');
        var kop = t && document.getElementById(t.getAttribute('aria-labelledby'));
        el.setAttribute('tabindex', '0');
        el.setAttribute('role', 'region');
        el.setAttribute('aria-label', (kop ? kop.textContent.trim() + '. ' : '') + (EN ? 'Table, scroll sideways' : 'Tabel, schuif opzij'));
      } else if (el.hasAttribute('tabindex')) {
        el.removeAttribute('tabindex');
        el.removeAttribute('role');
        el.removeAttribute('aria-label');
      }
    }
  }

  function init() {
    injectCss();
    buildSwitcher();
    buildMobileBar();
    wireFaq();
    try { hideDecorativeEmoji(); } catch (e) {}
    tabellen();
    // Opnieuw kijken zodra het kader of de tabel van maat verandert: bij een
    // andere schermbreedte, en als de lettertypen binnenkomen (vaak pas na
    // dit moment, en ze kunnen een tabel breder maken).
    if (window.ResizeObserver) {
      var ro = new ResizeObserver(tabellen);
      var ks = document.querySelectorAll('.tabel-scroll');
      for (var i = 0; i < ks.length; i++) {
        ro.observe(ks[i]);
        if (ks[i].firstElementChild) ro.observe(ks[i].firstElementChild);
      }
    } else {
      window.addEventListener('resize', tabellen);
      window.addEventListener('load', tabellen);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
