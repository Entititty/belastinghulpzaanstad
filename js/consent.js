/*
 * Belastinghulp Zaanstad — cookie consent
 * Zelf-gehost, geen externe CMP. Staat in <head> met defer: het houdt de
 * opbouw van de pagina niet op. Niets op de site roept gtag of dataLayer aan
 * voordat de pagina gelezen is, en de balk komt toch pas bij DOMContentLoaded
 * (defer-scripts draaien vlak daarvoor). Zet je dit script ooit zonder defer
 * terug, dan werkt het ook: buildBanner wacht dan zelf op DOMContentLoaded.
 *
 * Gedrag:
 *  - Google Analytics en Microsoft Clarity laden pas na 'Accepteren'. Tot die
 *    keuze gaat er niets naar Google of Microsoft, ook geen meting zonder
 *    cookies.
 *    Tot oktober 2026 laadde Google Analytics op elke pagina vooraf, met
 *    Consent Mode v2 op 'denied'. Dat stuurde toch al meetsignalen zonder
 *    toestemming, en gtag.js is 176 KB: meer dan de hele pagina.
 *  - Na 'Accepteren' alleen analytics_storage aan: de toestemming is voor
 *    statistieken, niet voor advertenties.
 *  - De standaard blijft 'denied', voor het geval gtag.js ooit van elders
 *    komt.
 *  - Keuze wordt onthouden in localStorage; bij een volgende bezoek verschijnt de balk niet meer.
 */
(function () {
  var STORAGE_KEY = 'bhz_consent_v1';
  var CLARITY_ID  = 'w6ziuhbtlm';
  var GA_ID       = 'G-KCQDYVY2M6';

  // --- Consent Mode-standaard: alles dicht tot 'Accepteren' ---
  window.dataLayer = window.dataLayer || [];
  function gtag() { dataLayer.push(arguments); }
  window.gtag = window.gtag || gtag;

  gtag('consent', 'default', {
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied',
    analytics_storage: 'denied',
    functionality_storage: 'granted',
    personalization_storage: 'denied',
    security_storage: 'granted',
    wait_for_update: 500
  });

  function readConsent() {
    try { return localStorage.getItem(STORAGE_KEY); } catch (e) { return null; }
  }
  function writeConsent(v) {
    try { localStorage.setItem(STORAGE_KEY, v); } catch (e) {}
  }

  function loadClarity() {
    if (window.__bhzClarityLoaded) return;
    window.__bhzClarityLoaded = true;
    (function (c, l, a, r, i, t, y) {
      c[a] = c[a] || function () { (c[a].q = c[a].q || []).push(arguments); };
      t = l.createElement(r); t.async = 1; t.src = 'https://www.clarity.ms/tag/' + i;
      y = l.getElementsByTagName(r)[0]; y.parentNode.insertBefore(t, y);
    })(window, document, 'clarity', 'script', CLARITY_ID);
  }

  // Eerst de toestemming, dan pas config: zo telt de eerste paginaweergave
  // met toestemming, en niet als meting zonder cookies.
  function loadGa() {
    if (window.__bhzGaLoaded) return;
    window.__bhzGaLoaded = true;
    gtag('js', new Date());
    gtag('config', GA_ID);
    var t = document.createElement('script');
    t.async = true;
    t.src = 'https://www.googletagmanager.com/gtag/js?id=' + GA_ID;
    document.head.appendChild(t);
  }

  function grantAll() {
    gtag('consent', 'update', { analytics_storage: 'granted' });
    loadGa();
    loadClarity();
  }

  // Bij eerdere toestemming meteen toepassen (zonder balk).
  var stored = readConsent();
  if (stored === 'granted') { grantAll(); }

  // Publieke helper zodat de privacypagina de keuze kan resetten.
  window.bhzResetConsent = function () {
    try { localStorage.removeItem(STORAGE_KEY); } catch (e) {}
    location.reload();
  };

  function injectStyles() {
    if (document.getElementById('bhz-consent-style')) return;
    var css =
      '#bhz-consent{position:fixed;left:var(--r-4);bottom:var(--r-4);z-index:9998;max-width:440px;' +
      'background:#fff;color:var(--clr-deep);border:var(--rand);border-radius:var(--radius);' +
      'box-shadow:var(--schaduw-l);padding:var(--r-5);font-size:var(--fs-s);line-height:1.5;font-family:inherit;}' +
      '#bhz-consent h2{font-size:var(--fs-m);line-height:1.25;margin:0 0 var(--r-2);font-weight:700;}' +
      '#bhz-consent p{margin:0 0 var(--r-4);color:var(--clr-bark);}' +
      '#bhz-consent a{color:var(--clr-teal);text-decoration:underline;}' +
      '#bhz-consent .bhz-btns{display:flex;gap:var(--r-2);flex-wrap:wrap;}' +
      '#bhz-consent button{cursor:pointer;border-radius:var(--radius-pill);font-weight:700;font-size:var(--fs-s);' +
      'padding:0 var(--r-5);min-height:48px;border:2px solid var(--clr-teal);font-family:inherit;}' +
      '#bhz-accept{background:var(--clr-teal);color:#fff;}' +
      '#bhz-accept:hover{background:var(--clr-teal-dark);border-color:var(--clr-teal-dark);}' +
      '#bhz-reject{background:transparent;color:var(--clr-teal);}' +
      '#bhz-reject:hover{background:var(--clr-teal-light);}' +
      /* op een telefoon boven de vaste balk, niet eroverheen */
      '@media(max-width:768px){#bhz-consent{left:var(--r-3);right:var(--r-3);bottom:calc(var(--balk,72px) + var(--r-2));max-width:none;padding:var(--r-3) var(--r-4);}' +
      '#bhz-consent h2{margin-bottom:var(--r-1);}#bhz-consent p{margin-bottom:var(--r-3);}#bhz-consent button{flex:1;padding:0 var(--r-3);}}';
    var s = document.createElement('style');
    s.id = 'bhz-consent-style';
    s.textContent = css;
    document.head.appendChild(s);
  }

  function isEnglish() {
    var l = (document.documentElement.getAttribute('lang') || '').toLowerCase();
    return l.indexOf('en') === 0;
  }

  function buildBanner() {
    if (readConsent()) return; // keuze al gemaakt
    injectStyles();
    var en = isEnglish();
    var wrap = document.createElement('div');
    wrap.id = 'bhz-consent';
    wrap.setAttribute('role', 'dialog');
    wrap.setAttribute('aria-live', 'polite');
    wrap.setAttribute('aria-label', en ? 'Cookie notice' : 'Cookiemelding');
    wrap.innerHTML = en
      ? '<h2>May we use cookies?</h2>' +
        '<p>Only for statistics, with Google Analytics and Microsoft Clarity. ' +
        '<a href="/en/privacy/">Privacy policy</a></p>' +
        '<div class="bhz-btns">' +
        '<button id="bhz-accept" type="button">Accept</button>' +
        '<button id="bhz-reject" type="button">Decline</button>' +
        '</div>'
      : '<h2>Mogen wij cookies plaatsen?</h2>' +
        '<p>Alleen voor statistieken, met Google Analytics en Microsoft Clarity. ' +
        '<a href="/privacy/">Privacybeleid</a></p>' +
        '<div class="bhz-btns">' +
        '<button id="bhz-accept" type="button">Accepteren</button>' +
        '<button id="bhz-reject" type="button">Weigeren</button>' +
        '</div>';
    document.body.appendChild(wrap);

    function close() { if (wrap.parentNode) wrap.parentNode.removeChild(wrap); }
    document.getElementById('bhz-accept').addEventListener('click', function () {
      writeConsent('granted'); grantAll(); close();
    });
    document.getElementById('bhz-reject').addEventListener('click', function () {
      writeConsent('denied'); close();
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', buildBanner);
  } else {
    buildBanner();
  }
})();
