// TekNews Zero-CDN Micro-HTMX Runtime (~1.8 KB raw, <900 B Brotli-11)
// Supports hx-get, hx-post, hx-target, hx-swap (innerHTML|outerHTML|beforeend),
// hx-trigger (click|submit|keyup), automatic CSRF header, & collapsible threads.
(function () {
  function csrfToken() {
    var m = document.querySelector('meta[name="csrf-token"]');
    return m ? m.getAttribute('content') || '' : '';
  }

  async function fire(el, ev) {
    var method = el.hasAttribute('hx-post') ? 'POST' : 'GET';
    var url = el.getAttribute('hx-post') || el.getAttribute('hx-get');
    if (!url) return;
    if (ev) ev.preventDefault();

    var headers = { 'HX-Request': 'true' };
    var tok = csrfToken();
    if (tok) headers['X-CSRF-Token'] = tok;

    var opts = { method: method, headers: headers, credentials: 'same-origin' };
    if (method === 'POST') {
      var form = el.tagName === 'FORM' ? el : el.closest('form');
      if (form) {
        var fd = new URLSearchParams(new FormData(form));
        if (tok && !fd.has('_csrf')) fd.set('_csrf', tok);
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        opts.body = fd.toString();
      } else {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        opts.body = '_csrf=' + encodeURIComponent(tok);
      }
    } else if (el.tagName === 'INPUT' && el.name) {
      var sep = url.indexOf('?') >= 0 ? '&' : '?';
      url = url + sep + encodeURIComponent(el.name) + '=' + encodeURIComponent(el.value);
    }

    var res = await fetch(url, opts);
    if (res.status === 401) {
      window.location.href = '/login';
      return;
    }
    var html = await res.text();
    var targetSel = el.getAttribute('hx-target');
    var target = targetSel ? document.querySelector(targetSel) : el;
    if (!target) return;

    var swap = el.getAttribute('hx-swap') || 'innerHTML';
    if (swap === 'outerHTML') {
      target.outerHTML = html;
    } else if (swap === 'beforeend') {
      target.insertAdjacentHTML('beforeend', html);
    } else if (swap === 'afterbegin') {
      target.insertAdjacentHTML('afterbegin', html);
    } else {
      target.innerHTML = html;
    }

    if (el.tagName === 'FORM' && res.ok) {
      el.reset();
    }
  }

  document.addEventListener('click', function (e) {
    var tog = e.target.closest('[data-toggle-comment]');
    if (tog) {
      e.preventDefault();
      var node = tog.closest('.comment-node');
      if (node) {
        node.classList.toggle('collapsed');
        tog.textContent = node.classList.contains('collapsed') ? '[+]' : '[\u2013]';
      }
      return;
    }
    var rep = e.target.closest('[data-reply-to]');
    if (rep) {
      e.preventDefault();
      var slot = rep.closest('.comment-node').querySelector('.reply-slot');
      if (slot) slot.hidden = !slot.hidden;
      return;
    }
    var el = e.target.closest('[hx-get],[hx-post]');
    if (!el || el.tagName === 'FORM' || el.tagName === 'INPUT') return;
    fire(el, e);
  });

  document.addEventListener('submit', function (e) {
    var form = e.target.closest('form[hx-post],form[hx-get]');
    if (!form) return;
    fire(form, e);
  });

  var timers = new WeakMap();
  document.addEventListener('input', function (e) {
    var inp = e.target.closest('input[hx-get]');
    if (!inp) return;
    clearTimeout(timers.get(inp));
    timers.set(
      inp,
      setTimeout(function () {
        fire(inp, null);
      }, 140),
    );
  });
})();
