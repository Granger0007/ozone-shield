/* OZONE Shield: "Who really owns this link?"
   Takes a web address (or a message with one in it), shows who really owns
   it, and points out the tricks scam links use. Everything happens in this
   page: the link is never opened, fetched or sent anywhere. Every value is
   written with textContent, and the link is never made clickable. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var input = $('lcInput'), out = $('lcResult');
  if (!input || !out) return;

  /* Endings where the owner is one level further in (a short public-suffix list). */
  var SUFFIXES = ['co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'nhs.uk', 'police.uk', 'ltd.uk', 'plc.uk', 'me.uk', 'net.uk', 'sch.uk', 'mod.uk',
    'com.au', 'net.au', 'org.au', 'gov.au', 'co.nz', 'co.in', 'co.jp', 'com.br', 'com.cn', 'com.mx', 'co.za', 'com.sg', 'com.tr', 'com.hk', 'co.kr', 'com.my', 'com.ng', 'com.pk'];
  /* Hosting services where anyone can make a site: the owner is the customer's part, not the service. */
  var PLATFORMS = ['github.io', 'workers.dev', 'pages.dev', 'netlify.app', 'vercel.app', 'herokuapp.com', 'blogspot.com', 'web.app', 'firebaseapp.com',
    'azurewebsites.net', 'cloudfront.net', 'wixsite.com', 'weebly.com', 'glitch.me', 'ngrok-free.app', 'ngrok.io', 'onrender.com', 'r2.dev',
    'webflow.io', 'framer.app', 'godaddysites.com', 'notion.site', 'translate.goog', 'blob.core.windows.net', 'sharepoint.com', 'myshopify.com', 'square.site'];
  /* Addresses where the page itself is made by any user. */
  var SHARED_HOSTS = { 'sites.google.com': 'Google Sites', 'docs.google.com': 'Google Docs and Forms', 'forms.gle': 'Google Forms', 'forms.office.com': 'Microsoft Forms', 'storage.googleapis.com': 'Google Cloud Storage', 's3.amazonaws.com': 'Amazon S3', 'linktr.ee': 'Linktree', 'ipfs.io': 'IPFS' };
  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'ow.ly', 'is.gd', 'cutt.ly', 'rebrand.ly', 'shorturl.at', 'tiny.cc', 'buff.ly', 'goo.gl', 'rb.gy', 't.ly', 'v.gd', 's.id', 'shorturl.gg', 'lnkd.in', 'qrco.de'];
  /* Cheap endings that turn up often in scam links. A hint, never proof. */
  var RISKY_TLDS = ['top', 'xyz', 'click', 'shop', 'live', 'icu', 'buzz', 'cfd', 'sbs', 'rest', 'lol', 'zip', 'mov', 'cyou', 'bond', 'qpon', 'support', 'help'];
  /* Names scams like to borrow, and the organisations' own addresses. */
  var BRANDS = {
    royalmail: ['Royal Mail', 'royalmail.com'], evri: ['Evri', 'evri.com'], parcelforce: ['Parcelforce', 'parcelforce.com'], dpd: ['DPD', 'dpd.co.uk'],
    hmrc: ['HMRC', 'gov.uk'], dvla: ['DVLA', 'gov.uk'], nhs: ['the NHS', 'nhs.uk'], tvlicensing: ['TV Licensing', 'tvlicensing.co.uk'],
    paypal: ['PayPal', 'paypal.com'], amazon: ['Amazon', 'amazon.co.uk'], apple: ['Apple', 'apple.com'], icloud: ['Apple', 'icloud.com'],
    microsoft: ['Microsoft', 'microsoft.com'], netflix: ['Netflix', 'netflix.com'], whatsapp: ['WhatsApp', 'whatsapp.com'],
    barclays: ['Barclays', 'barclays.co.uk'], hsbc: ['HSBC', 'hsbc.co.uk'], lloyds: ['Lloyds Bank', 'lloydsbank.com'], natwest: ['NatWest', 'natwest.com'],
    santander: ['Santander', 'santander.co.uk'], nationwide: ['Nationwide', 'nationwide.co.uk'], halifax: ['Halifax', 'halifax.co.uk'],
    monzo: ['Monzo', 'monzo.com'], revolut: ['Revolut', 'revolut.com'], ebay: ['eBay', 'ebay.co.uk'], ringgo: ['RingGo', 'myringgo.co.uk'],
    postoffice: ['the Post Office', 'postoffice.co.uk'], britishgas: ['British Gas', 'britishgas.co.uk'], vodafone: ['Vodafone', 'vodafone.co.uk'],
    coinbase: ['Coinbase', 'coinbase.com'], instagram: ['Instagram', 'instagram.com'], facebook: ['Facebook', 'facebook.com']
  };
  // where each brand may legitimately live (any of these, or a sub-address of them)
  var BRAND_HOMES = {
    royalmail: ['royalmail.com', 'royalmailgroup.com'], dpd: ['dpd.co.uk', 'dpd.com', 'dpdlocal.co.uk'], hmrc: ['gov.uk'], dvla: ['gov.uk'], nhs: ['nhs.uk'],
    paypal: ['paypal.com', 'paypal.me'], amazon: ['amazon.co.uk', 'amazon.com'], apple: ['apple.com', 'icloud.com'], icloud: ['icloud.com', 'apple.com'],
    microsoft: ['microsoft.com', 'live.com', 'office.com', 'microsoftonline.com', 'outlook.com'], barclays: ['barclays.co.uk', 'barclays.com'],
    hsbc: ['hsbc.co.uk', 'hsbc.com'], lloyds: ['lloydsbank.com', 'lloydsbank.co.uk'], ebay: ['ebay.co.uk', 'ebay.com'], ringgo: ['myringgo.co.uk', 'ringgo.co.uk']
  };

  function el(tag, cls, txt) { var n = document.createElement(tag); if (cls) n.className = cls; if (txt != null) n.textContent = txt; return n; }
  function endsWith(host, d) { return host === d || host.slice(-(d.length + 1)) === '.' + d; }

  function findUrl(text) {
    var m = /(?:https?:\/\/|www\.)[^\s<>"'“”‘’]+|[a-z0-9][a-z0-9.-]*\.[a-z]{2,24}(?:[\/?#][^\s<>"'“”‘’]*)?/i.exec(text);
    if (!m) return null;
    return m[0].replace(/[.,;:!?)\]]+$/, '');
  }

  function ownerOf(host) {
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(':') !== -1) return { owner: host, ip: true };
    var labels = host.split('.');
    for (var i = 0; i < PLATFORMS.length; i++) {
      var p = PLATFORMS[i];
      if (endsWith(host, p) && host !== p) {
        var n = p.split('.').length;
        return { owner: labels.slice(-(n + 1)).join('.'), platform: p };
      }
    }
    var take = 2;
    for (var j = 0; j < SUFFIXES.length; j++) if (endsWith(host, SUFFIXES[j]) && labels.length > 2) { take = 3; break; }
    return { owner: labels.slice(-take).join('.') };
  }

  // 0→o, 1→l, 3→e, 5→s, rn→m, vv→w: the swaps look-alike names use
  function unLook(s) { return s.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's').replace(/[-_]/g, ''); }

  function inspect(raw) {
    var text = String(raw || '').trim().slice(0, 2000);
    if (!text) return null;
    var found = findUrl(text);
    if (!found) return { error: "We couldn't find a web address in that. Paste the link itself, for example www.example.co.uk/page." };
    var scheme = /^[a-z][a-z0-9+.-]*:/i.exec(found);
    if (scheme && !/^https?:$/i.test(scheme[0])) return { error: 'That isn\'t a web link (it starts with "' + scheme[0] + '"). Don\'t open it.' };
    var u;
    try { u = new URL(/^https?:\/\//i.test(found) ? found : 'https://' + found); } catch (e) { return { error: "That doesn't look like a complete web address." }; }
    var host = u.hostname.toLowerCase().replace(/\.$/, '');
    var o = ownerOf(host);
    var flags = [];
    var add = function (level, title, why) { flags.push({ level: level, title: title, why: why }); };

    if (u.username || u.password || /^[^\/]*@/.test(found.replace(/^https?:\/\//i, ''))) {
      add('red', 'It uses the @ trick', 'Everything before the @ is ignored. This link really goes to ' + o.owner + '.');
    }
    if (o.ip) add('red', 'No name, just numbers', 'Real organisations use a name, not a raw internet address like ' + host + '.');
    if (host.indexOf('xn--') !== -1) add('red', 'Letters from another alphabet', 'Some letters only look like ours. Your browser shows the real address as ' + host + '.');
    if (u.protocol === 'http:') add('amber', 'Not encrypted', 'It starts with http, not https. A padlock doesn\'t make a site honest, but a missing one on a payment or login page is a bad sign.');
    if (u.port) add('amber', 'An unusual port', 'The ":' + u.port + '" in the address is rare on real sites.');
    if (SHORTENERS.indexOf(host) !== -1) add('amber', 'A short link hides where it goes', 'Short links are fine from people you trust, but scammers use them to hide the real address. Don\'t open it from a message you weren\'t expecting.');
    if (SHARED_HOSTS[host]) add('amber', 'Anyone can make a page here', 'This is ' + SHARED_HOSTS[host] + ': the address belongs to a big company, but the page was made by one of its users.');
    if (o.platform) add('amber', 'A free hosting address', 'Anyone can make a site on ' + o.platform + '. The owner is whoever made ' + o.owner + ', not the hosting company.');
    var tld = host.split('.').pop();
    if (!o.ip && RISKY_TLDS.indexOf(tld) !== -1) add('amber', 'An ending often used in scams', '".' + tld + '" addresses are cheap and turn up often in scam links. It doesn\'t prove anything on its own.');
    var ownerLabel = o.owner.split('.')[0];
    if (!o.ip && ownerLabel.indexOf('xn--') !== 0 && (ownerLabel.match(/-/g) || []).length >= 2) add('amber', 'A long, hyphenated name', 'Names like ' + o.owner + ' are typical of sites set up quickly for a scam.');
    var subs = o.ip ? 0 : host.split('.').length - o.owner.split('.').length;
    if (subs >= 3) add('amber', 'Lots of parts before the real name', 'Long chains of words before the owner are there to push the real name out of view on a phone screen.');

    // Borrowed names. In the owner's name or the words before it, that's a
    // red flag. After the first single slash, only next to words that ask
    // you to log in or pay, so a news story about Apple isn't flagged.
    var subPart = host.slice(0, Math.max(0, host.length - o.owner.length)).toLowerCase();
    var pathPart = (u.pathname + ' ' + u.search).toLowerCase();
    var asks = /log-?in|sign-?in|verify|account|secure|pay|update|redeliver|refund|track|billing|confirm|unlock|reward|claim/.test(pathPart + ' ' + subPart);
    var ownerTokens = ownerLabel.split(/[-0-9]+/).filter(Boolean);
    var ownerFlat = unLook(ownerLabel);
    Object.keys(BRANDS).forEach(function (k) {
      var b = BRANDS[k], homes = BRAND_HOMES[k] || [b[1]];
      if (homes.some(function (h) { return endsWith(host, h); })) return;
      var inOwner = ownerTokens.some(function (w) { return w.indexOf(k) === 0; });
      var lookAlike = !inOwner && ownerFlat.indexOf(k) === 0 || (!inOwner && ownerFlat.indexOf(k) > 0 && ownerLabel.indexOf(k) === -1);
      if (lookAlike) add('red', 'A look-alike of ' + b[0], 'The name is spelt to look like "' + k + '" at a glance. ' + b[0] + '\'s own site is ' + b[1] + '.');
      else if (inOwner) add('red', 'Uses the name ' + b[0] + ', but isn\'t theirs', 'Anyone can register a name with "' + k + '" in it. ' + b[0] + '\'s own site is ' + b[1] + '.');
      else if (subPart.indexOf(k) !== -1 || (asks && pathPart.indexOf(k) !== -1)) add('red', 'Mentions ' + b[0] + ', but belongs to someone else', 'The words before the real name, or after the first single slash, can say anything. ' + b[0] + '\'s own site is ' + b[1] + '.');
    });
    if (!endsWith(host, 'gov.uk') && /gov[.-]?uk/.test(subPart + ' ' + pathPart + ' ' + ownerLabel)) add('red', 'Pretends to be GOV.UK', 'Real UK government sites end in .gov.uk. This one belongs to ' + o.owner + '.');

    var notes = [];
    if (endsWith(host, 'gov.uk')) notes.push('Addresses ending in .gov.uk can only be used by UK government organisations.');
    if (endsWith(host, 'nhs.uk')) notes.push('Addresses ending in .nhs.uk are for NHS organisations.');
    if (endsWith(host, 'police.uk')) notes.push('Addresses ending in .police.uk are for UK police forces.');
    return { url: u, shown: found, host: host, owner: o.owner, flags: flags, notes: notes };
  }

  function render(r) {
    out.textContent = '';
    if (!r) { out.hidden = true; return; }
    out.hidden = false;
    if (r.error) { out.appendChild(el('p', 'lc-error', r.error)); return; }
    var reds = r.flags.filter(function (f) { return f.level === 'red'; }).length;
    var ambers = r.flags.length - reds;
    var head = el('div', 'lc-owner');
    head.appendChild(el('p', 'lc-owner-label', 'Who really owns it'));
    head.appendChild(el('p', 'lc-owner-name', r.owner));
    // the address, with the owner's part picked out
    var addr = el('p', 'lc-addr');
    var full = r.url.protocol + '//' + (r.url.username ? r.url.username + '@' : '') + r.host + (r.url.port ? ':' + r.url.port : '') + r.url.pathname + r.url.search;
    if (full.length > 160) full = full.slice(0, 157) + '…';
    var at = full.indexOf(r.owner, full.indexOf('//') + 2 + (r.url.username ? r.url.username.length + 1 : 0));
    if (at >= 0) {
      addr.appendChild(el('span', 'lc-dim', full.slice(0, at)));
      addr.appendChild(el('mark', 'lc-mark', r.owner));
      addr.appendChild(el('span', 'lc-dim', full.slice(at + r.owner.length)));
    } else addr.textContent = full;
    head.appendChild(addr);
    out.appendChild(head);

    var sum = el('p', 'lc-sum ' + (reds ? 'is-red' : ambers ? 'is-amber' : 'is-clear'));
    sum.textContent = reds ? reds + (reds === 1 ? ' red flag' : ' red flags') + (ambers ? ' and ' + ambers + ' warning sign' + (ambers === 1 ? '' : 's') : '') + '. Don\'t open it.'
      : ambers ? ambers + ' warning sign' + (ambers === 1 ? '' : 's') + '. Only open it if you were expecting it.'
      : 'No common tricks found. That doesn\'t make it safe: ask yourself whether you expected a link from ' + r.owner + '.';
    out.appendChild(sum);
    if (r.flags.length) {
      var ul = el('ul', 'lc-flags');
      r.flags.forEach(function (f) {
        var li = el('li', 'lc-flag is-' + f.level);
        li.appendChild(el('b', null, f.title));
        li.appendChild(el('span', null, f.why));
        ul.appendChild(li);
      });
      out.appendChild(ul);
    }
    r.notes.forEach(function (n) { out.appendChild(el('p', 'lc-note', n)); });
    out.appendChild(el('p', 'lc-small', 'Checked in your browser. We didn\'t open the link, and nothing was sent anywhere.'));
  }

  var t = null;
  function run() { clearTimeout(t); render(inspect(input.value)); }
  input.addEventListener('input', function () { clearTimeout(t); t = setTimeout(run, 250); });
  input.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); run(); } });
  var btn = $('lcBtn'); if (btn) btn.addEventListener('click', run);
  Array.prototype.forEach.call(document.querySelectorAll('.lc-ex'), function (b) {
    b.addEventListener('click', function () { input.value = b.getAttribute('data-url'); run(); input.focus(); });
  });

  window.OzoneLinkCheck = { inspect: inspect }; // for tests
})();
