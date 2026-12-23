// The password page, online only (see publish.js). Every other file of the site is in f/, scrambled with AES. The password makes
// the key, and the key makes the names of the files. The key, not the password, is remembered in this browser.
var LOCK = (function () {
  var SALT = '55735419e60e47836c6cc3570d441de2', ROUNDS = 600000, KEEP = 'key ' + SALT;
  var root = document.currentScript.src.replace(/lock\.js.*$/, ''), here = location.href.split(/[?#]/)[0].slice(root.length) || 'index.html';
  var aes, mac, urls = {}, line = Promise.resolve();
  var TYPES = { js: 'text/javascript', svg: 'image/svg+xml', woff: 'font/woff', mp3: 'audio/mpeg', txt: 'text/plain;charset=utf-8', html: 'text/html' };
  function bytes(s) { return new TextEncoder().encode(s); }
  function hex(b) { return [].map.call(new Uint8Array(b), function (x) { return (x < 16 ? '0' : '') + x.toString(16); }).join(''); }
  function unhex(s) { return new Uint8Array(s.match(/../g).map(function (x) { return parseInt(x, 16); })); }
  function use(bits) {   // 64 bytes: half for the files, half for their names
    return Promise.all([crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['decrypt']),
      crypto.subtle.importKey('raw', bits.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'])]).then(function (k) { aes = k[0]; mac = k[1]; });
  }
  function make(password) {   // capitals, spaces and apostrophes do not matter
    return crypto.subtle.importKey('raw', bytes(password.toLowerCase().replace(/[^a-z0-9]/g, '')), 'PBKDF2', false, ['deriveBits']).then(function (k) {
      return crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(SALT), iterations: ROUNDS }, k, 512);
    }).then(function (b) { return new Uint8Array(b); });
  }
  function get(path) {   // -> its bytes
    return crypto.subtle.sign('HMAC', mac, bytes(path)).then(function (h) { return fetch(root + 'f/' + hex(h).slice(0, 32)); }).then(function (r) {
      if (!r.ok) throw r.status === 404 ? 'missing' : 'network';
      return r.arrayBuffer();
    }).then(function (b) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(b, 0, 12), additionalData: bytes(path) }, aes, new Uint8Array(b, 12));
    }).then(function (b) { b = new Uint8Array(b); return b[0] ? inflate(b.subarray(1)) : b.subarray(1); });
  }
  function url(path) {
    return urls[path] = urls[path] || get(path).then(function (b) { return URL.createObjectURL(new Blob([b], { type: TYPES[path.split('.').pop()] })); })
      .catch(function (e) { delete urls[path]; throw e; });
  }
  function script(s, path) {   // for a script element with no src: they run in the order of the calls
    var u = url(path);
    u.catch(function () {});
    line = line.then(function () { return u; }).then(function (x) {
      return new Promise(function (done) { s.addEventListener('load', done); s.addEventListener('error', done); s.src = x; });
    }).catch(function () { if (s.onerror) s.onerror(); });
  }

  // Undoes "deflate". Browsers from before 2023 have nothing of their own for it.
  function inflate(d) {
    if (window.DecompressionStream) try {
      return new Response(new Blob([d]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).arrayBuffer().then(function (b) { return new Uint8Array(b); });
    } catch (e) {}
    return slow(d);
  }
  function slow(d) {
    var out = new Uint8Array(d.length * 6), n = 0, at = 0, bit = 0, have = 0;
    var LEN = [], DIST = [], i, b;
    for (i = 0, b = 3; i < 28; i++) { LEN.push([b, i < 4 ? 0 : (i >> 2) - 1]); b += 1 << LEN[i][1]; }
    LEN.push([258, 0]);
    for (i = 0, b = 1; i < 30; i++) { DIST.push([b, i < 2 ? 0 : (i >> 1) - 1]); b += 1 << DIST[i][1]; }
    function bits(k) {
      while (have < k) { bit |= d[at++] << have; have += 8; }
      var v = bit & ((1 << k) - 1); bit >>>= k; have -= k; return v;
    }
    function table(lengths) {
      var count = new Uint16Array(16), start = new Uint16Array(16), symbols = [], i;
      lengths.forEach(function (l) { count[l]++; });
      count[0] = 0;
      for (i = 1; i < 16; i++) start[i] = start[i - 1] + count[i - 1];
      lengths.forEach(function (l, s) { if (l) symbols[start[l]++] = s; });
      return [count, symbols];
    }
    function read(t) {
      for (var code = 0, first = 0, index = 0, l = 1; l < 16; l++) {
        code |= bits(1);
        if (code - first < t[0][l]) return t[1][index + code - first];
        index += t[0][l]; first = (first + t[0][l]) << 1; code <<= 1;
      }
      throw 'broken';
    }
    function room(k) { if (n + k > out.length) { var o = new Uint8Array((n + k) * 2); o.set(out); out = o; } }
    for (var last = 0, kind, size, lit, dist, s, l, from; !last;) {
      last = bits(1); kind = bits(2);
      if (!kind) {
        have = bit = 0; size = d[at] | d[at + 1] << 8; at += 4; room(size);
        out.set(d.subarray(at, at + size), n); at += size; n += size; continue;
      }
      if (kind === 1) {
        for (l = [], s = 0; s < 288; s++) l.push(s < 144 ? 8 : s < 256 ? 9 : s < 280 ? 7 : 8);
        lit = table(l); dist = table(DIST.map(function () { return 5; }));
      } else {
        var a = bits(5) + 257, c = bits(5) + 1, e = bits(4) + 4, order = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15], small = order.map(function () { return 0; });
        for (s = 0; s < e; s++) small[order[s]] = bits(3);
        small = table(small);
        for (l = []; l.length < a + c;) {
          s = read(small);
          if (s < 16) { l.push(s); continue; }
          var what = s === 16 ? l[l.length - 1] : 0, times = s === 16 ? 3 + bits(2) : s === 17 ? 3 + bits(3) : 11 + bits(7);
          while (times--) l.push(what);
        }
        lit = table(l.slice(0, a)); dist = table(l.slice(a));
      }
      while ((s = read(lit)) !== 256) {
        room(258);
        if (s < 256) { out[n++] = s; continue; }
        size = LEN[s - 257][0] + bits(LEN[s - 257][1]);
        s = read(dist); from = n - DIST[s][0] - bits(DIST[s][1]);
        while (size--) out[n++] = out[from++];
      }
    }
    return out.slice(0, n);
  }

  function show() {   // this page, in place of the password
    return get(here).then(function (b) {
      var html = new TextDecoder().decode(b), fonts = [];
      html.replace(/url\("\.\.\/(font\/[^"]+)"\)/g, function (all, f) { fonts.push(f); });
      return Promise.all(fonts.map(url)).then(function (u) {
        var hash = location.hash.slice(1);
        fonts.forEach(function (f, i) { html = html.replace('../' + f, u[i]); });
        document.open(); document.write(html); document.close();
        document.addEventListener('click', function (e) {   // the licenses
          var a = e.target.closest && e.target.closest('a[href$=".txt"]');
          if (!a || a.href.indexOf(root)) return;
          e.preventDefault();
          url(a.href.slice(root.length)).then(function (u) { location.href = u; });
        });
        try { hash = hash && document.getElementById(decodeURIComponent(hash)); } catch (e) { hash = null; }
        if (hash) hash.scrollIntoView();
      });
    });
  }
  function ask(say) {
    document.getElementById('lock').style.display = '';
    document.getElementById('say').textContent = say || '';
    document.getElementById('password').focus();
  }
  function start() {
    var kept = null;
    try { kept = localStorage.getItem(KEEP); } catch (e) {}
    document.getElementById('lock').onsubmit = function (e) {
      e.preventDefault();
      document.getElementById('say').textContent = 'Opening...';
      make(document.getElementById('password').value).then(function (bits) {
        return use(bits).then(function () { return get('open'); }).then(function () {
          try { localStorage.setItem(KEEP, hex(bits)); } catch (e) {}
          return show();
        }, function (e) { ask(e === 'network' || e instanceof TypeError ? 'This did not load. Check the connection and try again.' : 'Wrong password.'); });
      }).catch(function () { ask('This did not load. Check the connection and try again.'); });
    };
    if (kept) use(unhex(kept)).then(show).catch(function (e) { ask(e === 'network' || e instanceof TypeError ? 'This did not load. Check the connection and try again.' : ''); });
    else ask();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
  return { url: url, script: script, slow: slow };
})();
