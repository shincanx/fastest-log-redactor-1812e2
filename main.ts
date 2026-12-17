import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Fastest log secret redactor.
// Sequential semantics: keys first, then emails, then cards, each a global
// regex replace on the whole text. This program reaches the same bytes with
// one combined key/email scan anchored on the rare characters 'k_' and '@'
// (the email pattern alone backtracks badly on long word runs), then the
// card pattern as a regex over 16 KiB blocks flushed only at placeholder
// boundaries, which a card match can never cross. Text is handled as
// latin1 so bytes pass through unchanged; every pattern character is ASCII.

const LT = new Uint8Array(256); // email local-part characters
const DT = new Uint8Array(256); // email domain characters
const AT = new Uint8Array(256); // letters
const KT = new Uint8Array(256); // key body characters
for (let i = 0; i < 256; i++) {
  const a = (i >= 65 && i <= 90) || (i >= 97 && i <= 122);
  const d = i >= 48 && i <= 57;
  AT[i] = a ? 1 : 0;
  LT[i] = a || d || i === 46 || i === 95 || i === 37 || i === 43 || i === 45 ? 1 : 0;
  DT[i] = a || d || i === 46 || i === 45 ? 1 : 0;
  KT[i] = a || d || i === 95 || i === 45 ? 1 : 0;
}

// Email pass over a short segment, exactly the email regex semantics:
// leftmost match, local part is the maximal run ending at the '@', the
// domain gives back characters until a dot plus at least two letters ends it.
function emailPass(s) {
  let parts = null, last = 0, pos = 0;
  const n = s.length;
  while (true) {
    const a = s.indexOf('@', pos);
    if (a < 0) break;
    let ls = a;
    while (ls > pos && LT[s.charCodeAt(ls - 1)]) ls--;
    if (ls < a) {
      let de = a + 1;
      while (de < n && DT[s.charCodeAt(de)]) de++;
      let end = -1;
      for (let q = de - 1; q >= a + 2; q--) {
        if (s.charCodeAt(q) === 46) {
          let r = q + 1;
          while (r < n && AT[s.charCodeAt(r)]) r++;
          if (r - q >= 3) { end = r; break; }
        }
      }
      if (end > 0) {
        if (!parts) parts = [];
        parts.push(s.slice(last, ls), '[EMAIL]');
        last = end; pos = end;
        continue;
      }
    }
    pos = a + 1;
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(s) {
  const n = s.length;
  let out = '', buf = '', pos = 0;
  let Ks = -1, Ke = -1, Es = -1, Ee = -1, Kdone = false, Edone = false;

  function nextKey() {
    let p = pos;
    while (true) {
      const u = s.indexOf('k_', p) + 1;
      if (u === 0) return false;
      let start = -1;
      const c = s.charCodeAt(u - 2);
      if (c === 115 || c === 112) start = u - 2;            // sk_ or pk_
      else if (c === 102 && u >= 3 && s.charCodeAt(u - 3) === 109) start = u - 3; // mfk_
      if (start >= pos) {
        let e = u + 1;
        while (e < n && KT[s.charCodeAt(e)]) e++;
        if (e - u - 1 >= 12) { Ks = start; Ke = e; return true; }
      }
      p = u + 1;
    }
  }

  function nextEmail() {
    let p = pos;
    while (true) {
      const a = s.indexOf('@', p);
      if (a < 0) return false;
      let ls = a;
      while (ls > pos && LT[s.charCodeAt(ls - 1)]) ls--;
      if (ls < a) {
        let de = a + 1;
        while (de < n && DT[s.charCodeAt(de)]) de++;
        for (let q = de - 1; q >= a + 2; q--) {
          if (s.charCodeAt(q) === 46) {
            let r = q + 1;
            while (r < n && AT[s.charCodeAt(r)]) r++;
            if (r - q >= 3) { Es = ls; Ee = r; return true; }
          }
        }
      }
      p = a + 1;
    }
  }

  while (true) {
    if (!Kdone && Ks < pos) { if (!nextKey()) Kdone = true; }
    if (!Edone && Es < pos) { if (!nextEmail()) Edone = true; }
    if (Ks < pos && Es < pos) break;
    if (Ks >= pos && Es >= pos && Ks < Ee && Es < Ke) {
      // A key inside an email candidate: keys are replaced first, which can
      // leave a shorter email standing in the segment before the key, so
      // that segment gets its own email pass before the key placeholder.
      buf += s.slice(pos, Es) + emailPass(s.slice(Es, Ks)) + '[KEY]';
      pos = Ke; Ks = -1; Es = -1;
    } else if (Es >= pos && (Ks < pos || Es < Ks)) {
      buf += s.slice(pos, Es) + '[EMAIL]';
      pos = Ee; Es = -1;
    } else {
      buf += s.slice(pos, Ks) + '[KEY]';
      pos = Ke; Ks = -1;
    }
    if (buf.length >= 16384) {
      out += buf.replace(CARD_RE, '[CARD]');
      buf = '';
    }
  }
  buf += s.slice(pos);
  return out + buf.replace(CARD_RE, '[CARD]');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
const text = readFileSync(inDir + '/' + name, 'latin1');
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', redact(text), 'latin1');
