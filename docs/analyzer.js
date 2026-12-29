/* Browser port of analyzer.py, breach.py and generator.py. Keep the scoring in step with analyzer.py. */
(function (root) {
'use strict';
const words = root.WORDS || require('./words.js');
const MIN_LENGTH = 8, MAX_ANALYZED = 128;
const LEVELS = [[80, 'Very strong'], [60, 'Strong'], [45, 'Medium'], [30, 'Weak'], [0, 'Very weak']];
const ATTACKS = [
  ['Website login, limited to 100 tries an hour', 100 / 3600],
  ['Stolen database, slow hash (bcrypt)', 1e4],
  ['Stolen database, fast hash (MD5)', 1e11],
];
const RUNS = ['1234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '!@#$%^&*()',
  '1qaz2wsx3edc4rfv5tgb6yhn7ujm', 'qazwsxedcrfvtgbyhnujm'];
const reverse = s => s.split('').reverse().join('');
const ALL_RUNS = RUNS.concat(RUNS.map(reverse));
const LEET = { '4': 'a', '@': 'a', '3': 'e', '0': 'o', '5': 's', '$': 's', '7': 't' };
const ADVICE = {
  password: 'Avoid common passwords. Swapping letters for symbols (p@ssw0rd) barely helps.',
  personal: 'Leave out names, birthdays and other details people can look up.',
  word: 'A single word plus extras is easy to guess. Use five or more unrelated random words.',
  keyboard: 'Avoid keyboard runs such as qwerty or 1qaz.',
  sequence: 'Avoid sequences such as abcd or 1234.',
  repeat: 'Avoid repeated characters or blocks.',
  date: 'Avoid dates and years.',
};
const DESCRIPTION = {
  password: 'common password', personal: 'personal information', word: 'word or name',
  keyboard: 'keyboard run', sequence: 'sequence', repeat: 'repeated pattern', date: 'date or year',
};

const ranks = text => new Map(text.split(' ').map((w, i) => [w, i + 1]));
const PASSWORDS = ranks(words.passwords), WORDS = ranks(words.words);
const longestIn = map => { let n = 0; for (const w of map.keys()) n = Math.max(n, w.length); return n; };
const LONGEST = Math.max(longestIn(PASSWORDS), longestIn(WORDS));
const { log2 } = Math;

function poolSize(p) {
  return (/[a-z]/.test(p) ? 26 : 0) + (/[A-Z]/.test(p) ? 26 : 0) + (/[0-9]/.test(p) ? 10 : 0)
    + (/[ -/:-@[-`{-~]/.test(p) ? 33 : 0) + (/[^ -~]/.test(p) ? 100 : 0);
}

function comb(n, k) {
  let r = 1;
  for (let i = 1; i <= k; i++) r = r * (n - k + i) / i;
  return r;
}

function caseBits(token) {
  const isUpper = c => c !== c.toLowerCase();
  const chars = [...token];
  const upper = chars.filter(isUpper).length;
  const lower = chars.filter(c => c !== c.toUpperCase()).length;
  if (!upper) return 0;
  if (!lower || (upper === 1 && isUpper(token[0]))) return 1;
  let total = 0;
  for (let k = 1; k <= Math.min(upper, lower); k++) total += comb(upper + lower, k);
  return log2(total) + 1;
}

const lowerSameLength = p => p.split('').map(c => c.toLowerCase().length === 1 ? c.toLowerCase() : c).join('');

function dictionaryMatches(p, personal, out) {
  const plain = lowerSameLength(p);
  const swap = i => plain.split('').map(c => c === '1' || c === '!' ? i : LEET[c] || c).join('');
  const variants = [plain, swap('i'), swap('l')];
  const sources = [['password', PASSWORDS], ['word', WORDS], ['personal', personal]];
  const longest = Math.max(LONGEST, longestIn(personal));
  for (let start = 0; start < p.length; start++)
    for (let end = start + 3; end <= Math.min(p.length, start + longest); end++)
      for (const variant of variants) {
        const word = variant.slice(start, end);
        [word, reverse(word)].forEach((candidate, reversed) => {
          for (const [kind, map] of sources) {
            const rank = map.get(candidate);
            if (!rank) continue;
            let leet = 0;
            for (let i = start; i < end; i++) leet += variant[i] !== plain[i];
            out.push({ kind, start, end, bits: log2(rank + 1) + caseBits(p.slice(start, end)) + leet + reversed });
          }
        });
      }
}

function keyboardMatches(p, out) {
  const lowered = p.toLowerCase();
  if (lowered.length !== p.length) return;
  for (let start = 0; start < p.length; start++)
    for (let end = start + 3; end <= Math.min(p.length, start + 28); end++) {
      const token = lowered.slice(start, end);
      if (!ALL_RUNS.some(run => run.includes(token))) break;
      out.push({ kind: 'keyboard', start, end, bits: log2(90) + log2(end - start) + caseBits(p.slice(start, end)) });
    }
}

function sequenceMatches(p, out) {
  const step = i => p.charCodeAt(i) - p.charCodeAt(i - 1);
  for (let start = 0; start < p.length - 2; start++) {
    const d = step(start + 1);
    if (Math.abs(d) !== 1) continue;
    for (let end = start + 3; end <= p.length && step(end - 1) === d; end++) {
      const token = p.slice(start, end);
      if (!/^[\p{L}\p{N}]+$/u.test(token)) continue;
      out.push({ kind: 'sequence', start, end,
        bits: log2(/^\d+$/.test(token) ? 10 : 26) + log2(token.length) + (d < 0) + caseBits(token) });
    }
  }
}

function dateMatches(p, out) {
  const lastYear = new Date().getFullYear() + 10;
  for (const m of p.matchAll(/(?=((?:19|20)[0-9]{2}))/g))
    if (+m[1] <= lastYear) out.push({ kind: 'date', start: m.index, end: m.index + 4, bits: log2(lastYear - 1900) });
  const dayFirst = /(?=((\d{1,2})([-/. ]?)(\d{1,2})\3((?:19|20)\d\d|\d\d)))/g;
  const yearFirst = /(?=(((?:19|20)\d\d)([-/. ]?)(\d{1,2})\3(\d{1,2})))/g;
  for (const pattern of [dayFirst, yearFirst])
    for (const m of p.matchAll(pattern)) {
      const [a, b] = pattern === dayFirst ? [+m[2], +m[4]] : [+m[4], +m[5]];
      const low = Math.min(a, b);
      if (low >= 1 && low <= 12 && Math.max(a, b) <= 31 && m[1].length >= 6)
        out.push({ kind: 'date', start: m.index, end: m.index + m[1].length, bits: log2(366 * 130) + (m[3] ? 2 : 0) });
    }
}

function separatorMatches(p, out) {
  if ((p.match(/\p{L}{2,}/gu) || []).length < 3) return;
  for (const sep of ' -_.')
    if (p.split(sep).length > 2)
      for (let i = 0; i < p.length; i++)
        if (p[i] === sep) out.push({ kind: 'separator', start: i, end: i + 1, bits: 1 });
}

function repeatMatches(p, personal, out) {
  for (let start = 0; start < p.length; start++)
    for (const pattern of [/(.)\1{2,}/sy, /(.{2,}?)\1+/sy]) {
      pattern.lastIndex = start;
      const m = pattern.exec(p);
      if (m) out.push({ kind: 'repeat', start, end: start + m[0].length,
        bits: cheapestSplit(m[1], personal).bits + log2(m[0].length / m[1].length) });
    }
}

/* Lowest-cost way to build the password from guessable pieces and random characters. */
function cheapestSplit(p, personal) {
  const found = [];
  dictionaryMatches(p, personal, found);
  keyboardMatches(p, found);
  sequenceMatches(p, found);
  dateMatches(p, found);
  separatorMatches(p, found);
  repeatMatches(p, personal, found);
  const byEnd = Array.from({ length: p.length + 1 }, () => []);
  for (const m of found) byEnd[m.end].push(m);

  const charBits = log2(poolSize(p) || 1), best = [0], chosen = [null];
  for (let end = 1; end <= p.length; end++) {
    best[end] = best[end - 1] + charBits;
    chosen[end] = null;
    for (const m of byEnd[end]) {
      const cost = best[m.start] + m.bits + 1;
      if (cost < best[end]) { best[end] = cost; chosen[end] = m; }
    }
  }
  const path = [];
  for (let end = p.length; end > 0;) {
    const m = chosen[end];
    if (m) path.unshift(m);
    end = m ? m.start : end - 1;
  }
  return { bits: best[p.length], path };
}

function analyze(password, personalInfo = []) {
  // One unit per character, so an emoji counts once.
  const p = password.replace(/[\u{10000}-\u{10FFFF}]/gu, '\uFFFD');
  const personal = new Map();
  for (const item of personalInfo)
    for (const w of [item, ...item.split(/[^\p{L}\p{N}]+/u)])
      if (w.length >= 3) personal.set(w.toLowerCase(), 1);

  const { bits, path } = cheapestSplit(p.slice(0, MAX_ANALYZED), personal);
  const matches = path.filter(m => m.kind !== 'separator');
  let strength = LEVELS.find(([minimum]) => bits >= minimum)[1];
  const suggestions = [];
  if (p.length < MIN_LENGTH) {
    strength = 'Very weak';
    suggestions.push(`Use at least ${MIN_LENGTH} characters; 14 or more is better.`);
  }
  if (bits < 60) {
    for (const kind of new Set(matches.map(m => m.kind))) suggestions.push(ADVICE[kind]);
    if (p.length >= MIN_LENGTH) suggestions.push('Make it longer. Length helps more than extra symbols.');
    suggestions.push('Or use a random one from the generator on this page.');
  }
  const crackTimes = ATTACKS.map(([name, rate]) => {
    const seconds = 2 ** (bits - 1) / rate;
    return { name, seconds, text: formatDuration(seconds) };
  });
  return { strength, bits, length: p.length, matches, suggestions, crackTimes };
}

function formatDuration(seconds) {
  const units = [['year', 31557600], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  for (const [name, size] of units) {
    if (seconds < size) continue;
    const value = seconds / size;
    if (name === 'year' && value >= 1e9) return 'over a billion years';
    for (const [scale, word] of [[1e6, 'million'], [1e3, 'thousand']])
      if (value >= scale) return `${Math.round(value / scale)} ${word} ${name}s`;
    return `${Math.round(value)} ${name}${Math.round(value) === 1 ? '' : 's'}`;
  }
  return 'less than a second';
}

const GROUPS = ['abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789', '!@#$%^&*()-_=+?'];

function randomBelow(n) {
  const limit = 256 - 256 % n, byte = new Uint8Array(1);
  do crypto.getRandomValues(byte); while (byte[0] >= limit);  // reject, so there is no modulo bias
  return byte[0] % n;
}

function generate(length) {
  const alphabet = GROUPS.join('');
  for (;;) {
    const p = Array.from({ length }, () => alphabet[randomBelow(alphabet.length)]).join('');
    if (GROUPS.every(g => [...p].some(c => g.includes(c)))) return p;
  }
}

/* Have I Been Pwned lookup: only the first 5 characters of the SHA-1 hash are sent. */
async function breachCount(password) {
  const hash = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password));
  const hex = [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const response = await fetch('https://api.pwnedpasswords.com/range/' + hex.slice(0, 5), { headers: { 'Add-Padding': 'true' } });
  if (!response.ok) throw new Error('HTTP ' + response.status);
  for (const line of (await response.text()).split(/\r?\n/)) {
    const [suffix, count] = line.split(':');
    if (suffix === hex.slice(5)) return +count;
  }
  return 0;
}

const api = { analyze, generate, breachCount, formatDuration, DESCRIPTION };
if (typeof module === 'object') module.exports = api; else root.Analyzer = api;
})(typeof window === 'object' ? window : globalThis);
