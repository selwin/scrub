// Detector table and validators. No DOM. Patterns keep backtracking small:
// token-like patterns can only start at a boundary (a lookbehind), and an
// unbounded repeat is a single character class, so it can't backtrack.
// Token bodies have no upper bound, so a long token is never cut short and
// left with its tail visible. The regex-safety test exercises the worst cases.

export const ALL_TYPES = [
  'EMAIL', 'PHONE', 'NIK', 'NPWP', 'CARD', 'JWT', 'TOKEN',
  'AWS_KEY', 'AWS_SECRET', 'SECRET', 'PASSWORD', 'IP', 'NAME',
];

export const DEFAULT_ENABLED_TYPES = ALL_TYPES.filter((t) => t !== 'NAME');

// ---------- shared helpers ----------

// Splits `clientSecret`, `SESSION_COOKIE_NAME`, `x-api-key` into lowercase segments.
export function keySegments(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

const KEY_BEFORE = /([A-Za-z_][\w.-]{0,40})["']?[ \t]{0,3}(?:=>|=|:)[ \t]{0,3}["']?$/;

// The key a value at `index` belongs to, e.g. `nik` for `nik=3174…`; '' if none.
export function keyBefore(text, index) {
  let s = text.slice(Math.max(0, index - 64), index);
  const nl = s.lastIndexOf('\n');
  if (nl >= 0) s = s.slice(nl + 1);
  const m = KEY_BEFORE.exec(s);
  return m ? m[1] : '';
}

function numberContext(text, index) {
  const segs = keySegments(keyBefore(text, index));
  if (segs.includes('npwp')) return 'npwp';
  if (segs.includes('nik') || segs.includes('ktp')) return 'nik';
  if (segs.includes('card') || segs.includes('cc') || segs.includes('pan')) return 'card';
  return '';
}

export function luhnValid(digits) {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

// NIK layout: PP RR DD | DD MM YY | SSSS, where women's day is +40.
export function nikStructural(digits) {
  if (digits.length !== 16) return false;
  const province = +digits.slice(0, 2);
  const day = +digits.slice(6, 8);
  const month = +digits.slice(8, 10);
  const dayOk = (day >= 1 && day <= 31) || (day >= 41 && day <= 71);
  return province >= 11 && province <= 94 && dayOk && month >= 1 && month <= 12;
}

// Contiguous digit runs that are really timestamps: epoch ms, YYYYMMDDhhmmss[mmm].
function looksLikeTimestamp(digits) {
  if (digits.length === 13 && +digits >= 1e12 && +digits <= 2.1e12) return true;
  return (digits.length === 14 || digits.length === 17) &&
    /^(?:19|20)\d\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[01]\d|2[0-3])[0-5]\d[0-5]\d/.test(digits);
}

function isPrivateIpv4(ip) {
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    ip === '255.255.255.255';
}

// Returns the 8 groups of an IPv6 address, or null if it isn't one.
// Rejects `::`, times (12:30:45), MAC addresses and short `a::b` lookalikes;
// a leading `::` (`::1`, `::ffff:…`) is always an address.
function parseIpv6(s) {
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const parse = (h) => (h === '' ? [] : h.split(':'));
  const left = parse(halves[0]);
  const right = halves.length === 2 ? parse(halves[1]) : [];
  const groups = [...left, ...right];
  if (!groups.every((g) => /^[0-9A-Fa-f]{1,4}$/.test(g))) return null;
  if (halves.length === 1) {
    if (groups.length !== 8) return null;
  } else {
    if (groups.length === 0 || groups.length > 7) return null;
    if (halves[0] !== '' && groups.length < 3 && groups[0].length < 3) return null;
  }
  const fill = new Array(8 - groups.length).fill(0);
  return [...left.map((g) => parseInt(g, 16)), ...fill, ...right.map((g) => parseInt(g, 16))];
}

function isPrivateIpv6(g) {
  const zeroUntil = (n) => g.slice(0, n).every((x) => x === 0);
  return zeroUntil(8) ||
    (zeroUntil(7) && g[7] === 1) ||
    (g[0] & 0xffc0) === 0xfe80 ||
    (g[0] & 0xfe00) === 0xfc00 ||
    (zeroUntil(5) && g[5] === 0xffff);
}

const VERSION_KEYS = new Set(['version', 'ver', 'v', 'release', 'build']);

function versionContext(text, index) {
  const segs = keySegments(keyBefore(text, index));
  return segs.length > 0 && VERSION_KEYS.has(segs[segs.length - 1]);
}

// True when the match sits inside a URL authority (`scheme://user:pw@host`),
// where the URL locator owns it. A `'` may be part of the password.
function insideUrlAuthority(text, index) {
  let s = index;
  while (s > 0 && index - s < 512 && !/[\s"<>()]/.test(text[s - 1])) s--;
  const seg = text.slice(s, index);
  const p = seg.lastIndexOf('://');
  return p >= 0 && !/[/?#]/.test(seg.slice(p + 3));
}

export function shannonEntropy(s) {
  const freq = new Map();
  for (const c of s) freq.set(c, (freq.get(c) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Generic secret check for values under keys that aren't themselves sensitive.
export function isHighEntropyToken(v) {
  if (v.length < 32 || v.length > 4096) return false;
  if (!/^[A-Za-z0-9+/=_.-]+$/.test(v)) return false;
  if (/^[0-9a-fA-F]+$/.test(v) && (v.length === 32 || v.length === 40 || v.length === 64)) return false;
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) return false;
  if (/^(?:\/|~\/|\.\.?\/)/.test(v) || (v.includes('/') && /\.\w{1,5}$/.test(v))) return false;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((re) => re.test(v)).length;
  return classes >= 3 && shannonEntropy(v) > 4.0;
}

// ---------- baseline detectors ----------
// validate(match, text, index, opts) → boolean. Higher priority wins overlaps.

const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const PHONE_GROUPS = '(?:[ .-]?\\d{2,5}){1,4}';

export const BASELINE_DETECTORS = [
  {
    ruleId: 'pem-private-key',
    // The tempered body stops at the next `-----`. With no END line (a truncated
    // log), the block is masked up to that point or the end of the text.
    placeholderType: 'SECRET',
    priority: 100,
    pattern: /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:(?!-----)[\s\S])+(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----)?/g,
  },
  {
    ruleId: 'jwt',
    placeholderType: 'JWT',
    priority: 90,
    pattern: /(?<![\w-])eyJ[\w-]{2,}\.eyJ[\w-]{2,}\.[\w-]+/g,
  },
  {
    ruleId: 'github-token',
    placeholderType: 'TOKEN',
    priority: 80,
    pattern: /(?<!\w)(?:gh[pousr]_\w{36,}|github_pat_\w{22,})/g,
  },
  {
    ruleId: 'slack-token',
    placeholderType: 'TOKEN',
    priority: 80,
    pattern: /(?<![\w-])xox[abprs]-[A-Za-z0-9-]{10,}/g,
  },
  {
    ruleId: 'stripe-live-key',
    placeholderType: 'SECRET',
    priority: 80,
    pattern: /(?<!\w)[sr]k_live_\w{16,}/g,
  },
  {
    ruleId: 'google-api-key',
    placeholderType: 'SECRET',
    priority: 80,
    pattern: /(?<![\w-])AIza[\w-]{35}(?![\w-])/g,
  },
  {
    ruleId: 'midtrans-server-key',
    placeholderType: 'SECRET',
    priority: 80,
    pattern: /(?<![\w-])(?:SB-)?Mid-server-[\w-]{16,}/g,
  },
  {
    ruleId: 'xendit-key',
    placeholderType: 'SECRET',
    priority: 80,
    pattern: /(?<!\w)xnd_\w{20,}/g,
  },
  {
    ruleId: 'aws-access-key',
    placeholderType: 'AWS_KEY',
    priority: 80,
    pattern: /(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])/g,
  },
  {
    ruleId: 'email',
    placeholderType: 'EMAIL',
    priority: 60,
    pattern: /(?<![\w.%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![\w-])/g,
    validate: (m, text, index) => !insideUrlAuthority(text, index),
  },
  {
    ruleId: 'npwp-formatted',
    placeholderType: 'NPWP',
    priority: 55,
    pattern: /(?<![\w.])\d{2}\.\d{3}\.\d{3}\.\d-\d{3}\.\d{3}(?!\w|[.-]\d)/g,
  },
  {
    ruleId: 'npwp-digits',
    placeholderType: 'NPWP',
    priority: 55,
    pattern: /(?<![\w.+/-])\d{15,16}(?!\w|[.-]\d)/g,
    validate: (m, text, index) => numberContext(text, index) === 'npwp',
  },
  {
    ruleId: 'nik',
    placeholderType: 'NIK',
    priority: 50,
    pattern: /(?<![\w.+/-])\d{16}(?!\w|[.-]\d)/g,
    validate: (m, text, index) => {
      const ctx = numberContext(text, index);
      return nikStructural(m[0]) && ctx !== 'npwp' && !(luhnValid(m[0]) && ctx !== 'nik');
    },
  },
  {
    ruleId: 'card',
    placeholderType: 'CARD',
    priority: 50,
    // Contiguous, or grouped 4-4-4-x(-x) / Amex 4-6-5 with one consistent separator.
    pattern: /(?<![\w.+/-])(?:\d{13,19}|\d{4}([ -])\d{4}\1\d{4}\1\d{1,4}(?:\1\d{1,3})?|\d{4}([ -])\d{6}\2\d{5})(?!\w|[.-]\d)/g,
    validate: (m, text, index) => {
      const digits = m[0].replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19 || !luhnValid(digits)) return false;
      const contiguous = digits.length === m[0].length;
      if (contiguous && looksLikeTimestamp(digits)) return false;
      const ctx = numberContext(text, index);
      return ctx !== 'npwp' && !(ctx === 'nik' && contiguous && nikStructural(digits));
    },
  },
  {
    ruleId: 'phone',
    placeholderType: 'PHONE',
    priority: 40,
    // Indonesian (+62 / 62 / 0 + area or mobile digit) or E.164; prefix required.
    pattern: new RegExp(
      '(?<![\\w.+:/-])(?:(?:\\+62[ .-]?|62[ .-]?|0)[2-9]\\d{0,3}|\\+(?!62)[1-9]\\d{0,2}[ .-]?\\d{1,4})' +
        PHONE_GROUPS + '(?!\\w|[.:-]\\d)',
      'g',
    ),
    validate: (m) => {
      const n = m[0].replace(/\D/g, '').length;
      return n >= 9 && n <= 13;
    },
  },
  {
    ruleId: 'ipv4',
    placeholderType: 'IP',
    priority: 30,
    pattern: new RegExp(`(?<![\\w.])(?:${OCTET}\\.){3}${OCTET}(?!\\w|\\.\\d)`, 'g'),
    validate: (m, text, index, opts) =>
      (opts.includePrivateIps || !isPrivateIpv4(m[0])) && !versionContext(text, index),
  },
  {
    ruleId: 'ipv6',
    placeholderType: 'IP',
    priority: 30,
    pattern: /(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])/g,
    validate: (m, text, index, opts) => {
      const groups = parseIpv6(m[0]);
      return groups !== null && (opts.includePrivateIps || !isPrivateIpv6(groups));
    },
  },
  {
    ruleId: 'name',
    placeholderType: 'NAME',
    priority: 10,
    pattern: /(?<=(?:\b(?:[Ff]ull_?[Nn]ame|FULL_NAME|[Nn]ame|NAME|[Cc]ustomer(?:_?[Nn]ame)?|CUSTOMER(?:_NAME)?)["']?[ \t]{0,3}[:=][ \t]{0,3}["']?|\b(?:Mrs?|Ms)\.?[ \t]|\b(?:Bapak|Ibu|Pak|Bu)[ \t]))[A-Z][a-z]{1,20}(?: [A-Z][a-z]{1,20}){1,2}(?!\w)/g,
  },
];
