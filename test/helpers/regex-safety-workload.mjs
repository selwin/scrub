// Sanitizes large and pathological inputs. Spawned by the regex-safety test,
// which fails if this doesn't finish before its deadline.
import { sanitize } from '../../src/sanitizer.js';

const record = (i) =>
  `{"id":${i},"email":"user${i}@example.com","ts":"2026-12-09T14:02:11Z",` +
  `"ip":"8.8.${i % 256}.${(i * 7) % 256}","token":"t${i}","tags":["a","b"],"n":{"x":1.5,"y":[1,2,3]}}`;
const rows = [];
for (let i = 0, size = 0; size < 5e6; i++) {
  const r = record(i);
  rows.push(r);
  size += r.length + 1;
}

const inputs = [
  `[${rows.join(',')}]`,
  '1'.repeat(1e6),
  'a@'.repeat(5e5),
  'eyJ.'.repeat(25e4),
  '-----BEGIN RSA PRIVATE KEY-----\nAAAA\n'.repeat(27e3),
  ':'.repeat(1e6),
  ' '.repeat(1e6) + 'x',
  ',password: '.repeat(8e4),
  "x='".repeat(33e4),
  'password='.repeat(11e4),
  'a=b'.repeat(33e4),
  'Cookie: a=b; c=d\n'.repeat(6e4),
  '-H "Cookie: a=b" '.repeat(6e4),
  `{"token":"${'a'.repeat(1e6)}"}`,
  '"k":"\\'.repeat(2e5),
  'password: |\n'.repeat(8e4),
  'password: *x\n'.repeat(8e4),
  'shared: &x 1\n'.repeat(4e4) + 'password: *x\n'.repeat(4e4),
  'tokens: [\n'.repeat(1e5),
  'a: &x 1\n'.repeat(4e4) + 'api_keys: [*x]\n'.repeat(4e4),
  '"password":\n'.repeat(1e5),
  '?token=a,b'.repeat(1e5),
  `"${'?token=a'.repeat(1e5)}`,
  'log api_keys=[a\n'.repeat(1e5),
  `{${Array.from({ length: 5e4 }, (_, i) => `"u${i}":"/a?page=${i}&code=x"`).join(',')}}`,
  'why?'.repeat(25e4),
  '[EMAIL_1]'.repeat(1e5) + '[A' + 'B'.repeat(1e6),
  'shared: &v\r\n  demo\r\n'.repeat(5e4) + 'password: *v',
  'GET /?code=x\n'.repeat(3e5),
  `Cookie: ${'a=b; '.repeat(3e5)}`,
  Array.from({ length: 2e4 }, (_, i) => `a${i}: &a${i} [*a${i - 1}]`).join('\n') + '\npassword: *a19999',
  'x: &a 1\n' + 'password='.repeat(11e4),
  `x: &a 1\n"${'?token=a'.repeat(1e5)}`,
  'cookie: | # c\n'.repeat(8e4),
  'token: a\n#\n'.repeat(8e4),
  'PASSWORD="x\n'.repeat(8e4),
  '{"tokens":['.repeat(1e5),
  'tokens:\n'.repeat(1e5) + '- a\n'.repeat(1e5),
  Array.from({ length: 1400 }, (_, i) => `${' '.repeat(i)}tokens:\n${' '.repeat(i)}- a`).join('\n'),
];
for (const input of inputs) sanitize(input);
