import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { sanitize, createSession, findSpans } from '../src/sanitizer.js';
import { ALL_TYPES } from '../src/detectors.js';

const fixture = (name) => readFileSync(new URL(`./fixtures/${name}`, import.meta.url), 'utf8');
const scrub = (text, opts) => sanitize(text, opts).output;

// Token-shaped values are assembled at runtime so secret scanners don't flag the repo.
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.dGVzdA';
const GITHUB = 'gh' + 'p_' + 'aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5';
const SLACK = 'xox' + 'b-' + '123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx';
const STRIPE = 'sk_' + 'live_' + '4eC39HqLyjWDarjtT1zdp7dc';
const GOOGLE = 'AI' + 'za' + 'SyD-abcdefghijklmnopqrstuvwxyz01234';
const XENDIT = 'xnd_' + 'development_' + 'abcdEFGH1234ijklMNOP5678';
const MIDTRANS = 'Mid-' + 'server-' + 'AbCdEfGh12345678IjKlMnOp';
const PGP = [
  '-----BEGIN PGP PRIVATE KEY BLOCK-----',
  '',
  'lQOYBGYk2zEBCADbX1c9hR2kq0',
  '=Ab3d',
  '-----END PGP PRIVATE KEY BLOCK-----',
].join('\n');
const PEM = [
  '-----BEGIN RSA PRIVATE KEY-----',
  'MIIEowIBAAKCAQEA7bq3Vf9uKp2c',
  '-----END RSA PRIVATE KEY-----',
].join('\n');

test('fixtures match the mockups and keep keys readable', () => {
  for (const name of ['mockup2.log', 'env.production', 'config.json', 'config.yaml']) {
    assert.equal(scrub(fixture(name)), fixture(`${name}.expected`), name);
  }
});

const runCases = (cases) => {
  for (const [name, input, expected, opts] of cases) assert.equal(scrub(input, opts), expected, name);
};

// Under a sensitive key the whole value region is one placeholder (fail closed).
const STRUCTURED_CASES = [
  ['quoted password with spaces', 'password="my secret pw"', 'password="[PASSWORD_1]"'],
  ['.env password with ; and ,', 'DB_PASSWORD=ab;cd,ef', 'DB_PASSWORD=[PASSWORD_1]'],
  ['.env password with spaces', 'PASSWORD=my pass word', 'PASSWORD=[PASSWORD_1]'],
  ['.env password starting with a bracket', 'PASSWORD=[abc]suffix\nKEY2={abc}', 'PASSWORD=[PASSWORD_1]\nKEY2={abc}'],
  ['.env password that looks like an object', 'PASSWORD={abc}', 'PASSWORD=[PASSWORD_1]'],
  ['inline bracketed password keeps its suffix masked', "login password=[abc]suffix ok\nlogin password=[abc]'x tail", 'login password=[PASSWORD_1] ok\nlogin password=[PASSWORD_2] tail'],
  ['inline log value continues through ambiguous punctuation', 'log password=p@ss;word status=500\nlog password=a,b user=bob,id=1', 'log password=[PASSWORD_1] status=500\nlog password=[PASSWORD_2] user=bob,id=1'],
  ['line-start secret in a log line keeps later fields', 'password=demo status=500 request_id=abc', 'password=[PASSWORD_1] status=500 request_id=abc'],
  ['numeric password', 'password=1234', 'password=[PASSWORD_1]'],
  ['quoted value starting with &', 'PASSWORD="&example"', 'PASSWORD="[PASSWORD_1]"'],
  ['unclosed quote runs to end of line', 'login password="abc def\nnext', 'login password="[PASSWORD_1]\nnext'],
  ['multiline quoted .env value', 'PASSWORD="first\nsecond"\nNEXT=1', 'PASSWORD="[PASSWORD_1]"\nNEXT=1'],
  ['YAML doubled apostrophe', "password: 'can''t-guess-this'", "password: '[PASSWORD_1]'"],
  ['YAML anchor', 'password: &pw hunter2', 'password: &pw [PASSWORD_1]'],
  ['YAML block scalar', 'db:\n  password: |\n    hunter2\n    second line\n  port: 5432', 'db:\n  password: |\n    [PASSWORD_1]\n  port: 5432'],
  ['YAML block scalar in a list item keeps siblings', '- password: |\n    hunter2\n  port: 5432', '- password: |\n    [PASSWORD_1]\n  port: 5432'],
  ['YAML flow list', 'api_keys: [demo-one, demo-two]', 'api_keys: [SECRET_1]'],
  ['unclosed multiline collection masks to the end', 'tokens: [\n  demo-one,\n  demo-two', 'tokens: [TOKEN_1]'],
  ['unclosed multiline quote masks to the end', 'PASSWORD="first\nsecond', 'PASSWORD="[PASSWORD_1]'],
  ['unclosed inline collection stops at end of line', 'log api_keys=[a, b\nnext line ] tail', 'log api_keys=[SECRET_1]\nnext line ] tail'],
  ['YAML plain value continued on indented lines', 'token: first\n  second\nport: 1', 'token: [TOKEN_1]\nport: 1'],
  ['YAML comment line before the list', 'tokens:\n# rotated monthly\n  - demo-one\n  - demo-two\nport: 1', 'tokens:\n# rotated monthly\n  [TOKEN_1]\nport: 1'],
  ['YAML header-named key with a list', 'cookie:\n  - sessionid-one\n  - sessionid-two\nport: 1', 'cookie:\n  [TOKEN_1]\nport: 1'],
  ['YAML alias masks the anchored value', 'shared: &value demo\npassword: *value', 'shared: &value [PASSWORD_1]\npassword: *value'],
  ['YAML alias masks every definition, not comments', 'a: &v one\n# see &v\nb: &v two\npassword: *v', 'a: &v [PASSWORD_1]\n# see &v\nb: &v [PASSWORD_2]\npassword: *v'],
  ['YAML alias inside a masked collection', 'shared: &v demo\napi_keys: [*v]', 'shared: &v [SECRET_1]\napi_keys: [SECRET_2]'],
  ['YAML anchor with its value on indented lines', 'shared: &v\n  demo\npassword: *v', 'shared: &v\n  [PASSWORD_1]\npassword: *v'],
  ['.env and log-field literals are strings', 'export DB_PASSWORD=false\nlog password=null ok', 'export DB_PASSWORD=[PASSWORD_1]\nlog password=[PASSWORD_2] ok'],
  ['a quoted header value spanning lines', 'Authorization: "Bearer prefix\n  rest"\nport: 1', 'Authorization: "Bearer [TOKEN_1]"\nport: 1'],
  ['YAML strings that look like literals in other languages', 'password: none\napi_key: undefined\ntoken: ~', 'password: [PASSWORD_1]\napi_key: [SECRET_1]\ntoken: ~'],
  ['object-literal undefined is masked, null is not', 'login {password: undefined, token: null}', 'login {password: [PASSWORD_1], token: null}'],
  ['quoted literals are strings, bare literals are not', '{"password":"false","token":null}', '{"password":"[PASSWORD_1]","token":null}'],
  ['YAML alias inside an alias target', 'shared: &base short-demo\ngroup: &group [*base]\npassword: *group', 'shared: &base [PASSWORD_1]\ngroup: &group [PASSWORD_2]\npassword: *group'],
  ['YAML literal continued on indented lines', 'password: true\n  demo-more\nport: 1', 'password: [PASSWORD_1]\nport: 1'],
  ['YAML header-named key continued on indented lines', 'cookie: first\n  demo-second\nport: 1', 'cookie: [TOKEN_1]\nport: 1'],
  ['YAML alias under a quoted key', 'shared: &v demo\n"password": *v', 'shared: &v [PASSWORD_1]\n"password": [PASSWORD_2]'],
  ['YAML header-named key with a block marker and comment', 'cookie: | # session\n  a=demo\nport: 1', 'cookie: | # session\n  [TOKEN_1]\nport: 1'],
  ['JSON number on the line after its key', '{"password":\n1234,"port":80}', '{"password":\n[PASSWORD_1],"port":80}'],
  ['YAML block scalar whose body starts with #', 'password: |\n  #abc123\nport: 1', 'password: |\n  [PASSWORD_1]\nport: 1'],
  ['YAML header-named key with a block scalar', 'cookie: |\n  sessionid=abc\nport: 1', 'cookie: |\n  [TOKEN_1]\nport: 1'],
  ['YAML quoted key with an indented block', '"password":\n  - demo\nport: 1', '"password":\n  [PASSWORD_1]\nport: 1'],
  ['JSON value on the line after its key', '{\n  "password":\n    "demo",\n  "next": 1\n}', '{\n  "password":\n    "[PASSWORD_1]",\n  "next": 1\n}'],
  ['placeholder prefix does not exempt the value', 'password=[PASSWORD_1]suffix', 'password=[PASSWORD_2]'],
  ['YAML block list', 'api_keys:\n  - demo-one\n  - "demo two"\nport: 1', 'api_keys:\n  [SECRET_1]\nport: 1'],
  ['YAML list after a comment', 'api_keys: # rotated\n  - demo-one\n  - demo-two\nport: 1', 'api_keys: # rotated\n  [SECRET_1]\nport: 1'],
  ['YAML multiline quoted list item', 'tokens:\n  - "first\n    second"\nport: 1', 'tokens:\n  [TOKEN_1]\nport: 1'],
  ['YAML nested mapping', 'auth:\n  enabled: true\n  provider: google\nport: 1', 'auth:\n  [TOKEN_1]\nport: 1'],
  ['YAML flow mapping under a plain key', 'creds: {user: bob, password: hunter2}', 'creds: {user: bob, password: [PASSWORD_1]}'],
  ['object literal in a log line', "login {user: 'bob', password: 'hunter two'}", "login {user: 'bob', password: '[PASSWORD_1]'}"],
  ['JSON array', '{"api_keys": ["demo-one", "demo-two"], "n": 1}', '{"api_keys": [SECRET_1], "n": 1}'],
  ['JSON object', '{"auth": {\n  "enabled": true\n}, "n": 1}', '{"auth": [TOKEN_1], "n": 1}'],
  ['long quoted JSON value', `{"token":"${'A1b2'.repeat(1500)}"}`, '{"token":"[TOKEN_1]"}'],
  ['scalar cookie field', '{"cookie":"opaque-session-value"}', '{"cookie":"[TOKEN_1]"}'],
  ['padded scalar cookie field, JSON and YAML', '{"cookie":"ZGVtbw=="}\ncookie: ZGVtbw==', '{"cookie":"[TOKEN_1]"}\ncookie: [TOKEN_1]'],
  ['exact detector match names the located value', 'api_key=AKIAIOSFODNN7EXAMPLE', 'api_key=[AWS_KEY_1]'],
  ['detector overlapping a located value is masked with it', 'ok token=4111 1111 1111 1111 done', 'ok token=[TOKEN_1] done'],
  ['detector inside a value is absorbed', 'password="a@b.com extra"', 'password="[PASSWORD_1]"'],
  ['high-entropy value under a plain key', 'checksum=Zk3pQ9vL2mX8rT5wY7bN4cH6jF1dS0aGeUiOqWzR', 'checksum=[TOKEN_1]'],
];

const HTTP_CASES = [
  ['bearer JWT keeps the scheme', `Authorization: Bearer ${JWT}`, 'Authorization: Bearer [JWT_1]'],
  ['opaque bearer mid-line', 'DEBUG Authorization: Bearer opaque-token-123', 'DEBUG Authorization: Bearer [TOKEN_1]'],
  ['a header inside a JSON log string with an escaped quote', '{"message":"X-Api-Key: abc\\"tail"}', '{"message":"X-Api-Key: [TOKEN_1]"}'],
  ['curl header', `curl -H "X-Api-Key: k123" https://api.test`, 'curl -H "X-Api-Key: [TOKEN_1]" https://api.test'],
  ['multiline Authorization field in a list item', '- Authorization: |\n    Bearer demo\n  port: 1', '- Authorization: |\n    [TOKEN_1]\n  port: 1'],
  ['multiline Authorization field', 'Authorization: |\n  Bearer demo\nport: 1', 'Authorization: |\n  [TOKEN_1]\nport: 1'],
  ['authorization-named keys are sensitive, author is not', 'authorization_code=abc123\nAUTHOR=x', 'authorization_code=[TOKEN_1]\nAUTHOR=x'],
  ['basic auth', 'Authorization: Basic dXNlcjpwYXNz', 'Authorization: Basic [PASSWORD_1]'],
  ['cookie keeps names', 'Cookie: sessionid=abc; theme=dark', 'Cookie: sessionid=[TOKEN_1]; theme=[TOKEN_2]'],
  ['set-cookie keeps attributes', 'Set-Cookie: sessionid=abc123; Path=/; HttpOnly', 'Set-Cookie: sessionid=[TOKEN_1]; Path=/; HttpOnly'],
  ['header inside a dict', `headers={'Authorization': 'Bearer ${JWT}'}`, "headers={'Authorization': 'Bearer [JWT_1]'}"],
  ['URL under sensitive key is masked whole', 'TOKEN=https://x.test/reset/abc', 'TOKEN=[TOKEN_1]'],
  ['URL with credentials under sensitive key is masked whole', 'TOKEN=https://demo:pw@example.test/reset/opaque', 'TOKEN=[TOKEN_1]'],
  ['an apostrophe inside a URL password', "DATABASE_URL=postgres://user:p'ass@db.example.test/app", 'DATABASE_URL=postgres://user:[PASSWORD_1]@db.example.test/app'],
  ['credentials in a nested URL do not exempt the outer value', 'TOKEN=https://example.test/reset/opaque?next=redis://u:pw@cache/0', 'TOKEN=[TOKEN_1]'],
  ['a literal URL password is masked', 'postgres://u:null@db/x', 'postgres://u:[PASSWORD_1]@db/x'],
  ['a 32-hex username outside a DSN key is not a DSN', 'TOKEN=https://0123456789abcdef0123456789abcdef@example.test/reset/opaque', 'TOKEN=[TOKEN_1]'],
  ['a re-pasted connection string keeps its host', 'SESSION_REDIS_URL=redis://:[PASSWORD_1]@cache:6379/0\nSENTRY_DSN=https://[TOKEN_1]@o1.ingest.sentry.io/2', 'SESSION_REDIS_URL=redis://:[PASSWORD_1]@cache:6379/0\nSENTRY_DSN=https://[TOKEN_1]@o1.ingest.sentry.io/2'],
  ['connection string under sensitive key masks the password', 'SESSION_REDIS_URL=redis://:pw@cache:6379/0', 'SESSION_REDIS_URL=redis://:[PASSWORD_1]@cache:6379/0'],
  ['Sentry DSN key', 'dsn https://8f2c1e9a7b3d4c5e6f708192a3b4c5d6@o1.ingest.sentry.io/2', 'dsn https://[TOKEN_1]@o1.ingest.sentry.io/2'],
  ['query param in a relative request target', 'GET /callback?code=sample&page=2 HTTP/1.1', 'GET /callback?code=[TOKEN_1]&page=2 HTTP/1.1'],
  ['a sensitive query value runs through a second ?', 'GET /cb?code=part1?part2&x=1 HTTP/1.1', 'GET /cb?code=[TOKEN_1]&x=1 HTTP/1.1'],
  ['sensitive query value keeps its commas', 'GET /cb?access_token=demo,more&limit=1 HTTP/1.1', 'GET /cb?access_token=[TOKEN_1]&limit=1 HTTP/1.1'],
  ['each URL in a minified JSON line keeps its own params', '{"first":"/a?page=1","next":"/callback?code=demo"}', '{"first":"/a?page=1","next":"/callback?code=[TOKEN_1]"}'],
  ["an apostrophe inside a bare path doesn't open a quote", "GET /O'Brien/cb?token=abc'def&x=3 HTTP/1.1", 'GET /O\'Brien/cb?token=[TOKEN_1]&x=3 HTTP/1.1'],
  ["a quote in a bare request target is part of the value", "GET /track?token=abc'def&x=3 HTTP/1.1", 'GET /track?token=[TOKEN_1]&x=3 HTTP/1.1'],
  ['a quoted URL ends its query value at the quote', `{"url": "https://x.test/cb?token=abc", "n": 1}\n<a href='/x?page=1&token=def'>go</a>`, `{"url": "https://x.test/cb?token=[TOKEN_1]", "n": 1}\n<a href='/x?page=1&token=[TOKEN_2]'>go</a>`],
  ['connection URL with its credential rule off is masked by the key rule', 'SESSION_REDIS_URL=redis://:demo@cache/0', 'SESSION_REDIS_URL=[TOKEN_1]', { enabledTypes: ['TOKEN'] }],
];

test('structured values: keys stay, values are masked whole', () => runCases(STRUCTURED_CASES));

test('HTTP and URLs', () => runCases(HTTP_CASES));

// Pasting scrubbed output again (a new session) must leave it as it is.
test('re-scrubbing output changes nothing', () => {
  const fixtures = ['mockup2.log', 'env.production', 'config.json', 'config.yaml'].map((name) => {
    const out = fixture(`${name}.expected`);
    return [name, out, out];
  });
  const outputs = [...STRUCTURED_CASES, ...HTTP_CASES].map(([name, , expected, opts]) => [name, expected, expected, opts]);
  runCases([...fixtures, ...outputs]);
  // A custom pattern must not match inside the placeholders it produced.
  const digits = { customPatterns: [{ source: '[0-9]+', type: 'CUSTOM_1' }] };
  assert.equal(scrub(scrub('ref 123', digits), digits), 'ref [CUSTOM_1_1]');
});

// Windows line endings must mask exactly the same values.
test('CRLF input masks the same values', () => {
  const crlf = (s) => s.replaceAll('\n', '\r\n');
  const multiline = [...STRUCTURED_CASES, ...HTTP_CASES].filter(([, input]) => input.includes('\n'));
  runCases(multiline.map(([name, input, expected, opts]) => [`${name} (CRLF)`, crlf(input), crlf(expected), opts]));
});

test('standalone detectors', () => {
  runCases([
    ['PGP private key block', `key:\n${PGP}\nend`, 'key:\n[SECRET_1]\nend'],
    ['truncated private key masks to the end', 'key:\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\nkqhkiG9w0BAQEF', 'key:\n[SECRET_1]'],
    ['JWT with a long signature', `t ${JWT}${'x'.repeat(5000)} end`, 't [JWT_1] end'],
    ['GitHub token', `using ${GITHUB} for CI`, 'using [TOKEN_1] for CI'],
    ['Slack token', `slack ${SLACK}`, 'slack [TOKEN_1]'],
    ['Stripe live key', `charge with ${STRIPE}`, 'charge with [SECRET_1]'],
    ['Google API key', `maps ${GOOGLE}`, 'maps [SECRET_1]'],
    ['Xendit key', `xendit ${XENDIT}`, 'xendit [SECRET_1]'],
    ['Midtrans server key, alone and naming a located value', `midtrans ${MIDTRANS}\napi_key=SB-${MIDTRANS}`, 'midtrans [SECRET_1]\napi_key=[SECRET_2]'],
    ['AWS access key in prose', 'key AKIAIOSFODNN7EXAMPLE leaked', 'key [AWS_KEY_1] leaked'],
    ['NPWP formatted', 'npwp 01.234.567.8-901.234', 'npwp [NPWP_1]'],
    ['NPWP digits next to npwp', 'npwp=012345678901234', 'npwp=[NPWP_1]'],
    ['luhn-valid 16 digits are a card', 'pan 4111111111111111', 'pan [CARD_1]'],
    ['E.164 phone', 'call +1 415 555 2671 now', 'call [PHONE_1] now'],
    ['Indonesian mobile', 'hp 081234567890', 'hp [PHONE_1]'],
    ['public IPv6', 'from 2001:db8:85a3::8a2e:370:7334', 'from [IP_1]'],
    ['a disabled parent category leaves inner rules running', 'auth:\n  password: example', 'auth:\n  password: [PASSWORD_1]', { enabledTypes: ['PASSWORD'] }],
    ['private IP when enabled', 'host 10.20.1.15', 'host [IP_1]', { includePrivateIps: true }],
    ['IPv6 loopback when enabled', 'host ::1 up', 'host [IP_1] up', { includePrivateIps: true }],
    ['NAME when enabled', 'customer: Budi Santoso paid, Bapak Agus Salim', 'customer: [NAME_1] paid, Bapak [NAME_2]', { enabledTypes: ALL_TYPES }],
  ]);
});

test('a PEM block across the 1 MB offset is masked whole', () => {
  const before = 'x'.repeat(1_000_000 - 30) + '\n';
  const out = scrub(`${before}${PEM}\ntail`);
  assert.equal(out, `${before}[SECRET_1]\ntail`);
});

test('negatives are left alone', () => {
  const cases = [
    '2026-12-09T14:02:11.123Z INFO started in 12:30:45',
    '[09/Dec/2026:14:02:11 +0700] "GET /health" 200',
    'ts=1765288931123 at=20261209140211',
    'request_id=550e8400-e29b-41d4-a716-446655440000',
    'order ORD-20261209-000123 and INV/2026/12/000123, ticket #100234',
    'commit 3f786850e387550fdab836ed7e6dc881de23001b sha=3f786850e387550fdab836ed7e6dc881de23001b',
    'ref=3174051213900002',
    'version=1.2.3.4',
    'SESSION_TIMEOUT=30',
    'SESSION_COOKIE_NAME=sessionid',
    'AUTHOR=x',
    'password: null\ntoken=***\nsecret=[PASSWORD_1]\napi_key=<redacted>',
    'The quick brown fox jumps over the lazy dog; release 2.0 shipped on Monday.',
    'connect 10.20.1.15:5432 and 192.168.1.1 and 127.0.0.1 and fe80::1 and ::1',
    'Authorization: Bearer [JWT_1]\nCookie: sessionid=[TOKEN_1]',
    'db:\n  name: orders\n  script: |\n    echo hi',
    'api_keys: [SECRET_1]\ncfg api_keys=[SECRET_2] ok',
    'mac aa:bb:cc:dd:ee:ff',
  ];
  for (const input of cases) assert.equal(scrub(input), input);
});

test('session keeps placeholders stable', () => {
  const session = createSession();
  const a = sanitize('from bob@example.com and amy@example.com', {}, session);
  assert.equal(a.output, 'from [EMAIL_1] and [EMAIL_2]');

  const b = sanitize('to amy@example.com cc carl@example.com via 10.0.0.1', { includePrivateIps: true }, session);
  assert.equal(b.output, 'to [EMAIL_2] cc [EMAIL_3] via [IP_1]');

  const c = sanitize('amy@example.com 10.0.0.1', { enabledTypes: ['EMAIL'] }, session);
  assert.equal(c.output, '[EMAIL_2] 10.0.0.1');
});

test('placeholders already in the input keep their numbers', () => {
  const r = sanitize('[EMAIL_1] forwarded by alice@example.com, [IP_4] seen');
  assert.equal(r.output, '[EMAIL_1] forwarded by [EMAIL_2], [IP_4] seen');
});

test('counts match the emitted placeholders', () => {
  for (const name of ['mockup2.log', 'env.production']) {
    const r = sanitize(fixture(name));
    const tally = {};
    for (const [start, end, type] of r.segments) {
      assert.match(r.output.slice(start, end), new RegExp(`^\\[${type}_\\d+\\]$`));
      tally[type] = (tally[type] || 0) + 1;
    }
    assert.deepEqual(r.replacementCountsByType, tally, name);
  }
});

// Runs in a child process so a runaway regex fails the test at the deadline
// instead of hanging it. Speed itself is measured by `npm run bench`.
test('regex safety: large and pathological inputs complete', () => {
  const workload = fileURLToPath(new URL('./helpers/regex-safety-workload.mjs', import.meta.url));
  const r = spawnSync(process.execPath, [workload], { timeout: 30_000, encoding: 'utf8' });
  assert.equal(r.signal, null, 'timed out');
  assert.equal(r.status, 0, r.stderr);
});

test('custom patterns merge with built-in spans, in one step or two', () => {
  const text = 'order=ORD-12345 token=ORD-99999abc ref ORD-12345 user=a@b.co';
  const customPatterns = [{ source: 'ORD-\\d{5}', type: 'CUSTOM_1' }];
  // A match inside a key-name value is masked with it, never twice, and an
  // exact match keeps the key-name rule's type.
  assert.equal(scrub(text, { customPatterns }), 'order=[CUSTOM_1_1] token=[TOKEN_1] ref [CUSTOM_1_1] user=[EMAIL_1]');
  const exact = sanitize('password=sample', { customPatterns: [{ source: 'sample', type: 'CUSTOM_1' }] });
  assert.deepEqual([exact.output, exact.replacementCountsByType], ['password=[PASSWORD_1]', { PASSWORD: 1 }]);
  // The app runs each pattern alone (built-ins off), then passes its spans to the main run.
  const extraMatches = findSpans(text, { enabledTypes: [], customPatterns });
  assert.deepEqual(findSpans(text, { extraMatches }), findSpans(text, { customPatterns }));
});
