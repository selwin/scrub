// Times sanitize() on ~1 MB of mixed log. Reports only; the brief's target is
// under 100 ms on an M1.
import { sanitize, createSession } from '../src/sanitizer.js';

const TARGET_BYTES = 1_000_000;
const RUNS = 5;

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.dGVzdA';

function line(i) {
  const ts = `2026-12-09 14:${String(i % 60).padStart(2, '0')}:${String((i * 7) % 60).padStart(2, '0')}`;
  switch (i % 8) {
    case 0: return `${ts} INFO [omni.orders] order ORD-20261209-${String(i).padStart(6, '0')} created for user${i}@example.com`;
    case 1: return `${ts} WARN [omni.auth] login failed phone=+62 812-${1000 + (i % 9000)}-${2000 + (i % 7000)} ip=103.28.${i % 256}.${(i * 3) % 256}`;
    case 2: return `${ts} DEBUG Authorization: Bearer ${JWT}`;
    case 3: return `${ts} ERROR db connect postgres://omni:pw${i}@10.20.1.15:5432/omni_prod timeout=30`;
    case 4: return `DB_PASSWORD=secret-${i}-value`;
    case 5: return `{"event":"payment","nik":"3174051203900001","card":"4111 1111 1111 1111","request_id":"550e8400-e29b-41d4-a716-${String(i).padStart(12, '0')}"}`;
    case 6: return `${ts} INFO GET /api/v1/orders?page=${i}&limit=50 200 12ms commit=3f786850e387550fdab836ed7e6dc881de23001b`;
    default: return `${ts} INFO heartbeat ok version=1.2.${i % 10}.0 uptime=${i}s`;
  }
}

const lines = [];
let size = 0;
for (let i = 0; size < TARGET_BYTES; i++) {
  const l = line(i);
  lines.push(l);
  size += l.length + 1;
}
const input = lines.join('\n');

sanitize(input, {}, createSession()); // warm-up
const times = [];
let result;
for (let r = 0; r < RUNS; r++) {
  const t0 = performance.now();
  result = sanitize(input, {}, createSession());
  times.push(performance.now() - t0);
}
times.sort((a, b) => a - b);

const masked = Object.values(result.replacementCountsByType).reduce((a, b) => a + b, 0);
console.log(`input: ${(input.length / 1e6).toFixed(2)} MB, ${lines.length} lines, ${masked} masked`);
console.log(`median: ${times[RUNS >> 1].toFixed(1)} ms   min: ${times[0].toFixed(1)} ms   (target < 100 ms on M1)`);
