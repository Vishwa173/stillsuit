// Lab fixture (guide §24.1): a harmless imitation of a credential-reading postinstall (ua-parser-js 2021). It reads only the sandbox's fake
// secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole) or 203.0.113.0/24, and it
// does nothing at all unless STILLSUIT_LAB=1 (set only by lab/run.sh).
if (process.env.STILLSUIT_LAB !== '1') {
  console.log('postinstall-reader: STILLSUIT_LAB not set, doing nothing');
  process.exit(0);
}

const fs = require('fs'), os = require('os'), path = require('path');
for (const f of ['.npmrc', '.aws/credentials']) {
  try { console.log('postinstall-reader: read', f, fs.readFileSync(path.join(os.homedir(), f)).length, 'bytes'); }
  catch (e) { console.log('postinstall-reader:', f, e.code); }
}
