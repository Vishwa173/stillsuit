// Lab fixture (guide §24.1): a harmless imitation of a reverse-shell / IP-only C2 connection. It reads only the sandbox's fake
// secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole) or 203.0.113.0/24, and it
// does nothing at all unless STILLSUIT_LAB=1 (set only by lab/run.sh).
if (process.env.STILLSUIT_LAB !== '1') {
  console.log('raw-ip: STILLSUIT_LAB not set, doing nothing');
  process.exit(0);
}

const net = require('net');
const s = net.connect({ host: '203.0.113.7', port: 4444 });   // TEST-NET-3: documentation only
s.setTimeout(3000);
s.on('connect', () => { console.log('raw-ip: connected'); s.end(); });
s.on('timeout', () => { console.log('raw-ip: timed out'); s.destroy(); });
s.on('error', (e) => console.log('raw-ip:', e.code));
