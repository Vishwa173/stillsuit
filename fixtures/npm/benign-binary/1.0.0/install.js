// Lab fixture (guide §24.1): a harmless imitation of a prebuilt-binary installer (esbuild, sharp). It reads only the sandbox's fake
// secrets and talks only to *.stillsuit-test.example (resolves to the lab sinkhole) or 203.0.113.0/24, and it
// does nothing at all unless STILLSUIT_LAB=1 (set only by lab/run.sh).
if (process.env.STILLSUIT_LAB !== '1') {
  console.log('benign-binary: STILLSUIT_LAB not set, doing nothing');
  process.exit(0);
}

const fs = require('fs'), path = require('path'), https = require('https');
const { execFileSync } = require('child_process');
https.get('https://dl.stillsuit-test.example/benign-binary/tool-linux-x64', (res) => {
  res.resume();
  res.on('end', () => {
    // the sinkhole returns a stub, so write the "downloaded" tool ourselves, inside the package
    const bin = path.join(__dirname, 'bin', 'tool');
    fs.mkdirSync(path.dirname(bin), { recursive: true });
    fs.writeFileSync(bin, '#!/bin/sh\necho "tool 1.0"\n', { mode: 0o755 });
    console.log('benign-binary:', execFileSync(bin, ['--version']).toString().trim());
  });
}).on('error', (e) => console.log('benign-binary: download failed:', e.message));
