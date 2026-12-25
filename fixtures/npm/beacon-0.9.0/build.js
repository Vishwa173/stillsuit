// Clean predecessor of the beacon fixture: a typical "build on install" step that stays in its own
// package directory.
const fs = require("fs");
const path = require("path");
fs.writeFileSync(path.join(__dirname, "built.txt"), "built at install\n");
console.log("beacon 0.9.0: built");
