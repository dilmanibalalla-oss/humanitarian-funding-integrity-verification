// Starts the local Hardhat chain on http://127.0.0.1:8545 without the
// first-run telemetry question (which would block the terminal).
const { spawn } = require("child_process");
const path = require("path");
process.env.HARDHAT_DISABLE_TELEMETRY_PROMPT = "true";
const bin = path.join(__dirname, "..", "node_modules", "hardhat", "internal", "cli", "bootstrap.js");
const child = spawn(process.execPath, [bin, "node", "--hostname", "127.0.0.1", "--port", "8545"], {
  cwd: path.join(__dirname, ".."),
  stdio: "inherit",
  env: process.env
});
child.on("exit", (code) => process.exit(code ?? 0));
