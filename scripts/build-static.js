const fs = require("node:fs/promises");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const publicDirectory = path.join(root, "public");
const outputDirectory = path.join(root, "dist");
const assets = ["index.html", "app.css", "app.js", "supabase-config.js", "cryptoDeadDrop.js", "useGcLife.js", "calculateDmVibe.js", "invite.html"];

async function build() {
  await fs.rm(outputDirectory, { recursive: true, force: true });
  await fs.mkdir(outputDirectory, { recursive: true });
  for (const asset of assets) {
    await fs.copyFile(path.join(publicDirectory, asset), path.join(outputDirectory, asset));
  }
}

build().catch((error) => {
  console.error(`Static build failed: ${error.message}`);
  process.exitCode = 1;
});
