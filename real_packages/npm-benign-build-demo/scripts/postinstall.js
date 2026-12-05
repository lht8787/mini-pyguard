const fs = require("fs");
const path = require("path");

function verifyLocalBuildEnv() {
  const envMode = process.env.NODE_ENV || "development";
  const pkgRaw = fs.readFileSync(path.join(__dirname, "..", "package.json"), "utf8");
  const pkg = JSON.parse(pkgRaw);
  console.log("Prepared " + pkg.name + "@" + pkg.version + " for " + envMode);
}

verifyLocalBuildEnv();
