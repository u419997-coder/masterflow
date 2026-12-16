const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const root = path.join(__dirname, "..");
const html = fs.readFileSync(path.join(root, "public", "index.html"), "utf8");
const server = fs.readFileSync(path.join(root, "src", "server.js"), "utf8");
const schema = fs.readFileSync(path.join(root, "prisma", "schema.prisma"), "utf8");
const failures = [];
const assert = (ok, message) => { if (!ok) failures.push(message); };

const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
assert(scripts.length === 1, "Expected one inline application script");
assert(/<script\s+nonce="__CSP_NONCE__">/.test(html), "Application script must carry the CSP nonce placeholder");
assert(!/emulatorToolbar|devicePreview|demoRoleSwitch|preview-phone|preview-tablet/.test(html), "Device/role emulator UI must not ship");
assert(/\.nav>button\.hidden\{display:none!important\}/.test(html), "Mobile nav must preserve hidden navigation items");
if (scripts.length === 1) {
  try { new vm.Script(scripts[0][1], { filename: "public/index.html:inline-script" }); }
  catch (error) { failures.push(`Inline application JavaScript does not parse: ${error.message}`); }
}
assert(/scriptSrcAttr:\s*\["'none'"\]/.test(server), "CSP must prohibit inline event-handler attributes");
assert(/nonce-\$\{res\.locals\.cspNonce\}/.test(server), "CSP must use per-response script nonce");
assert(/identifyImage\(/.test(server), "Upload route must validate actual image signature");
assert(/companyId:\s*req\.user\.companyId/.test(server), "Server must scope data access to the signed-in company");
assert(/model Company/.test(schema) && /model Lead/.test(schema) && /model Order/.test(schema), "Core domain schema is incomplete");
assert(/approvalMethod String\?/.test(schema) && /agreedAmount Decimal\?/.test(schema), "Verbal approval provenance/amount must be persisted");
assert(/CANCELLED/.test(schema) && /cancelReason String\?/.test(schema), "Order cancellation must preserve its reason");
assert(/api\/leads\/:id\/approve/.test(server) && /approvalMethod: "VERBAL"/.test(server), "Verbal approval endpoint is missing");
assert(/confirmed: z\.literal\(true/.test(server), "Direct order creation must require an explicit confirmation");
assert(/id="orderAgreementConfirmed" type="checkbox" required/.test(html), "Direct order form must collect explicit client-agreement confirmation");
assert(/tx\.client\.upsert/.test(server) && /clientId: client\.id/.test(server), "Direct orders must be linked to a canonical company client record");
assert(/const normalized=body\.phone\.replace\(\/\\D\/g/.test(html), "Demo mode must reuse clients by normalized phone number");
assert(/totalCost:Number\(lead\.agreedAmount\|\|0\)/.test(html), "Verbal agreed amount must carry into demo order conversion");
assert(!/db push && npm start/.test(fs.readFileSync(path.join(root, "docker-compose.yml"), "utf8")), "Database schema must not mutate on every app restart");
const sw = fs.readFileSync(path.join(root, "public", "sw.js"), "utf8");
assert(/request\.mode === "navigate"/.test(sw) && /offline\.html/.test(sw), "Offline navigation must use a static offline page");
assert(!/cache\.put\(request/.test(sw.slice(sw.indexOf("if (request.mode"), sw.indexOf("event.respondWith(fetch(request)"))), "Navigation HTML must not be cached with a reusable CSP nonce");

if (failures.length) {
  console.error("Release smoke check FAILED:");
  for (const failure of failures) console.error(` - ${failure}`);
  process.exitCode = 1;
} else {
  console.log("Release smoke check passed.");
}
