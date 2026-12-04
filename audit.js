// Local audit only: never changes sanitized output. Input paths passed as argv.
const fs = require('fs');
const policy = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const rules = [];
// Scan each literal independently so nested/overlapping terms are not hidden.
for (const term of policy.terms) rules.push(['sensitive_terms', new RegExp(escape(term), 'g')]);
for (const [i, rule] of policy.rules.entries()) for (const [j, pattern] of rule.patterns.entries()) {
  let regex;
  try { regex = new RegExp(pattern, 'g'); } catch (_) {
    console.error(`RULE_ERROR ${i} ${j} syntax`); process.exit(1);
  }
  if (regex.test('')) { console.error(`RULE_ERROR ${i} ${j} empty`); process.exit(1); }
  rules.push([rule.id, regex]);
}
function scan(text) {
  const counts = new Map();
  for (const [rule, regex] of rules) {
    regex.lastIndex = 0;
    for (const m of text.matchAll(regex)) {
      if (!m[0]) continue;
      const key = JSON.stringify([rule, m[0]]);
      counts.set(key, (counts.get(key) || 0) + 1);
    }
  }
  return counts;
}
if (process.argv.length > 3) {
  const before = scan(fs.readFileSync(process.argv[3], 'utf8'));
  const after = scan(fs.readFileSync(process.argv[4], 'utf8'));
  const result = [];
  for (const key of new Set([...before.keys(), ...after.keys()])) {
    const [rule, original] = JSON.parse(key);
    result.push({rule, original, before: before.get(key)||0, after: after.get(key)||0});
  }
  process.stdout.write(JSON.stringify(result));
}
