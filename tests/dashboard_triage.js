// Offline UI logic checks. Run with node tests/dashboard_triage.js.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../api/static/index.html'), 'utf8');
const script = html.split('<script>')[1].split('</script>')[0];
const nodes = {};
const document = {
  getElementById(id) {
    assert.ok(html.includes(`id="${id}"`), id);
    return nodes[id] ??= {
      value: '', style: {}, addEventListener() {}, classList: { add() {} }
    };
  },
  createElement() {
    return { get innerHTML() { return this.textContent.replaceAll('<', '&lt;').replaceAll('>', '&gt;'); } };
  }
};
const ui = { document, fetch: async () => ({ json: async () => [] }) };
vm.runInNewContext(script, ui);
const counts = { SCORED: 0, BELOW_THRESHOLD: 1, UNSCORED: 0, RULE_ONLY: 1 };
const finding = { triage_status: 'BELOW_THRESHOLD', confidence: 0.12, severity: 'HIGH', detail: '<em>literal</em>' };
const routes = [{ endpoint: '/test', status: 'VULNERABLE', highest_severity: 'HIGH', findings: [finding] }];
const report = { summary: { triage: { state: 'ready', counts } }, routes };
ui.renderScanView({ report });
assert.equal(nodes['kpi-scored'].textContent, '1');
assert.match(nodes['findings-table-body'].innerHTML, /Below threshold · 12.0%/);
assert.match(nodes['findings-table-body'].innerHTML, /&lt;em&gt;literal/);
assert.match(nodes['triage-note'].textContent, /Original severity preserved/);
for (const [state, expected] of [
  ['disabled', /ML disabled/], ['not_configured', /No trusted model/],
  ['digest_mismatch', /checksum mismatch/], ['unavailable', /unavailable/]
]) {
  report.summary.triage = { state, counts: { ...counts, BELOW_THRESHOLD: 0, UNSCORED: 1 } };
  ui.renderScanView({ report });
  assert.match(nodes['triage-note'].textContent, expected);
  assert.equal(nodes['kpi-scored'].textContent, state === 'disabled' ? '—' : '0');
}
report.summary = {};
finding.triage_status = 'LIKELY_FP';
ui.renderScanView({ report, fp_filtered_count: 1 });
assert.match(nodes['triage-note'].textContent, /Legacy report/);
assert.match(nodes['findings-table-body'].innerHTML, /Legacy likely FP/);
ui.renderScanView({});
assert.equal(nodes['triage-note'].textContent, '');
console.log('Dashboard triage checks passed');
