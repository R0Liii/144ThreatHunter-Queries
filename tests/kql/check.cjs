// Static binding only. Never contact an Azure workspace or run the submitted text as JavaScript.
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const path = require('node:path');
const schema = require('./schemas.json');
const base = path.dirname(require.resolve('@kusto/language-service-next'));
for (const file of ['bridge.js', 'Kusto.Language.Bridge.js']) {
  vm.runInThisContext(fs.readFileSync(path.join(base,file),'utf8'), {filename:file});
}
const {KustoCode, GlobalState, Symbols} = globalThis.Kusto.Language;
function analyze(source, names) {
  const tables = names.map(name => {
    if (!Object.hasOwn(schema,name)) throw new Error('Missing schema for ' + name);
    const fields = Object.entries(schema[name]).map(([col,type]) => col + ':' + type);
    return new Symbols.TableSymbol.$ctor7(name,'(' + fields.join(',') + ')','');
  });
  const db = new Symbols.DatabaseSymbol.ctor('Fixture', tables);
  const code = KustoCode.ParseAndAnalyze(source, GlobalState.Default.WithDatabase(db));
  const errors = code.GetDiagnostics();
  return Array.from({length:errors.Count}, (_, index) => {
    const d = errors.getItem(index);
    return d.Code + ' ' + d.Message;
  });
}
assert.deepEqual(analyze('DeviceProcessEvents | project FileName', ['DeviceProcessEvents']), []);
assert.ok(analyze('DeviceProcessEvents | project MissingSyntheticField', ['DeviceProcessEvents']).length);
assert.ok(analyze('DeviceProcessEvents | where (', ['DeviceProcessEvents']).length);
const queries = JSON.parse(fs.readFileSync(0,'utf8'));
assert.ok(queries.length);
for (const {id, kql, tables} of queries) {
  const errors = analyze(kql, tables);
  console.log(id, errors.length ? errors.join('\n') : 'OK');
  if (errors.length) process.exitCode = 1;
}
