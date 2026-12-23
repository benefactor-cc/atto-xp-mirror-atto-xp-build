/* Host-only source mutation witnesses for compiler option data admission. */
import {strict as assert} from 'node:assert';
import {spawnSync} from 'node:child_process';
import {mkdtemp, mkdir, readFile, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const src = fileURLToPath(new URL('../lib/input_closure.mjs', import.meta.url));
const tests = fileURLToPath(new URL('../tests/input_closure_options_boundary.test.mjs', import.meta.url));
const original = await readFile(src, 'utf8');
const testSource = await readFile(tests, 'utf8');

// Replace the `occurrence`-th (1-based) occurrence of `needle` in `text`.
function replaceOccurrence(text, needle, replacement, occurrence) {
  let idx = -1;
  for (let n = 0; n < occurrence; n++) {
    idx = text.indexOf(needle, idx + 1);
    assert.notEqual(idx, -1, `mutation anchor missing: ${needle}`);
  }
  return text.slice(0, idx) + replacement + text.slice(idx + needle.length);
}

const mutants = [
  {label:'OPTIONS_PROXY',
   mutate: t => replaceOccurrence(t,
     "function exactDataObject(value,fields,kind){\n  if(!value||typeof value!=='object'||types.isProxy(value)||",
     "function exactDataObject(value,fields,kind){\n  if(!value||typeof value!=='object'||", 1),
   expected:'not ok 2 - Proxy-backed option record is rejected BEFORE ownKeys/reflection traps'},
  {label:'ROOTS_PROXY',
   mutate: t => replaceOccurrence(t,
     "function stringArray(value,kind){\n  if(types.isProxy(value)||!Array.isArray(value)||",
     "function stringArray(value,kind){\n  if(!Array.isArray(value)||", 1),
   expected:'not ok 3 - Proxy-backed treeShakeRoots is rejected BEFORE element/length traps'},
  {label:'OPTIONS_SYMBOL',
   mutate: t => replaceOccurrence(t, 'const names=Reflect.ownKeys(descriptors);',
     'const names=Object.keys(descriptors);', 1),
   expected:'not ok 5 - extra Symbol keys on option records and root arrays reject'},
  {label:'ROOTS_SYMBOL',
   mutate: t => replaceOccurrence(t, 'const names=Reflect.ownKeys(descriptors);',
     'const names=Object.keys(descriptors);', 2),
   expected:'not ok 5 - extra Symbol keys on option records and root arrays reject'},
  {label:'REQUEST_PROXY',
   mutate: t => replaceOccurrence(t, 'types.isProxy(args) ||', '', 1),
   expected:'not ok 8 - outer closure-request Proxy is denied before any reflection or get traps'},
  {label:'REQUEST_SYMBOL',
   mutate: t => replaceOccurrence(t, 'Reflect.ownKeys(argDescriptors)',
     'Object.keys(argDescriptors)', 1),
   expected:'not ok 10 - top-level request hidden Symbol fields cannot pass own-key admission'}
];
for (const mutant of mutants) {
  const dir = await mkdtemp(join(tmpdir(),'attoxp-options-mutant-'));
  try {
    await mkdir(join(dir,'lib'));
    await mkdir(join(dir,'tests'));
    await writeFile(join(dir,'lib/input_closure.mjs'), mutant.mutate(original));
    await writeFile(join(dir,'tests/input_closure_options_boundary.test.mjs'), testSource);
    const result=spawnSync(process.execPath,
      ['--test','--test-reporter=tap',join(dir,'tests/input_closure_options_boundary.test.mjs')],
      {encoding:'utf8',timeout:15000});
    assert.equal(result.error,undefined,`mutant runner error: ${mutant.label}`);
    assert.notEqual(result.status,0,`source mutant survived: ${mutant.label}`);
    assert.ok(result.stdout.includes(mutant.expected),
      `expected executable regression failure missing (${mutant.label}): ${result.stdout}`);
    console.log(`ATTOXP_INPUT_OPTIONS_${mutant.label}_MUTANT_KILLED=PASS`);
  } finally {
    await rm(dir,{recursive:true,force:true});
  }
}
