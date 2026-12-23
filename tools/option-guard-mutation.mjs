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
const mutants = [
  {label:'OPTIONS_PROXY', guard:'types.isProxy(opt) || ', replacement:'',
   expected:'not ok 2 - Proxy-backed option record is rejected BEFORE ownKeys/reflection traps'},
  {label:'ROOTS_PROXY', guard:'types.isProxy(roots) ||', replacement:'',
   expected:'not ok 3 - Proxy-backed treeShakeRoots is rejected BEFORE element/length traps'},
  {label:'OPTIONS_SYMBOL', guard:'Reflect.ownKeys(opt)', replacement:'Object.keys(opt)',
   expected:'not ok 5 - extra Symbol keys on option records and root arrays reject'},
  {label:'ROOTS_SYMBOL', guard:'Reflect.ownKeys(rootDescriptors)',
   replacement:'Object.keys(rootDescriptors)',
   expected:'not ok 5 - extra Symbol keys on option records and root arrays reject'},
  {label:'REQUEST_PROXY', guard:'types.isProxy(args) ||', replacement:'',
   expected:'not ok 8 - outer closure-request Proxy is denied before any reflection or get traps'},
  {label:'REQUEST_SYMBOL', guard:'Reflect.ownKeys(argDescriptors)', replacement:'Object.keys(argDescriptors)',
   expected:'not ok 10 - top-level request hidden Symbol fields cannot pass own-key admission'}
];
for (const mutant of mutants) {
  assert.equal(original.split(mutant.guard).length, 2,
    `expected one live production ${mutant.label} source guard`);
  const dir = await mkdtemp(join(tmpdir(),'attoxp-options-mutant-'));
  try {
    await mkdir(join(dir,'lib'));
    await mkdir(join(dir,'tests'));
    await writeFile(join(dir,'lib/input_closure.mjs'),
      original.replace(mutant.guard, mutant.replacement));
    await writeFile(join(dir,'tests/input_closure_options_boundary.test.mjs'),testSource);
    const result=spawnSync(process.execPath,
      ['--test',join(dir,'tests/input_closure_options_boundary.test.mjs')],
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
