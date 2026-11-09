import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync, mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {inspectInputClosure} from '../lib/input_closure.mjs';

const moduleSource=readFileSync(new URL('../lib/input_closure.mjs',import.meta.url),'utf8');
const nodeGate="\nconst report=inspectInputClosure({root:process.argv[1],entry:process.argv[2]});\nprocess.stdout.write(JSON.stringify(report,null,2)+'\\n');\n";
function setup(t) {
  const root=mkdtempSync(join(tmpdir(),'attoxp-bridge-'));
  t.after(()=>rmSync(root,{force:true,recursive:true}));
  const put=(name,value)=>{const dest=join(root,name);mkdirSync(dirname(dest),{recursive:true});writeFileSync(dest,value);};
  put('apps/counter/main.atto','import module ui from "../../vendor/attoxp/ui";\nimport module strings from "./strings";\n');
  put('apps/counter/strings.axp','title = "Ready"\n');
  put('apps/counter/strings.atto','define module strings as\nend\n');
  put('vendor/attoxp/ui.atto','import module util from "./util";\n');
  put('vendor/attoxp/util.atto','define module util as\nend\n');
  return {root,put};
}
function snapshot(root) {
  return spawnSync(process.execPath,['--input-type=module','--eval',moduleSource+nodeGate,
    '--',root,'apps/counter/main.atto'], {encoding:'utf8',timeout:5000,
    env:{...process.env,NODE_OPTIONS:'',NODE_PATH:''}});
}
test('embedded verifier executes as Node ESM with canonical arguments',t=>{
  const {root}=setup(t);
  const child=snapshot(root);
  assert.equal(child.status,0,child.stderr);
  const report=JSON.parse(child.stdout);
  assert.equal(report.schema,'attolang.atto-xp.compiler-input-closure/1');
  assert.equal(report.classification,'LOCAL_UNAUTHENTICATED_NOT_CERTIFIED');
  assert.equal(child.stdout,JSON.stringify(inspectInputClosure({root,entry:'apps/counter/main.atto'}),null,2)+'\n');
});
test('preflight and postflight detect transitive import mutation',t=>{
  const {root,put}=setup(t);
  const before=snapshot(root);
  assert.equal(before.status,0,before.stderr);
  put('vendor/attoxp/util.atto','define module util as\nfnc changed(): int { return 17; }\nend\n');
  const after=snapshot(root);
  assert.equal(after.status,0,after.stderr);
  assert.notEqual(after.stdout,before.stdout);
  assert.notEqual(JSON.parse(after.stdout).closureSha256,JSON.parse(before.stdout).closureSha256);
});
test('byte-exact build-plan sidecar changes when generator input changes',t=>{
  const {root,put}=setup(t);
  const stored=snapshot(root).stdout;
  put('apps/counter/strings.axp','title = "Modified"\n');
  const observed=snapshot(root);
  assert.equal(observed.status,0,observed.stderr);
  assert.notEqual(stored,observed.stdout);
});
test('missing transitively imported module exits nonzero with no report',t=>{
  const {root,put}=setup(t);
  put('vendor/attoxp/ui.atto','import module deleted from "./deleted";\n');
  const result=snapshot(root);
  assert.notEqual(result.status,0);
  assert.equal(result.stdout,'');
  assert.match(result.stderr,/ATTOXP_INPUT_CLOSURE_DENIED/);
});
test('missing generated strings rejects input before compiling',t=>{
  const {root}=setup(t);
  rmSync(join(root,'apps/counter/strings.atto'));
  const result=snapshot(root);
  assert.notEqual(result.status,0);
  assert.equal(result.stdout,'');
  assert.match(result.stderr,/strings\.axp exists without generated strings\.atto/);
});
test('out-of-root import exits nonzero with no report',t=>{
  const {root,put}=setup(t);
  put('apps/counter/main.atto','import module evil from "../../../other-repo/secrets";\n');
  const result=snapshot(root);
  assert.notEqual(result.status,0);
  assert.equal(result.stdout,'');
  assert.match(result.stderr,/ATTOXP_INPUT_CLOSURE_DENIED/);
});
