import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, mkdirSync, writeFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {inspectInputClosure} from '../lib/input_closure.mjs';

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'attoxp-options-'));
  t.after(() => rmSync(root, {force:true, recursive:true}));
  mkdirSync(join(root,'apps/counter'), {recursive:true});
  writeFileSync(join(root,'apps/counter/main.atto'), 'define module counter as\nend\n');
  const scan = compilerOptions => inspectInputClosure({
    root, entry:'apps/counter/main.atto', compilerOptions
  });
  const valid = () => ({backend:'llvm', target:'host', treeShakeRoots:['axp_guest_init']});
  return {scan, valid, root};
}

test('canonical owned-data compiler options remain local, stable and nonpromoting', t => {
  const {scan, valid} = fixture(t);
  const a = scan(valid());
  assert.equal(a.classification, 'LOCAL_UNAUTHENTICATED_NOT_CERTIFIED');
  assert.equal(scan(valid()).closureSha256,a.closureSha256);
  assert.notEqual(scan({...valid(),target:'ios-sim'}).closureSha256,a.closureSha256);
});

test('Proxy-backed option record is rejected BEFORE ownKeys/reflection traps', t => {
  const {scan,valid} = fixture(t);
  let traps = 0;
  const opts = new Proxy(valid(), {
    ownKeys() {traps++;throw Error('option ownKeys trap');},
    getPrototypeOf() {traps++;throw Error('option prototype trap');},
    get() {traps++;throw Error('option value trap');}
  });
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(traps,0);
});

test('Proxy-backed treeShakeRoots is rejected BEFORE element/length traps', t => {
  const {scan,valid} = fixture(t);
  let traps = 0;
  const opts=valid();
  opts.treeShakeRoots=new Proxy(opts.treeShakeRoots, {
    get() {traps++;throw Error('roots getter trap');},
    ownKeys() {traps++;throw Error('roots ownKeys trap');},
    getPrototypeOf() {traps++;throw Error('roots prototype trap');}
  });
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(traps,0);
});

test('accessor options are denied without executing getters', t => {
  const {scan,valid} = fixture(t);
  let reads=0;
  const opts=valid();
  Object.defineProperty(opts,'target',{get(){reads++;throw Error('target getter');}});
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(reads,0);
});

test('extra Symbol keys on option records and root arrays reject', t => {
  const {scan,valid}=fixture(t);
  const opts=valid();
  Object.defineProperty(opts,Symbol('hidden'),{value:true});
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
  const other=valid();
  Object.defineProperty(other.treeShakeRoots,Symbol('hidden'),{value:true});
  assert.throws(() => scan(other),/ATTOXP_INPUT_CLOSURE_DENIED/);
});

test('sparse root arrays reject instead of hashing missing values', t => {
  const {scan,valid}=fixture(t);
  const opts=valid();
  opts.treeShakeRoots.length=2;
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
});

test('root-array accessors are denied without executing getters', t => {
  const {scan,valid}=fixture(t);
  let reads=0;
  const opts=valid();
  Object.defineProperty(opts.treeShakeRoots,0,{get(){reads++;throw Error('root getter');}});
  assert.throws(() => scan(opts),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(reads,0);
});

test('outer closure-request Proxy is denied before any reflection or get traps', t => {
  const {root} = fixture(t);
  let traps=0;
  const request = new Proxy({root,entry:'apps/counter/main.atto'}, {
    get() {traps++;throw Error('top level get trap');},
    ownKeys() {traps++;throw Error('top level ownKeys trap');},
    getPrototypeOf() {traps++;throw Error('top level prototype trap');}
  });
  assert.throws(() => inspectInputClosure(request),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(traps,0);
});

test('top-level request accessors fail before executing a getter', t => {
  fixture(t);
  let reads=0;
  const request={root:'/unused',entry:'apps/counter/main.atto'};
  Object.defineProperty(request,'root',{get(){reads++;throw Error('request root getter');}});
  assert.throws(() => inspectInputClosure(request),/ATTOXP_INPUT_CLOSURE_DENIED/);
  assert.equal(reads,0);
});

test('top-level request hidden Symbol fields cannot pass own-key admission', t => {
  const {root}=fixture(t);
  const request={root,entry:'apps/counter/main.atto'};
  Object.defineProperty(request,Symbol('extra'),{value:1});
  assert.throws(() => inspectInputClosure(request),/ATTOXP_INPUT_CLOSURE_DENIED/);
});
