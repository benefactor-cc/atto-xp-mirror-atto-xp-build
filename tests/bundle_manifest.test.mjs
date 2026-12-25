import test from 'node:test';
import assert from 'node:assert/strict';
import {parseManifest,examinePlan,assessCanonicalPlan} from '../lib/bundle_manifest.mjs';
const forty='a'.repeat(40),sixtyfour='b'.repeat(64);
const valid=()=>({
  schema:'attolang.atto-xp.build-plan/1',target:'ios-arm64',abi:{major:1,minor:0},
  source:{entry:'src/counter.atto',commit:forty,tree:forty,fixtureSha256:sixtyfour},
  compiler:{backend:'llvm',sourceCommit:forty,binarySha256:sixtyfour},
  delivery:{kind:'bundled-aot',downloadedExecutableCode:false,signatureRequired:true},
  permissions:{network:false,camera:false,location:false}
});
test('build plan is only a shape check, never a release approval',()=>{
  assert.equal(examinePlan(valid()).classification,'PLAN_SHAPE_VALID_UNAUTHENTICATED');
});
test('noncanonical/duplicate JSON manifest rejected',()=>{
  const v=JSON.stringify(valid());
  assert.deepEqual(parseManifest(v),valid());
  assert.throws(()=>parseManifest(v.replace('"major":1','"major":1,"major":2')));
  assert.throws(()=>parseManifest(v+'\n'));
});
test('untrusted code sources, versions and artifact claims fail closed',()=>{
  for(const edit of [
    r=>r.abi.major=2,
    r=>r.abi.minor=1,
    r=>r.target='web',
    r=>r.source.entry='../etc/evil.atto',
    r=>r.source.entry='src/evil.ores',
    r=>r.source.entry='src/../evil.atto',
    r=>r.source.fixtureSha256='0',
    r=>r.compiler.backend='unknown',
    r=>r.compiler.binarySha256=null,
    r=>r.delivery.kind='remote-jit',
    r=>r.delivery.downloadedExecutableCode=true,
    r=>r.delivery.signatureRequired=false,
    r=>r.permissions.camera='true',
    r=>r.unauthorizedFlag=true
  ]) { const plan=valid();edit(plan);
    assert.equal(examinePlan(plan).classification,'INVALID');
  }
});
test('canonical plan admission rejects ambiguous bytes before shape checking',()=>{
  const raw=JSON.stringify(valid());
  assert.equal(assessCanonicalPlan(raw).classification,'PLAN_SHAPE_VALID_UNAUTHENTICATED');
  assert.equal(assessCanonicalPlan(raw+'\\n').classification,'INVALID');
  assert.equal(assessCanonicalPlan(raw.replace('"major":1','"major":1,"major":1')).classification,'INVALID');
  assert.equal(assessCanonicalPlan(JSON.stringify({...valid(),target:'desktop'})).classification,'INVALID');
  assert.equal(assessCanonicalPlan('{"__proto__":1}').classification,'INVALID');
});
test('accessors or inherited grant fields are not trusted',()=>{
  const plan=valid(); let invoked=0;
  Object.defineProperty(plan,'target',{enumerable:true,get(){invoked++;return 'ios-arm64';}});
  assert.equal(examinePlan(plan).classification,'INVALID');
  assert.equal(invoked,0);
  assert.equal(examinePlan(Object.create(valid())).classification,'INVALID');
});
