/* Build-plan checker, not a build system, signature or provenance attestor. */
import {types} from 'node:util';
const h40=/^[a-f0-9]{40}$/, h64=/^[a-f0-9]{64}$/;
function fail(why) { throw new TypeError(why); }
function exact(x,keys) {
  // Caller-supplied proxies can run code inside getPrototypeOf, ownKeys, and
  // getOwnPropertyDescriptor traps during what should be data-only validation.
  // Deny them (including revoked proxies) before ANY reflective operation.
  if(!x || typeof x!=='object' || types.isProxy(x) || Array.isArray(x) ||
     Object.getPrototypeOf(x)!==Object.prototype) fail('object required');
  const ds=Object.getOwnPropertyDescriptors(x);
  // Compare actual own keys, not joined strings: symbols and delimiter-based
  // key aliases are never part of the versioned manifest shape.
  const names=Reflect.ownKeys(ds);
  if(names.length!==keys.length ||
     names.some(name=>typeof name!=='string' || !keys.includes(name)))
    fail('unknown/missing keys');
  for(const name of names)
    if(!Object.hasOwn(ds[name],'value') || !ds[name].enumerable)
      fail('accessor or hidden field denied');
}
export function parseManifest(raw) {
  if(typeof raw!=='string' || !raw || Buffer.byteLength(raw,'utf8')>8192)
    fail('manifest size');
  const obj=JSON.parse(raw);
  if(JSON.stringify(obj)!==raw) fail('duplicate or noncanonical JSON');
  return obj;
}
/** Strict byte-level plan entrypoint; classification is never signing or
 * provenance evidence, even when every field has the required shape. */
export function assessCanonicalPlan(raw) {
  try {
    return examinePlan(parseManifest(raw));
  } catch (error) {
    return {classification:'INVALID',reason:
      error instanceof Error ? error.message : 'bad manifest'};
  }
}
export function examinePlan(plan) {
  try {
    exact(plan,['schema','target','abi','source','compiler','delivery','permissions']);
    if(plan.schema!=='attolang.atto-xp.build-plan/1') fail('wrong schema');
    if(!['ios-arm64','android-arm64'].includes(plan.target)) fail('unsupported target');
    exact(plan.abi,['major','minor']);
    if(plan.abi.major!==1 || plan.abi.minor!==0) fail('unreviewed ABI version');
    exact(plan.source,['entry','commit','tree','fixtureSha256']);
    if(typeof plan.source.entry!=='string' ||
       !/^(src|apps)\/[a-z][a-z0-9_/-]*\.atto$/.test(plan.source.entry) ||
       plan.source.entry.includes('//') || plan.source.entry.includes('/../') ||
       !h40.test(plan.source.commit) || !h40.test(plan.source.tree) ||
       !h64.test(plan.source.fixtureSha256)) fail('untrusted .atto entry/source');
    exact(plan.compiler,['backend','sourceCommit','binarySha256']);
    if(plan.compiler.backend!=='llvm' ||
       !h40.test(plan.compiler.sourceCommit) ||
       !h64.test(plan.compiler.binarySha256)) fail('compiler provenance shape');
    exact(plan.delivery,['kind','downloadedExecutableCode','signatureRequired']);
    if(plan.delivery.kind!=='bundled-aot' ||
       plan.delivery.downloadedExecutableCode!==false ||
       plan.delivery.signatureRequired!==true)
      fail('unsafe feature delivery');
    exact(plan.permissions,['network','camera','location']);
    for(const value of Object.values(plan.permissions))
      if(typeof value!=='boolean') fail('invalid permission declaration');
    return {classification:'PLAN_SHAPE_VALID_UNAUTHENTICATED'};
  } catch(e) {
    return {classification:'INVALID',reason:e instanceof Error?e.message:'bad manifest'};
  }
}
