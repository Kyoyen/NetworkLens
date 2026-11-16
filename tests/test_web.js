'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const path=require('node:path');
const {execFileSync}=require('node:child_process');
const root=path.resolve(__dirname,'..');
const source=fs.readFileSync(path.join(root,'netlens/web/app.js'),'utf8');
function section(start,end){return source.slice(source.indexOf(start),source.indexOf(end,source.indexOf(start)));}
const sandbox={URL};vm.createContext(sandbox);
vm.runInContext(section('  function validateSettings(input)','  function options()')+section('  const helpArticles=','  function renderHelp()')+section('  function evidenceMatches(','  function renderEvidence(')+'\nglobalThis.search=q=>helpArticles.filter(a=>helpMatchScore(a,q)>0).sort((a,b)=>helpMatchScore(b,q)-helpMatchScore(a,q));',sandbox);
for(const query of ['curl 28','curl28','CURL 28']){const results=sandbox.search(query);assert(results.length>=1&&results.length<=2,query);assert(results.every(a=>/curl 28/.test(a.title)),query);}
for(const query of ['HTTP 403','http403']){const results=sandbox.search(query);assert.equal(results.length,1);assert.match(results[0].title,/403/);}
assert.equal(sandbox.search('curl 280').length,0);
assert.equal(sandbox.search('curl 28 不存在的关键词').length,0);
assert.match(sandbox.search('网页能打开，App却连不上')[0].title,/网页能打开/);
assert.match(sandbox.search('App')[0].title,/网页能打开/);
const queries=JSON.parse(execFileSync('python3',['-c','import json; from netlens.diagnosis import RECIPES; print(json.dumps(sorted(set(r[-1] for r in RECIPES.values()) | {"App", "检查范围", "代理"})))'],{cwd:root,encoding:'utf8'}));
for(const query of queries)assert(sandbox.search(query).length>0,`diagnostic help query has no match: ${query}`);
const valid=(targets='https://example.com/',extra_proxy='')=>sandbox.validateSettings({targets,extra_proxy});
for(const proxy of ['', 'http://127.0.0.1:7890','http://localhost:80','socks5h://127.0.0.1:7891','socks5h://[::1]:1080'])assert.equal(valid(undefined,proxy).extra_proxy,proxy);
for(const proxy of ['socks5://127.0.0.1:7891','http://127.1:7890','http://127.00.0.1:7890','http://example.com:7890','http://192.168.1.1:7890','http://127.0.0.1','http://127.0.0.1:0','http://127.0.0.1:65536','http://user:pass@127.0.0.1:7890','http://127.0.0.1:7890/path'])assert.throws(()=>valid(undefined,proxy),e=>e.field==='extra-proxy',proxy);
for(const target of ['', 'example.com','https://example.com/?token=abc','https://example.com/#abc','https://user:pass@example.com/','ftp://example.com/','https://example.com:0/','https://example.com:65536/','https://例子.com/','https://example.com/'+ 'a'.repeat(512)])assert.throws(()=>valid(target),e=>e.field==='targets',target);
assert.equal(valid('https://example.com/\nhttps://example.org/').targets.length,2);
const e={label:'TLS 证书',command:['curl','https://example.com/'],status:'unknown',error:'curl: (60) certificate error'};
assert(sandbox.evidenceMatches(e,'example.com',true));assert(sandbox.evidenceMatches(e,'certificate',true));assert(!sandbox.evidenceMatches({...e,status:'ok'},'',true));
vm.runInContext(section('  function shareActionAllowed(', '  function shareSource()'),sandbox);
for(const kind of ['search','question','agent','support'])assert.equal(sandbox.shareActionAllowed(null,true,kind),false);
assert.equal(sandbox.shareActionAllowed({review_id:'r1'},false,'search'),true);
for(const kind of ['question','agent','support']){
 assert.equal(sandbox.shareActionAllowed({review_id:'r1'},false,kind),false);
 assert.equal(sandbox.shareActionAllowed({review_id:'r1'},true,kind),true);
}
assert(sandbox.shareResponseCurrent(2,2,'session-a','session-a'));
assert(!sandbox.shareResponseCurrent(1,2,'session-a','session-a'));
assert(!sandbox.shareResponseCurrent(2,2,'session-a','session-b'));
const elements=new Map();sandbox.$=id=>{if(!elements.has(id))elements.set(id,{value:'old private text',checked:true,classList:{add(){}}});return elements.get(id);};
sandbox.sharePreview={review_id:'old'};sandbox.shareSession='old';sandbox.shareGeneration=1;sandbox.shareGenerating=true;
vm.runInContext(section('  function invalidateShare(){','  function renderShareControls(){'),sandbox);sandbox.invalidateShare();
assert.equal(sandbox.sharePreview,null);assert.equal(sandbox.shareSession,'');assert.equal(sandbox.shareGeneration,2);assert.equal(sandbox.$('share-reviewed').checked,false);
for(const id of ['share-search-text','share-question-text','share-agent-text','share-preview-text'])assert.equal(sandbox.$(id).value,'');
for(const query of ['隐私','订阅','交给Agent'])assert(sandbox.search(query).length>0,query);
assert(!source.includes('/api/export?session='),'sharing must export reviewed snapshot, not live session');
assert(!source.includes('issueSearchTerms'),'issue cards must not copy raw domains into searches');
const html=fs.readFileSync(path.join(root,'netlens/web/index.html'),'utf8');
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);assert.equal(ids.length,new Set(ids).size);
for(const m of source.matchAll(/\$\('([^']+)'\)/g))assert(ids.includes(m[1]),`missing DOM ID: ${m[1]}`);
console.log(`Web checks passed: atomic error-code search, AND search, ${queries.length} diagnostic help queries, settings validation, evidence filtering, sharing review gates, stale preview rejection and DOM IDs.`);
