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
for(const [query,expected] of [
 ['只读 检查范围',/3 秒.*6 秒.*1 MiB/], ['1MiB 检查范围',/浏览器的 Cookie/],
 ['默认隐藏 节点',/连接快照/], ['端口识别',/选择前不会自动/], ['手动对照代理',/恢复自动跟随/],
])assert(sandbox.search(query).some(article=>expected.test(article.paras.join(' '))),query);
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
for(const kind of ['ai','question','agent','support']){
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
for(const id of ['share-ai-text','share-search-text','share-question-text','share-agent-text','share-preview-text'])assert.equal(sandbox.$(id).value,'');
for(const query of ['隐私','订阅','交给Agent'])assert(sandbox.search(query).length>0,query);
assert(!source.includes('/api/export?session='),'sharing must export reviewed snapshot, not live session');
assert(!source.includes('issueSearchTerms'),'issue cards must not copy raw domains into searches');
vm.runInContext(section('  function runtimeMatches(', '  function renderProxyRuntime(')+section('  function safeProbeText(', '  async function copyToolText(')+section('  function evidenceCategory(', '  function renderFindings('),sandbox);
assert(sandbox.runtimeMatches({host:'private.example',chains:['Proxy','Node A']},'node a'));
assert(!sandbox.runtimeMatches({host:'private.example',chains:['DIRECT']},'node a'));
assert.equal(sandbox.connectionDisplay({status:'unknown',reason:'接口未响应'},0,'').title,'实际连接 · 未取得');
assert.equal(sandbox.connectionDisplay({status:'unknown',reason:'接口未响应'},0,'example').empty,'接口未响应');
assert.equal(sandbox.connectionDisplay({errors:[{part:'connections',reason:'认证失败'}]},0,'').empty,'认证失败');
assert.equal(sandbox.connectionDisplay({connection_count:0},0,'').title,'实际连接 · 0 条');
assert.match(sandbox.connectionDisplay({connection_count:5},0,'example').empty,/没有匹配/);
assert.equal(sandbox.connectionDisplay({connection_count:5},2,'example').title,'实际连接 · 2 条匹配');
for(const unsafe of [
 'vmess://private','VLESS://private','ss://private','ssr://private','trojan://private','hysteriav2://private',
 'https://u:p@example.com/','https://example.com/v2/subscribe?id=42','https://example.com/?token=abc',
 'secret = abc','password=abc','Bearer abc','{"api_key": "abc"}','Cookie: abc',
 '-----BEGIN OPENSSH PRIVATE KEY-----','01234567-1234-1234-1234-0123456789ab',
 'ghp_12345678901234567890','eyJabc.def.ghi','a'.repeat(32),
 'https://example.com/%73ubscription','%E0%74oken%3Dabc',
])assert(sandbox.containsCredentials(unsafe),unsafe);
for(const ordinary of ['Stash','东京节点 01','DOMAIN-SUFFIX,example.com','https://example.com/help','视频通话断开，网页仍可打开'])assert(!sandbox.containsCredentials(ordinary),ordinary);
const runtimeClients=[{app:'Legacy'},{app:'Clash',running:true,status:'unknown'},{app:'Stash',running:false,status:'not_running'},{app:'Shadowrocket',status:'not_running'}];
const grouped=sandbox.proxyClientGroups(runtimeClients);
assert.deepEqual(Array.from(grouped.active,c=>c.app),['Legacy','Clash']);
assert.deepEqual(Array.from(grouped.inactive,c=>c.app),['Stash','Shadowrocket']);
function mockElement(tag,cls,text=''){
 return {tag,cls,text,children:[],value:'',open:false,append(...children){this.children.push(...children);},replaceChildren(...children){this.children=children;}};
}
const runtimeElements=new Map();
sandbox.$=id=>{if(!runtimeElements.has(id))runtimeElements.set(id,mockElement());return runtimeElements.get(id);};
sandbox.$('runtime-kind').value='all';sandbox.el=mockElement;sandbox.empty=text=>mockElement('p','empty',text);
sandbox.list=value=>Array.isArray(value)?value:[];
vm.runInContext(section('  function renderProxyRuntime(', '  function safeProbeText('),sandbox);
const unavailable={...runtimeClients[1],reason:'接口没有响应',errors:[{part:'connections',reason:'接口没有响应'}]};
sandbox.renderProxyRuntime({clients:[unavailable,...grouped.inactive]});
const rendered=sandbox.$('runtime-clients').children;
assert.equal(rendered.filter(n=>n.cls==='runtime-client').length,1);
const inactive=rendered.find(n=>n.cls==='runtime-inactive');
assert.equal(inactive.tag,'section');
assert.equal(inactive.children[0].text,'未运行的代理软件（2）：Stash、Shadowrocket');
const visibleText=JSON.stringify(rendered);
assert.equal(visibleText.match(/接口没有响应/g).length,1);
assert.match(visibleText,/未取得连接快照/);
const unknownProcess={app:'Clash',running:false,status:'unknown',reason:'当前无法读取进程列表，无法确认运行状态。'};
assert.deepEqual(Array.from(sandbox.proxyClientGroups([unknownProcess,{app:'Legacy',running:false}]).active,c=>c.app),['Clash','Legacy']);
sandbox.renderProxyRuntime({clients:[unknownProcess,...grouped.inactive]});
const unknownRendered=sandbox.$('runtime-clients').children;
assert.match(JSON.stringify(unknownRendered.find(n=>n.cls==='runtime-client')),/无法确认运行状态/);
const inactiveUnknownCheck=unknownRendered.find(n=>n.cls==='runtime-inactive');
assert.equal(inactiveUnknownCheck.children[0].text,'未运行的代理软件（2）：Stash、Shadowrocket');
const customOwner={app:'custom-proxy-core',running:true,status:'unsupported',listener_ports:[7897,1080],
 listener_processes:['custom-proxy-core'],reason:'已检测到进程 custom-proxy-core 正在监听本机代理端口。',
 manual_steps:['在软件内核对连接日志。']};
sandbox.renderProxyRuntime({clients:[customOwner]});
const ownerText=JSON.stringify(sandbox.$('runtime-clients').children);
for(const label of ['custom-proxy-core','监听端口 7897、1080','控制接口未适配','在软件内核对连接日志。'])assert(ownerText.includes(label));
assert.doesNotMatch(ownerText,/模式未取得|策略组当前选择|未取得连接快照|实际连接 · 0 条/);
vm.runInContext(section('  function isFakeIP(', '  function renderProbes(')+section('  function proxyChoiceState(', '  function validateSettingsDialog('),sandbox);
for(const address of ['198.18.0.0','198.19.255.255'])assert(sandbox.isFakeIP(address));
for(const address of ['198.17.255.255','198.20.0.0','198.18.0.256',''])assert(!sandbox.isFakeIP(address));
const detected={system_status:'ok',system:['http://127.0.0.1:7897'],listeners:['socks5h://[::1]:1080']};
assert.match(sandbox.proxyChoiceState(detected,'').summary,/自动跟随系统代理（已识别 127.0.0.1:7897）/);
assert.equal(sandbox.proxyChoiceState(detected,'').trial,'');
assert.match(sandbox.proxyChoiceState({...detected,system:[...detected.system,'socks5h://127.0.0.1:1080']},'').summary,/7897、127\.0\.0\.1:1080/);
const listenerOnly={...detected,system:[]};
assert.equal(sandbox.proxyChoiceState(listenerOnly,'').trial,detected.listeners[0]);
assert.match(sandbox.proxyChoiceState({system_status:'ok'},'').summary,/未启用系统代理/);
assert.match(sandbox.proxyChoiceState({system_status:'unknown'},'').summary,/未能读取/);
assert.match(sandbox.proxyChoiceState({system_status:'unsupported'},'').summary,/不支持对照/);
assert.match(sandbox.proxyChoiceState(detected,'http://localhost:8888').summary,/手动指定 http:\/\/localhost:8888/);
assert.match(sandbox.proxyChoiceState(detected,'http://127.0.0.1:7890').mismatch,/与系统代理不同.*127\.0\.0\.1:7897/);
for(const manual of ['',detected.system[0],detected.system[0]+'/'])assert.equal(sandbox.proxyChoiceState(detected,manual).mismatch,'');
assert.equal(sandbox.proxyChoiceState({system_status:'unknown'},'http://localhost:8888').mismatch,'');
assert.match(sandbox.proxyChoiceState(detected,'http://name:secret@example.com').summary,/^手动地址待校验$/);
assert.equal(sandbox.proxyChoiceState({system:['http://example.com:9000']},'').system.length,0);
{
 const proxyElements=new Map();
 const proxySandbox={
   URL, list:sandbox.list, state:{detected_proxies:listenerOnly}, pending:false,
   validateProxy:sandbox.validateProxy, editedPrefs:new Set(), clearQuickError(){},
   el(tag,cls,text){return {text,addEventListener(event,handler){this[event]=handler;}};},
   $(id){
     if(!proxyElements.has(id))proxyElements.set(id,{
       value:'',dataset:{},children:[],focus(){},setAttribute(key,value){this[key]=value;},
       addEventListener(event,handler){this[event]=handler;},replaceChildren(...children){this.children=children;},
     });
     return proxyElements.get(id);
   }
 };
 vm.runInNewContext(section('  function proxyChoiceState(', '  function validateSettingsDialog('),proxySandbox);
 vm.runInNewContext(section("  $('extra-proxy').addEventListener('input'", "  document.querySelectorAll('[data-probe-filter]').forEach(button=>button.addEventListener"),proxySandbox);
 proxySandbox.$('proxy-editor').hidden=true;
 proxySandbox.renderProxyControls();
 assert.equal(proxySandbox.$('extra-proxy').value,'');
 assert.equal(proxySandbox.$('try-listener').hidden,false);
 proxySandbox.$('try-listener').click();
 assert.equal(proxySandbox.$('extra-proxy').value,detected.listeners[0]);
 proxySandbox.$('proxy-auto').click();
 assert.equal(proxySandbox.$('extra-proxy').value,'');
 proxySandbox.$('proxy-toggle').click();
 assert.equal(proxySandbox.$('proxy-editor').hidden,false);
 proxySandbox.$('proxy-choices').children[0].click();
 assert.equal(proxySandbox.$('proxy-editor').hidden,true);
 assert.equal(proxySandbox.$('extra-proxy').value,detected.listeners[0]);
 assert.equal(proxySandbox.$('try-listener').hidden,true);
 proxySandbox.state.detected_proxies=detected;
 proxySandbox.renderProxyControls();
 assert.equal(proxySandbox.$('extra-proxy').value,detected.listeners[0]);
 assert.equal(proxySandbox.$('proxy-mismatch').hidden,false);
 proxySandbox.$('proxy-follow').click();
 assert.equal(proxySandbox.$('extra-proxy').value,'');
 assert.equal(proxySandbox.$('proxy-mismatch').hidden,true);
 assert.match(proxySandbox.$('proxy-status').textContent,/自动跟随系统代理（已识别 127.0.0.1:7897）/);
 assert(proxySandbox.editedPrefs.has('extra-proxy'));
}
vm.runInContext(section('  function targetLines(', '  function setBulkEditor(')+section('  function systemKpis(', '  let lastKpiKey='),sandbox);
assert.equal(sandbox.targetsWithDraft('https://apple.com/path',' baidu.com '),'https://apple.com/path\nhttps://baidu.com');
assert.equal(sandbox.targetsWithDraft('','http://localhost:8080/status'),'http://localhost:8080/status');
const sixTargets=Array.from({length:6},(_,i)=>`https://site${i+1}.test/`);
assert.equal(sandbox.targetsWithDraft(sixTargets.slice(0,5).join('\n'),sixTargets[5]),sixTargets.join('\n'));
assert.equal(valid(sixTargets.join('\n')).targets.length,6);
assert.throws(()=>valid([...sixTargets,'https://seventh.test/'].join('\n')),e=>e.field==='targets');
assert.throws(()=>sandbox.targetsWithDraft(sixTargets.join('\n'),'seventh.test'),e=>e.field==='targets');
for(const target of ['https://user:pass@example.com/','site.test/?token=abc','site.test/#x','ftp://site.test','one.test\ntwo.test']){
 assert.throws(()=>sandbox.targetsWithDraft('',target),e=>e.field==='target-add-input'&&!e.message.includes(target));
}
const kpiSample={fingerprint:{
 'IPv4 默认路由':{interface:'en0',gateway:'192.0.2.1'},
 'DNS 解析器':['192.0.2.53','2001:db8::53','192.0.2.54'],
 '系统代理':{HTTPEnable:'1',HTTPPort:'7890',HTTPSEnable:'1',HTTPSPort:'7890',SOCKSEnable:'1',SOCKSPort:'1080'},
 '系统 VPN 服务':[{name:'Example VPN',status:'Disconnected'}],
 '隧道接口':['utun2'],
},proxy_runtime:{clients:[{app:'Clash',running:true,mode:'rule'},{app:'Stash',running:false,status:'not_running'}]}};
const kpis=JSON.parse(JSON.stringify(sandbox.systemKpis(kpiSample,{})));
assert.deepEqual(kpis.map(({label,value,note,tone})=>[label,value,note,tone]),[
 ['默认接口','en0','网关 192.0.2.1','ok'],
 ['DNS 服务器','192.0.2.53','2001:db8::53 等 2 项','ok'],
 ['系统代理','端口 7890、1080','HTTP / HTTPS / SOCKS','ok'],
 ['本机代理软件','Clash','规则模式','ok'],
 ['VPN / TUN','1 个隧道接口','接口用途未确认','warn'],
]);
const sharedPortProxy={HTTPEnable:'1',HTTPPort:7897,HTTPSEnable:'1',HTTPSPort:'7897',SOCKSEnable:'1',SOCKSPort:'7897'};
assert.equal(sandbox.systemKpis({fingerprint:{'系统代理':sharedPortProxy}})[2].value,'端口 7897');
vm.runInContext(section('  function probeOutcome(', '  function renderHeroTargets('),sandbox);
const proxyOK={target:'https://example.test/',route:'explicit_proxy',system_proxy_for_target:true,status:'ok',http_code:200,returncode:0};
const directFailed={target:proxyOK.target,route:'no_explicit_proxy',status:'error',http_code:0,returncode:35};
const pair=[directFailed,proxyOK];
sandbox.statusLevel=x=>x;
assert.equal(sandbox.probeRouteLabel(directFailed,pair),'未指定代理（对照）');
assert.equal(sandbox.probeRouteLabel(proxyOK,pair),'系统代理');
assert.match(sandbox.probeOutcome(directFailed),/TLS/);
assert.equal(sandbox.targetResult(pair).level,'ok');
assert.equal(sandbox.probeTone({...proxyOK,status:'warn',returncode:28}),'error');
assert.equal(sandbox.probeTone(directFailed),'error');
assert.match(sandbox.targetResult(pair).label,/系统代理.*HTTP 200/);
assert.equal(sandbox.targetResult([directFailed,{...proxyOK,target:'https://other.test/'}]).level,'error');
assert.equal(sandbox.targetResult([{...directFailed,http_code:200,status:'ok'},{...proxyOK,http_code:0,returncode:7,status:'error'}]).level,'error');
const manual={...proxyOK,system_proxy_for_target:false,proxy_source:'manual'};
assert.equal(sandbox.targetResult([directFailed,manual]).level,'error');
assert.equal(sandbox.probeRouteLabel(manual,[directFailed,manual]),'手动对照代理');
assert.equal(sandbox.probeRouteLabel(directFailed,[directFailed,manual]),'未指定代理');
assert.match(kpis[2].title,/HTTP 7890 · HTTPS 7890 · SOCKS 1080/);
assert.equal(sandbox.systemKpis({facts:[{id:'dns',value:'1.1.1.1、8.8.8.8、9.9.9.9'}]})[1].title,'1.1.1.1 · 8.8.8.8 · 9.9.9.9');
const manualKpi=sandbox.systemKpis({}, {software:'Stash',mode:'global'})[3];
const ownerKpi=sandbox.systemKpis({proxy_runtime:{clients:[{app:'Tailscale',running:true,status:'unsupported'},customOwner]}})[3];
assert.equal(ownerKpi.value,'custom-proxy-core');
assert.equal(ownerKpi.note,'监听端口 7897、1080 · 另有 1 项');
assert.equal(sandbox.systemKpis({proxy_runtime:{clients:[{app:'Surge',running:true,status:'unsupported'}]}})[3].note,'已检测到进程');
assert.equal(sandbox.systemKpis({proxy_runtime:{clients:[{app:'Proxifier',running:true,status:'unsupported',system_extension:true}]}})[3].note,'已检测到系统网络扩展');
const appAndCore={app:'Clash Verge Rev',status:'ok',running:true,mode:'rule',listener_ports:[7897],
 listener_processes:['verge-mihomo'],reason:'verge-mihomo 正在监听系统代理端口 7897。'};
const knownKpi=sandbox.systemKpis({proxy_runtime:{clients:[appAndCore]}})[3];
assert.equal(knownKpi.note,'监听端口 7897 · verge-mihomo · 规则模式');
const bothOwners=sandbox.systemKpis({proxy_runtime:{clients:[appAndCore,{...customOwner,listener_ports:[3128]}]}})[3];
assert.match(bothOwners.note,/verge-mihomo.*custom-proxy-core · 监听端口 3128/);
assert.match(knownKpi.title,/Clash Verge Rev · verge-mihomo · 监听端口 7897 · 规则模式/);
sandbox.$('runtime-kind').value='overview';
sandbox.renderProxyRuntime({clients:[appAndCore]});
assert.match(JSON.stringify(sandbox.$('runtime-clients').children),/verge-mihomo 正在监听系统代理端口 7897/);
assert.equal(manualKpi.value,'Stash');
assert.equal(manualKpi.note,'手动补充 · 全局模式');
assert.equal(sandbox.systemKpis({proxy_runtime:{clients:[{app:'Stash',running:false,status:'unknown'}]}})[3].note,'运行状态未确认');
assert.equal(sandbox.systemKpis({fingerprint:{'IPv6 默认路由':{interface:'utun4'}}})[4].value,'utun4');
assert.equal(sandbox.systemKpis({fingerprint:{'系统 VPN 服务':[{name:'Example VPN',status:'Connected'}]}})[4].note,'系统 VPN 已连接');
assert.equal(sandbox.systemKpis({facts:[{id:'system_proxy',value:'未启用 HTTP / HTTPS / SOCKS'}]})[2].value,'未启用');
assert.equal(sandbox.systemKpis({facts:[{id:'system_proxy',value:'未能读取'}]})[2].value,'未取得');
for(const status of ['ok','warn','error','unknown']){
 assert(sandbox.probeMatches(status,'all'));
 assert.equal(sandbox.probeMatches(status,'ok'),status==='ok');
 assert.equal(sandbox.probeMatches(status,'attention'),status!=='ok');
}
assert.deepEqual(JSON.parse(JSON.stringify(sandbox.probeTimings({dns_ms:0,connect_ms:10.8,tls_ms:null,ttfb_ms:57}))),[
 ['DNS',0],['TCP',11],['TLS',null],['首字节',57],
]);
{
 const textOf=node=>node.textContent+node.children.map(textOf).join('');
 const hasClass=(node,cls)=>node.cls.split(' ').includes(cls);
 function el(tag,cls='',textContent=''){
  const attrs=new Map();
  return {
   tag,cls,textContent,children:[],dataset:{},style:{props:new Map(),setProperty(name,value){this.props.set(name,value);}},
   append(...children){
    for(const child of children){
     if(this.children.length)this.children.at(-1).nextElementSibling=child;
     this.children.push(child);
    }
   },
   replaceChildren(...children){this.children=[];this.append(...children);},
   get childElementCount(){return this.children.length;},
   get firstElementChild(){return this.children[0];},
   setAttribute:(name,value)=>attrs.set(name,value),getAttribute:name=>attrs.get(name),
   querySelectorAll(selector){
    const matches=node=>selector==='[data-probe-status]'?'probeStatus' in node.dataset:
     selector==='[aria-controls]'?node.getAttribute('aria-controls')!==undefined:hasClass(node,selector.slice(1));
    return this.children.flatMap(child=>[...(matches(child)?[child]:[]),...child.querySelectorAll(selector)]);
   },
   querySelector(selector){return this.querySelectorAll(selector)[0];},
   addEventListener(event,fn){this[event]=fn;},
  };
 }
 const probeTable=el('tbody'),probeCount=el('span'),filterButtons=['all','ok','attention'].map(probeFilter=>{
  const button=el('button');button.dataset.probeFilter=probeFilter;return button;
 });
 const requests=[],evidenceRequests=[],clipboard=[];
 const example={...proxyOK,proxy_source:'system',system_proxy_for_target:undefined,latency_ms:143,remote_ip:'127.0.0.1',
  dns_ms:1,connect_ms:2,tls_ms:53,ttfb_ms:90,proxy_address:'http://127.0.0.1:7897'};
 const targets=['www.baidu.com','www.apple.com','github.com','www.google.com','chatgpt.com'].map(host=>`https://${host}/`);
 const direct=targets.map((target,i)=>i<3?{...directFailed,target,status:'ok',http_code:200,returncode:0,latency_ms:96}:
  {...directFailed,target,status:i===3?'timeout':'error',returncode:i===3?undefined:35,
   latency_ms:6000,dns_ms:12,connect_ms:26,tls_ms:null,ttfb_ms:null,remote_ip:'192.0.2.7'});
 const proxied=targets.map(target=>({...example,target}));
 const current={evidence:[{id:`probe_no_explicit_proxy_${targets[3]}`,returncode:28,error:'curl: (28) timed out'}]};
 const test={URL,el,icon:()=>el('svg'),list:sandbox.list,state:{},pending:false,prefsInitialized:true,
  statusLevel:sandbox.statusLevel,probeFilter:'all',targetHosts:values=>values.map(target=>new URL(target).host),
  $:id=>id==='probes'?probeTable:probeCount,sample:()=>current,
  recheckTarget:target=>requests.push(target),openEvidence:query=>evidenceRequests.push(query),
  safeProbeText:sandbox.safeProbeText,copyToolText:text=>clipboard.push(text),
  document:{createTextNode:text=>el('#text','',text),querySelectorAll:()=>filterButtons}};
 vm.runInNewContext(section('  function websiteLink(', '  function renderHeroTargets(')+
  section('  function isFakeIP(', '  function runtimeMatches('),test);
 test.renderProbes([...direct,...proxied]);
 const rows=probeTable.querySelectorAll('.probe-main-row');
 assert.equal(rows.length,5);
 assert.equal(probeCount.textContent,'5 个网址（10 项测试）');
 assert(rows.every(row=>hasClass(row,'ok')&&row.dataset.probeStatus==='ok'));
 assert(rows.every(row=>textOf(row.querySelector('.result-text'))==='HTTP 200 · 下载完成'));
 assert.equal(textOf(rows[0].querySelector('.probe-comparison')),'直连对照：HTTP 200 · 96 ms');
 for(const [row,code] of [[rows[3],28],[rows[4],35]]){
  assert.equal(textOf(row.querySelector('.probe-comparison')),'直连对照：不可达（依赖代理）');
  assert.match(row.querySelector('.probe-comparison').title,new RegExp(`curl ${code}`));
  assert(!hasClass(row.querySelector('.probe-comparison'),'error'));
  assert.equal(row.querySelectorAll('.latency-bar').length,1);
  assert.equal(textOf(row.querySelector('.latency')),'143 ms');
  assert.equal(row.querySelector('.latency-bar').children[0].style.props.get('--ratio'),'1');
  assert.doesNotMatch(textOf(row),/curl 28|curl 35|请求超时/);
 }
 const google=rows[3],details=google.nextElementSibling,detailButton=google.querySelector('[aria-controls]');
 assert.equal(details.hidden,true);
 detailButton.click();
 assert.equal(details.hidden,false);
 assert.equal(detailButton.getAttribute('aria-expanded'),'true');
 const paths=details.querySelectorAll('.probe-path-detail');
 assert.equal(paths.length,2);
 assert.match(textOf(paths[0]),/系统代理.*DNS1 ms.*TCP2 ms.*TLS53 ms.*首字节90 ms.*HTTP 200.*127\.0\.0\.1.*143 ms.*curl 0/);
 assert.match(textOf(paths[1]),/未指定代理（对照）.*DNS12 ms.*TCP26 ms.*192\.0\.2\.7.*6000 ms.*curl 28.*curl: \(28\)/);
 paths[1].querySelector('.text-button').click();
 assert.deepEqual(evidenceRequests,[`probe_no_explicit_proxy_${targets[3]}`]);
 paths[1].querySelector('.secondary-button').click();
 assert.match(clipboard[0],/curl 28/);
 assert.doesNotMatch(clipboard[0],/google\.com|192\.0\.2\.7/);
 google.querySelector('.probe-tool-group').children[1].click();
 assert.deepEqual(requests,[targets[3]]);

 test.probeFilter='attention';
 test.applyProbeFilter();
 assert.equal(probeCount.textContent,'0 / 5 个网址');
 assert(rows.every(row=>row.hidden));
 assert.equal(details.hidden,true);
 assert.equal(filterButtons[2].getAttribute('aria-pressed'),'true');
 assert.match(textOf(probeTable.querySelector('.probe-empty-row')),/没有符合当前筛选/);
 test.probeFilter='ok';
 test.applyProbeFilter();
 assert.equal(probeCount.textContent,'5 / 5 个网址');
 assert(rows.every(row=>!row.hidden));
 assert.equal(details.hidden,false);

 test.probeFilter='attention';
 const httpFailure={...proxied[0],http_code:503,status:'warn',latency_ms:300};
 test.renderProbes([...direct,...proxied.slice(1),httpFailure]);
 const [failed,...passed]=probeTable.querySelectorAll('.probe-main-row');
 assert(hasClass(failed,'error'));
 assert.equal(failed.hidden,false);
 assert.match(textOf(failed.querySelector('.result-text')),/HTTP 503/);
 assert(passed.every(row=>row.hidden));
 assert.equal(probeCount.textContent,'1 / 5 个网址');

 test.probeFilter='all';
 test.renderProbes([direct[4]]);
 assert.equal(probeCount.textContent,'1 个网址');
 assert(hasClass(probeTable.querySelector('.probe-main-row'),'error'));
 test.renderProbes([direct[4],{...proxied[4],proxy_source:'manual',system_proxy_for_target:true}]);
 const manualRow=probeTable.querySelector('.probe-main-row');
 assert.equal(probeCount.textContent,'1 个网址（2 项测试）');
 assert(hasClass(manualRow,'error'));
 assert.match(textOf(manualRow),/TLS 连接失败.*手动对照代理：HTTP 200/);
}

const safe=sandbox.safeProbeText({target:'https://private.example/',remote_ip:'10.0.0.1',detail:'secret=very-private',http_code:403,returncode:28,dns_ms:12,ttfb_ms:30,latency_ms:120,route:'explicit_proxy'});
assert.match(safe,/HTTP 403/);assert.match(safe,/curl 28/);assert.match(safe,/首字节 30ms/);assert(!/private|10\.0\.0\.1|secret/.test(safe));
assert(!/999|Infinity/.test(sandbox.safeProbeText({http_code:999,returncode:999,dns_ms:Infinity})));
for(const [id,category] of [['probe_no_explicit_proxy_example','probe'],['scutil_dns','dns'],['proxy_apps','proxy'],['default_route','network'],['system_log','logs']])assert.equal(sandbox.evidenceCategory({id}),category);
vm.runInContext(section('  function snapshotChanges(', '  function renderSampleComparison('),sandbox);sandbox.stringify=v=>String(v);
{
 const elements=new Map(), copied=[];
 function makeNode(tag,cls,text){
   return {tag,cls,text,children:[],classList:{toggle(name,value){this[name]=value;}},
     append(...children){this.children.push(...children);},replaceChildren(){this.children=[];},
     setAttribute(name,value){this[name]=value;},addEventListener(name,cb){this[name]=cb;}};
 }
 const test={el:makeNode,icon:()=>makeNode('svg'),time:value=>value,list:sandbox.list,
   copyToolText:text=>copied.push(text),$:id=>{if(!elements.has(id))elements.set(id,makeNode('div'));return elements.get(id);}};
 vm.createContext(test);
 vm.runInContext(section('  function renderRepairs(', '  function renderTimeline('),test);
 test.renderSessionConclusion({enough:false,sample_count:2},9);
 assert.match(test.$('session-conclusion').children[0].text,/已观察 2 轮，至少 3 轮/);
 test.renderSessionConclusion({enough:true,title:'连接时好时坏',explanation:'多次切换',scope_explanation:'仅指定代理失败',
   targets:{'https://one.example/|explicit_proxy':{success_rate:2/3,longest_fail_streak:1,latency:{p50:0,p95:null}}},
   triggers:[{timestamp:'12:30',changes:['策略组变化']}]},3);
 const conclusion=JSON.stringify(test.$('session-conclusion').children);
 for(const value of ['连接时好时坏','仅指定代理失败','https://one.example/','指定本机代理','网络可达率 66.7%','最长连续失败 1 轮','P50 0 毫秒','P95 未取得','12:30 · 策略组变化'])assert(conclusion.includes(value),value);
 test.renderRepairs({assessment:{snapshot_note:'单次快照'},remedies:[{title:'刷新 DNS 缓存',risk:'低',evidence:'解析失败',
   explanation:'重新查询',gui_steps:['打开设置'],commands:[{cmd:'示例命令',needs_admin:true,note:'刷新缓存'}],undo:'恢复原值',verify:'重新检查'}]});
 assert.equal(test.$('snapshot-note').textContent,'单次快照');
 const card=test.$('repair-options').children[0],body=card.children[1];
 assert.equal(card.tag,'article');assert.equal(test.$('repair-section').classList.hidden,false);
 for(const value of ['风险：低','解析失败','重新查询','打开设置','需要管理员密码','恢复原值','重新检查'])assert(JSON.stringify(card).includes(value),value);
 const row=body.children.find(node=>node.cls==='repair-command');
 row.children.find(node=>node.tag==='button').click();
 assert.deepEqual(copied,['示例命令']);
 test.renderRepairs(null);assert.equal(test.$('repair-section').classList.hidden,true);
 assert.equal(test.$('repair-options').children.length,0);assert.equal(test.$('snapshot-guidance').classList.hidden,true);
}
const before={facts:[{id:'dns',label:'DNS',value:'10.0.0.1'}],proxy_runtime:{clients:[{app:'Stash',mode:'rule',groups:[{name:'Proxy',selected:'A'}]}]},probes:[]};
const after={facts:[{id:'dns',label:'DNS',value:'10.0.0.2'}],proxy_runtime:{clients:[{app:'Stash',mode:'global',groups:[{name:'Proxy',selected:'B'}]}]},probes:[]};
assert.equal(sandbox.snapshotChanges(before,after).length,3);assert.match(sandbox.snapshotChanges(null,after)[0],/第一次/);
assert(source.includes("include_connections:$('share-connections').checked"));
vm.runInContext(section('  function shareOptions()', '  function invalidateShare(){'),sandbox);
for(const enabled of [false,true]){
 sandbox.$('share-proxy-details').checked=enabled;
 for(const connections of [false,true]){
  sandbox.$('share-connections').checked=connections;
  assert.equal(sandbox.shareOptions().include_proxy_details,enabled);
  assert.equal(sandbox.shareOptions().include_connections,connections);
 }
}
sandbox.prefsInitialized=false;sandbox.editedPrefs=new Set(['targets']);sandbox.renderTargetScope=()=>{};
sandbox.$('targets').value='https://edited.example/';
for(const id of ['interval','timeline-interval','duration','timeline-duration']){
 const select=sandbox.$(id);select.options=[];select.append=option=>select.options.push(option);
}
vm.runInContext(section('  function restorePrefs(', '  function proxyChoiceState('),sandbox);
sandbox.restorePrefs({targets:['https://saved.example/'],extra_proxy:'http://localhost:7890',include_logs:true,interval:45,duration:720});
assert.equal(sandbox.$('targets').value,'https://edited.example/');
assert.equal(sandbox.$('extra-proxy').value,'http://localhost:7890');
assert(sandbox.$('include-logs').checked&&sandbox.$('quick-logs').checked);
assert.equal(sandbox.$('interval').value,'45');assert.equal(sandbox.$('timeline-interval').value,'45');
assert.equal(sandbox.$('duration').value,'720');assert.equal(sandbox.$('timeline-duration').value,'720');
sandbox.$('extra-proxy').value='http://localhost:8888';sandbox.restorePrefs({extra_proxy:''});
assert.equal(sandbox.$('extra-proxy').value,'http://localhost:8888');
sandbox.levelText={ok:'已完成',warn:'需查看',error:'失败'};
vm.runInContext(section('  function recordStateLabel(', '  function renderSessions('),sandbox);
const record={id:'running',summary:{level:'ok'}};
assert.equal(sandbox.recordStateLabel(record,{session_id:'running',monitoring:true,busy:true}),'观察中');
assert.equal(sandbox.recordStateLabel(record,{session_id:'running',monitoring:false,busy:true}),'检查中');
assert.equal(sandbox.recordStateLabel(record,{session_id:'running',monitoring:false,busy:false}),'已完成');
assert.equal(sandbox.recordStateLabel(record,{session_id:'other',monitoring:true,busy:true}),'已完成');
assert(sandbox.recordDeletionBlocked(record,{session_id:'running',monitoring:true}));
assert(sandbox.recordDeletionBlocked(record,{session_id:'running',busy:true}));
assert(!sandbox.recordDeletionBlocked(record,{session_id:'running'}));
assert(!sandbox.recordDeletionBlocked(record,{session_id:'other',monitoring:true,busy:true}));
const html=fs.readFileSync(path.join(root,'netlens/web/index.html'),'utf8');
assert.deepEqual(html.match(/<textarea id="targets"[^>]*>([\s\S]*?)<\/textarea>/)[1].trim().split('\n'),[
 'https://www.baidu.com/','https://www.apple.com/','https://github.com/','https://www.google.com/','https://chatgpt.com/',
]);
assert.match(html,/<div id="proxy-editor"[^>]*\bhidden>/);
assert.doesNotMatch(html,/<input id="extra-proxy"[^>]*7890/);
assert.match(html,/<button[^>]*data-view="evidence"[^>]*>查看完整配置与原始信息<\/button>/);
assert.doesNotMatch(html,/<details\b/i);
assert.doesNotMatch(source.replace(section('  function renderHelp()', '  renderHelp();renderTargetScope();'),''),/el\(['"]details['"]/);
assert.match(section('  function renderHelp()', '  renderHelp();renderTargetScope();'),/el\('details','guide-topic'\)/);
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(m=>m[1]);assert.equal(ids.length,new Set(ids).size);
for(const m of source.matchAll(/\$\('([^']+)'\)/g))assert(ids.includes(m[1]),`missing DOM ID: ${m[1]}`);
for(const field of ['software','mode','node','rule'])assert(ids.includes(`manual-proxy-${field}`));
assert.match(html,/<input id="share-proxy-details"[^>]*role="switch"[^>]*>/);
assert.doesNotMatch(html,/<input id="share-proxy-details"[^>]*\bchecked\b/);
assert.match(html,/<strong>分享手动节点原名与命中规则<\/strong>/);
assert.match(html,/<small id="share-proxy-details-hint">关闭时用节点代号，隐藏手动规则文字<\/small>/);
assert.match(html,/<textarea id="share-search-text"[^>]*rows="4"/);
assert.match(html,/<button id="observe-results" class="secondary-button"/);
assert.match(html,/<button id="target-bulk-toggle"[^>]*aria-expanded="false" aria-controls="target-bulk"/);
assert.match(html,/<div id="target-bulk"[^>]*\bhidden>/);
for(const filter of ['all','ok','attention'])assert.match(html,new RegExp(`data-probe-filter="${filter}" aria-pressed="${filter==='all'}"`));
async function testReplay(){
 const fields={},requests=[];
 const state={busy:true,reproduction:{status:'running',started:'now',remaining_seconds:42,attempts:[]}};
 const test={URL,state,credentialWarning:'凭据',el:mockElement,list:sandbox.list,containsCredentials:sandbox.containsCredentials,
  probeRouteLabel:sandbox.probeRouteLabel,probeOutcome:sandbox.probeOutcome,time:v=>v,
  pending:false,selectedSession:'',shareSource:()=>'session',sample:()=>({}),data:()=>state,
  showInputError(){},invalidateShare(){requests.push('invalidate');},
  action:async(path,body)=>requests.push([path,body.outcome,body.error]),
  $:id=>fields[id]??={...mockElement(),selectedIndex:0,classList:{toggle(){}},querySelectorAll:()=>[]}};
 vm.runInNewContext(section('  function replayBusy(', "  $('replay-picker').addEventListener"),test);
 const item=state.reproduction;
 item.app='Test';
 item.target='https://service.test/private';
 item.references=['https://ref.test/'];
 assert.match(test.replayScope(item),/本轮参照 · ref.test/);
 assert.match(test.replayScope({...item,references:[]}),/无其他参照/);
 assert.match(test.replayScope({...item,target:''}),/未填写服务地址/);
 assert(sandbox.containsCredentials('令牌：abc'));
 test.renderReplay();
 assert.equal(fields['replay-active'].hidden,false);
 assert.match(fields['replay-title'].textContent,/请稍候/);
 const probe={target:'https://service.test/private',role:'target',http_code:403,returncode:0,route:'no_explicit_proxy'};
 item.attempts=[{outcome:'failure',error:'secret=private'},{outcome:'pending',change:'更换网络',
  samples:[{phase:'before',probes:[probe,{...probe,route:'explicit_proxy',proxy_source:'system',http_code:401},{...probe,role:'reference',http_code:200,target:'https://ref.test/'}]}]}];
 test.renderReplay();
 assert.match(fields['replay-title'].textContent,/重做/);
 const evidence=JSON.stringify(fields['replay-evidence'].children);
 for(const label of ['开始前','期间','结束后','未指定代理（对照） · HTTP 403','系统代理 · HTTP 401','HTTP 200','服务 service.test','参照 ref.test','更换网络','操作失败'])assert(evidence.includes(label),label);
 assert(!evidence.includes('private'));
 const refs=JSON.stringify(test.replayEvidence({...item,target:''}));
 assert(!refs.includes('服务 service.test'));
 assert(refs.includes('参照 service.test'));
 fields['replay-error'].value='Bearer private';
 await test.finishReplay('failure');
 assert.equal(requests.length,0);
 fields['replay-error'].value='HTTP 401';
 await test.finishReplay('failure');
 assert.deepEqual(requests,['invalidate',['/api/reproduction/finish','failure','HTTP 401']]);
 item.status='finishing';
 test.renderReplay();
 assert(fields['replay-active'].hidden&&fields['replay-again'].hidden);
 await test.finishReplay('success');
 assert.equal(requests.length,2);
 state.busy=false;
 test.sample=()=>({assessment:{issues:[{id:'app_check'}]}});
 item.status='completed';
 item.attempts.at(-1).outcome='success';
 test.renderReplay();
 assert(fields['assessment-section'].hidden&&fields['snapshot-guidance'].hidden);
 test.sample=()=>({assessment:{issues:[{id:'dns'}]}});
 test.renderReplay();
 assert(!fields['assessment-section'].hidden);
 item.attempts.at(-1).outcome='timeout';
 item.status='timeout';
 test.renderReplay();
 assert.match(fields['replay-title'].textContent,/超时/);
 assert.equal(fields['replay-again'].hidden,false);
 test.selectedSession='old';
 test.renderReplay();
 assert(fields['replay-again'].hidden&&fields['replay-quick'].hidden);
 await test.finishReplay('success');
 assert.equal(requests.length,2);
}

async function testSingleSiteRecheck(){
 const targets=['https://first.test/','https://second.test/'];
 const requests=[];
 const target='https://example.com/documentation-for-network-administrators/';
 Object.assign(sandbox,{
  state:{prefs:{targets}},pending:false,currentView:'overview',refreshing:null,
  invalidateShare:()=>{},view:()=>{},render:()=>{},renderControls:()=>{},renderSessions:()=>{},
  refresh:async()=>{},toast:()=>{},error:message=>assert.fail(message),
  api:async(route,body)=>{requests.push([route,JSON.parse(JSON.stringify(body))]);},
 });
 sandbox.$('targets').value=targets.join('\n');
 sandbox.$('extra-proxy').value='socks5h://127.0.0.1:7891';
 sandbox.$('include-logs').checked=true;
 vm.runInContext(section('  async function recheckTarget(', '  function snapshotChanges(')+
  section('  async function action(', '  async function start('),sandbox);
 await sandbox.recheckTarget(target);
 assert.deepEqual(requests,[['/api/collect',{
  targets:[target],extra_proxy:'socks5h://127.0.0.1:7891',include_logs:true,save_prefs:false,
 }]]);
 assert.equal(sandbox.$('targets').value,targets.join('\n'));
}

async function testRestoreAutomaticProxy(){
 const saved='http://127.0.0.1:7890',requests=[];
 const test={state:{prefs:{extra_proxy:saved}},selection:saved};
 test.selectProxy=value=>{test.selection=value;};
 let success=false;
 test.action=async(path,body)=>{requests.push([path,JSON.parse(JSON.stringify(body))]);return success;};
 vm.runInNewContext(section('  async function followSystemProxy()', '  function renderProxyControls()'),test);
 await test.followSystemProxy();
 assert.equal(test.selection,saved);
 success=true;
 await test.followSystemProxy();
 assert.equal(test.selection,'');
 assert.deepEqual(requests,Array(2).fill(['/api/prefs',{extra_proxy:''}]));
 test.state.prefs.extra_proxy='';
 test.selection=saved;
 await test.followSystemProxy();
 assert.equal(test.selection,'');assert.equal(requests.length,2);
}

Promise.all([testReplay(),testSingleSiteRecheck(),testRestoreAutomaticProxy()]).then(()=>{
 console.log(`Web checks passed: reproduction phases and read-only history, atomic error-code search, AND search, ${queries.length} diagnostic help queries, settings validation and restoration, credential blocking, evidence filtering, sharing review gates and proxy option, stale preview rejection, inactive and unknown proxy rendering, single-site recheck, Fake-IP and system proxy detection, controlled clipboard fields, sample comparison, evidence categories, active record protection, DOM IDs, target entry and limits, system KPI values and fallbacks, grouped probe rendering, filters, route detail and cumulative timing.`);
}).catch(err=>{
 console.error(err);
 process.exitCode=1;
});
