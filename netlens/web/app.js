'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const token = decodeURIComponent(location.hash.replace(/^#(?:token=)?/, ''));
  let state = {samples: [], events: [], sessions: []}, history = null, selectedSession = '', selectedSample = -1;
  let pending = false, pollTimer, toastTimer, lastRenderKey = '', quitting = false, refreshing = null, sessionRequest = 0, currentView = 'overview', helpCategory = '全部', lastSessionsKey = '';
  let sharePreview=null, shareSession='', shareGeneration=0, shareGenerating=false, shareDownloading=false;
  let prefsInitialized=false, manualSession='', manualKey='', manualEdited=false, deleteCandidate='';
  let probeFilter='all';
  const editedPrefs=new Set();
  const manualFields=['software','mode','node','rule'];
  const levelText = {ok:'已完成', warn:'需查看', error:'失败', unknown:'未确认', timeout:'超时', unavailable:'未取得', info:'信息'};
  const statusLevel = v => ['ok','warn','error'].includes(v) ? v : 'unknown';
  const stringify = v => typeof v === 'string' ? v : (v == null ? '—' : JSON.stringify(v, null, 2));
  const list = value => Array.isArray(value) ? value : [];
  function el(tag, cls, text) {const n=document.createElement(tag);if(cls)n.className=cls;if(text!=null)n.textContent=text;return n;}
  const iconPaths={
    history:'<rect x="4" y="5" width="16" height="16" rx="2"/><path d="M8 3v4m8-4v4M4 10h16M8 14h3m-3 3h7"/>',
    search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',
    globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
    overview:'<rect x="3" y="4" width="18" height="15" rx="2"/><path d="M6 12h3l2-4 3 8 2-4h2"/>',
    timeline:'<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5l3 2"/>',
    evidence:'<path d="M6 3.5h8l4 4V21H6z"/><path d="M14 3.5V8h4M9 12h6M9 16h6"/>',
    guide:'<circle cx="12" cy="12" r="8.5"/><path d="M9.5 9a2.5 2.5 0 0 1 5 .2c0 1.8-2.5 1.9-2.5 3.7M12 16.8h.01"/>',
    collect:'<path d="M20 8a8.5 8.5 0 1 0 .2 7M20 3.5V8h-4.5"/>',
    observe:'<path d="m8 4 12 8-12 8z"/>',
    stop:'<rect x="5" y="5" width="14" height="14" rx="2"/>',
    settings:'<path d="M4 6h16M4 12h16M4 18h16"/><rect x="7" y="3.5" width="3" height="5" rx="1" fill="currentColor" stroke="none"/><rect x="14" y="9.5" width="3" height="5" rx="1" fill="currentColor" stroke="none"/><rect x="8" y="15.5" width="3" height="5" rx="1" fill="currentColor" stroke="none"/>',
    export:'<path d="M12 15V3m-4 4 4-4 4 4M7 10H4v11h16V10h-3"/>',
    check:'<path d="m5 12 4 4L19 6"/>',
    warning:'<path d="M10.2 4.8 3.5 17a2 2 0 0 0 1.8 3h13.4a2 2 0 0 0 1.8-3L13.8 4.8a2 2 0 0 0-3.6 0ZM12 9v4m0 3.5h.01"/>',
    failure:'<circle cx="12" cy="12" r="9"/><path d="M12 7.5v5.5m0 3.5h.01"/>',
    chevron:'<path d="m9 5 7 7-7 7"/>'
  };
  function icon(name){const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('class','icon');svg.setAttribute('aria-hidden','true');svg.innerHTML=iconPaths[name]||iconPaths.chevron;return svg;}
  function notifyNative(){
    if(window.netlensNative)document.documentElement.classList.add('native');
    try{window.webkit?.messageHandlers?.netlens?.postMessage({busy:!!(state.busy||pending),monitoring:!!state.monitoring,view:currentView,hasSamples:list(data()?.samples).length>0,modal:!!document.querySelector('dialog[open]'),contextTitle:selectedSession&&currentView==='overview'?'历史检查':''});}catch(_){}
  }
  function showDialog(id){if(id==='export-dialog'){openShare();return;}if(!$(id).open)$(id).showModal();notifyNative();}
  function closeDialog(id){$(id).close();notifyNative();}
  function empty(text) {return el('p','empty',text);}
  function time(ts, full=false) {if(!ts)return '—';const d=new Date(ts);return Number.isNaN(d.getTime())?String(ts):d.toLocaleString('zh-CN',full?{month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false}:{hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});}
  function dismissToast(){clearTimeout(toastTimer);$('toast').classList.add('hidden');}
  function toast(message) {dismissToast();$('toast').textContent=message;$('toast').classList.remove('hidden');toastTimer=setTimeout(dismissToast,3200);}
  function error(message) {$('error-banner').textContent=stringify(message);$('error-banner').classList.toggle('hidden',!message);}
  async function api(path,body,asBlob=false) {
    const abort=new AbortController(),timer=setTimeout(()=>abort.abort(),45000);
    try {
      const response=await fetch(path,{method:body===undefined?'GET':'POST',headers:{'X-Netlens-Token':token,...(body!==undefined?{'Content-Type':'application/json'}:{})},...(body!==undefined?{body:JSON.stringify(body)}:{}),cache:'no-store',signal:abort.signal});
      if(!response.ok){let text;try{const result=await response.json();text=result?.error||result?.message||`请求失败（${response.status}）`;}catch(_){text=`本地工具返回错误（${response.status}）。`;}throw new Error(stringify(text));}
      return asBlob?await response.blob():await response.json();
    } catch(e) {if(e.name==='AbortError')throw new Error('本地工具 45 秒内未响应，请检查它是否仍在运行。');throw e;} finally {clearTimeout(timer);}
  }
  function data(){return selectedSession?(history||{samples:[],events:[]}):state;}
  function sample(){const samples=list(data()?.samples);return samples.length?samples[selectedSample>=0&&selectedSample<samples.length?selectedSample:samples.length-1]:null;}
  function validateSettings(input){
    const targets=String(input.targets||'').split(/\n/).map(x=>x.trim()).filter(Boolean);
    const fail=(field,message)=>{const e=new Error(message);e.field=field;throw e;};
    if(!targets.length||targets.length>6)fail('targets','请填写 1–6 个网站地址，每行一个。');
    targets.forEach(value=>{let u;try{u=new URL(value);}catch(_){fail('targets',`网站地址无法识别：${value}。请填写完整的 https:// 网址。`);}
      const authority=value.match(/^https?:\/\/([^/]+)/i)?.[1];
      if(value.length>512||/\s/.test(value)||!authority||!/^[A-Za-z0-9.\-:\[\]]+$/.test(authority)||!['http:','https:'].includes(u.protocol)||!u.hostname||u.username||u.password||u.search||u.hash||u.port==='0')fail('targets','网址须使用 http:// 或 https:// 和英文域名／IP 地址，请移除账号、空格、? 参数及 # 片段。');});
    return {...input,targets,extra_proxy:validateProxy(input.extra_proxy)};
  }
  function validateProxy(value){
    const fail=message=>{const e=new Error(message);e.field='extra-proxy';throw e;};
    const proxy=String(value||'').trim();
    if(proxy){let u;try{u=new URL(proxy);}catch(_){fail('本机代理地址无法识别。请填写协议、本机地址和端口。');}
      const rawHost=proxy.match(/^[a-z0-9]+:\/\/(\[[^\]]+\]|[^:/?#]+):/i)?.[1]||'',host=rawHost.toLowerCase().replace(/^\[|\]$/g,''),ipv4=host.split('.'),local=host==='localhost'||host==='::1'||(ipv4.length===4&&ipv4[0]==='127'&&ipv4.every(v=>/^(0|[1-9]\d*)$/.test(v)&&Number(v)<=255)),port=proxy.match(/:(\d+)\/?$/)?.[1];
      if(proxy.length>200||/\s/.test(proxy)||!['http:','socks5h:'].includes(u.protocol)||!local||!port||Number(port)<1||Number(port)>65535||u.username||u.password||!['','/'].includes(u.pathname)||u.search||u.hash)fail('请使用 http:// 或 socks5h://，填写本机地址和端口，并移除账号和密码。');
    }
    return proxy;
  }
  function options(){
    const draft=$('target-add-input').value.trim();
    const targets=draft?targetsWithDraft($('targets').value,draft):$('targets').value;
    const config=validateSettings({targets,extra_proxy:$('extra-proxy').value,include_logs:$('include-logs').checked,interval:Number($('interval').value),duration:Number($('duration').value)});
    if(draft)commitTargets(config.targets);
    return config;
  }
  function restorePrefs(prefs){
    if(prefsInitialized||!prefs)return;
    prefsInitialized=true;
    if(!editedPrefs.has('targets')&&list(prefs.targets).length)$('targets').value=prefs.targets.join('\n');
    if(!editedPrefs.has('extra-proxy')&&typeof prefs.extra_proxy==='string')$('extra-proxy').value=prefs.extra_proxy;
    if(!editedPrefs.has('include-logs')&&typeof prefs.include_logs==='boolean')$('include-logs').checked=$('quick-logs').checked=prefs.include_logs;
    for(const id of ['interval','duration']){
      if(editedPrefs.has(id)||!Number.isInteger(prefs[id]))continue;
      for(const select of [$(id),$(`timeline-${id}`)]){
        const value=String(prefs[id]);
        if(!Array.from(select.options).some(option=>option.value===value)){
          const option=el('option','',`${value} 秒`);option.value=value;select.append(option);
        }
        select.value=value;
      }
    }
    renderTargetScope();
  }
  function proxyChoiceState(detected,manual){
    const localAddress=value=>{
      try{return validateProxy(value);}catch(_){return '';}
    };
    const addresses=values=>[...new Set(list(values).map(localAddress).filter(Boolean))];
    const system=addresses(detected?.system);
    const systemEndpoints=[...new Set(system.map(address=>address.split('://')[1]))].join('、');
    const listeners=addresses(detected?.listeners).filter(address=>!system.includes(address));
    const manualAddress=localAddress(manual);
    let mismatch='';
    if(manualAddress){
      const endpoint=address=>new URL(address).href.replace(/\/$/,'');
      if(system.length&&!system.some(address=>endpoint(address)===endpoint(manualAddress))){
        mismatch=`与系统代理不同（${systemEndpoints}）`;
      }else if(!system.length&&detected?.system_status==='ok'){
        mismatch='当前系统代理未启用';
      }
    }
    let summary='正在读取系统设置…';
    if(manual.trim())summary=manualAddress?`手动指定 ${manualAddress}`:'手动地址待校验';
    else if(system.length)summary=`自动跟随系统代理（已识别 ${systemEndpoints}）`;
    else if(detected?.system_status==='unsupported')summary='自动 · 当前系统代理配置不支持对照';
    else if(detected?.system_status==='unknown')summary='自动 · 未能读取系统代理';
    else if(detected)summary='自动 · 未启用系统代理';
    return {system,listeners,summary,mismatch,trial:!manual.trim()&&!system.length?listeners[0]||'':''};
  }
  function setProxyEditor(open){
    $('proxy-editor').hidden=!open;
    $('proxy-toggle').setAttribute('aria-expanded',String(open));
    $('proxy-toggle').textContent=open?'收起':'切换 / 手动指定';
  }
  function selectProxy(address){
    $('extra-proxy').value=address;
    editedPrefs.add('extra-proxy');
    clearQuickError();
    setProxyEditor(false);
    renderProxyControls();
    $('proxy-toggle').focus();
  }
  async function followSystemProxy(){
    if(state.prefs?.extra_proxy){
      if(!await action('/api/prefs',{extra_proxy:''},'已恢复自动跟随系统代理。'))return;
    }
    selectProxy('');
  }
  function renderProxyControls(){
    const locked=!!(pending||state.busy||state.monitoring);
    const {system,listeners,summary,mismatch,trial}=proxyChoiceState(state.detected_proxies,$('extra-proxy').value);
    $('proxy-status').textContent=`代理：${summary}`;
    $('proxy-mismatch').hidden=!mismatch;
    $('proxy-mismatch-label').textContent=mismatch;
    const tryButton=$('try-listener');
    tryButton.hidden=!trial;
    tryButton.dataset.address=trial;
    tryButton.textContent=trial?`试用监听端口 ${trial.split(':').pop()}`:'';
    tryButton.title=trial;
    for(const button of [tryButton,$('proxy-auto'),$('proxy-follow'),$('proxy-toggle')])button.disabled=locked;
    const choices=$('proxy-choices'),key=JSON.stringify([system,listeners]);
    if(choices.dataset.key!==key){
      choices.dataset.key=key;
      const chip=(address,label)=>{
        const button=el('button','secondary-button',`${label} · ${address}`);
        button.type='button';
        button.addEventListener('click',()=>selectProxy(address));
        return button;
      };
      choices.replaceChildren(...system.map(a=>chip(a,'系统')), ...listeners.map(a=>chip(a,'试用监听端口')));
    }
    for(const button of choices.children)button.disabled=locked;
  }
  function validateSettingsDialog(){
    try{options();showInputError('settings-error','');return true;}
    catch(e){showInputError('settings-error',e.message);markQuickError(e,false);return false;}
  }
  const viewTitles={overview:'当前检查',timeline:'持续观察',history:'检查记录',evidence:'原始信息',guide:'帮助与排查',share:'搜索与求助'};
  function view(name){if(!viewTitles[name])return;if(name!==currentView){dismissToast();deleteCandidate='';}currentView=name;$('main').classList.toggle('overview-workspace',name==='overview');if(name==='history')renderSessions();document.querySelectorAll('.view').forEach(n=>n.classList.toggle('hidden',n.id!==`view-${name}`));document.querySelectorAll('.nav').forEach(n=>{const active=n.dataset.view===name;n.classList.toggle('active',active);if(active)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current');});renderWorkspaceContext();notifyNative();}
  function renderWorkspaceContext(){
    $('workspace-label').textContent=selectedSession&&currentView==='overview'?'历史检查':viewTitles[currentView];
    let context='';
    if(currentView==='share')context='准备可搜索、可转交的检查资料';
    else if(currentView==='guide')context='搜索本地帮助与排查方法';
    else if(currentView==='history')context='按时间回看检查与观察';
    else if(selectedSession){const current=sample();context=current?`历史检查 · ${time(current.timestamp,true)}`:'正在查看历史记录';}
    else if(currentView==='evidence')context=sample()?`采集于 ${time(sample().timestamp,true)}`:'查看系统命令和原始输出';
    else if(currentView==='timeline')context=state.monitoring?'正在记录网络变化':'自动重复检查并保存每次结果';
    else context=state.monitoring?'正在持续观察':'检查本机配置和网站访问';
    $('workspace-context').textContent=context;
  }
  function targetHosts(targets){return [...new Set(list(targets).map(t=>{try{return new URL(t).host;}catch(_){return t;}}))];}
  function targetLines(value){return value.split(/\n/).map(line=>line.trim()).filter(Boolean);}
  function targetsWithDraft(value,draft){
    const address=draft.trim();
    if(!address)return value;
    const url=/^[a-z][a-z\d+.-]*:\/\//i.test(address)?address:`https://${address}`;
    try{if(/\s/.test(url))throw new Error();validateSettings({targets:url});}
    catch(_){const error=new Error('请填写有效的网址，移除账号、空格、链接参数和片段。');error.field='target-add-input';throw error;}
    const targets=targetLines(value);
    if(targets.length>=6){const error=new Error('最多检查 6 个网址，请先移除一个目标。');error.field='targets';throw error;}
    return [...targets,url].join('\n');
  }
  function setBulkEditor(open){
    $('target-bulk').hidden=!open;
    $('target-bulk-toggle').setAttribute('aria-expanded',String(open));
    $('target-bulk-toggle').textContent=open?'收起编辑':'批量编辑';
  }
  function clearQuickError(){
    for(const id of ['targets','target-add-input','extra-proxy'])$(id).removeAttribute('aria-invalid');
    showInputError('quick-error','');
  }
  function markQuickError(error,focus=true){
    clearQuickError();
    showInputError('quick-error',error.message);
    if(!error.field)return;
    if(error.field==='targets')setBulkEditor(true);
    if(error.field==='extra-proxy')setProxyEditor(true);
    $(error.field).setAttribute('aria-invalid','true');
    if(focus)$(error.field).focus();
  }
  function commitTargets(targets){
    $('targets').value=targets.join('\n');
    $('target-add-input').value='';
    editedPrefs.add('targets');
    clearQuickError();
    renderTargetScope();
  }
  function renderTargetScope(){
    const targets=targetLines($('targets').value);
    const chips=targets.slice(0,6).map((target,index)=>{
      let label='待修正网址',title=label;
      try{validateSettings({targets:target});label=new URL(target).host;title=target;}catch(_){}
      const chip=el('span','editable-target'),remove=el('button','remove-target','×');
      chip.append(el('span','',label),remove);chip.title=title;
      remove.type='button';remove.dataset.removeTarget='';
      remove.setAttribute('aria-label',`移除 ${title}`);
      remove.addEventListener('click',()=>{
        $('targets').value=targets.filter((_,i)=>i!==index).join('\n');
        editedPrefs.add('targets');clearQuickError();renderTargetScope();
        if($('target-add-input').disabled)$('target-bulk-toggle').focus();else $('target-add-input').focus();
      });
      return chip;
    });
    $('target-chips').replaceChildren(...chips);
    renderTargetControls();
  }
  function renderTargetControls(){
    const locked=!!(pending||state.busy||state.monitoring),full=targetLines($('targets').value).length>=6;
    $('target-add-form').classList.toggle('at-limit',full);
    $('target-add-input').title=full?'最多 6 个网址，请先移除一个目标。':'';
    $('target-add-input').disabled=locked||(full&&!$('target-add-input').value);
    $('target-add-button').disabled=locked||full;
    document.querySelectorAll('[data-remove-target]').forEach(button=>button.disabled=locked);
  }
  function addTarget(event){
    event.preventDefault();
    const input=$('target-add-input');
    if(input.disabled||!input.value.trim())return;
    try{
      const targets=targetLines(targetsWithDraft($('targets').value,input.value));
      commitTargets(targets);
      if(input.disabled)$('target-bulk-toggle').focus();else input.focus();
    }catch(e){markQuickError(e);}
  }
  function replayBusy(session){
    return ['running','finishing'].includes(session?.reproduction?.status);
  }
  function replayHost(url){
    try{return replayText(new URL(url).host);}catch(_){return '';}
  }
  function replayScope(item){
    if(!item?.app)return '';
    const service=item.target?'服务 · '+replayText(item.target):'未填写服务地址，无法验证相关服务';
    if(!Array.isArray(item.references))return service;
    const refs=item.references.map(replayHost).filter(Boolean);
    return service+'　'+(refs.length?'本轮参照 · '+refs.join('、'):'本轮无其他参照');
  }
  function replayText(value){
    return value&&containsCredentials(value)?'已隐藏疑似凭据':value;
  }
  function replayEvidence(item){
    const labels={pending:'未反馈',success:'操作成功',failure:'操作失败',timeout:'超时未反馈',cancelled:'已取消',occasional:'偶尔发生'};
    const attempts=list(item?.attempts);
    return attempts.map((attempt,index)=>{
      const row=el('article');
      row.append(el('strong','',[
        '第 '+(index+1)+' 次',time(attempt.started,true),'本人反馈 · '+(labels[attempt.outcome]||'未记录'),
        replayText(attempt.error),attempt.change&&'调整 · '+replayText(attempt.change),
      ].filter(Boolean).join('　')));
      const samples=list(attempt.samples);
      if(samples.length){
        const grid=el('div','replay-samples');
        for(const [phase,label] of [['before','开始前'],['during','期间'],['after','结束后']]){
          const group=el('section'),points=samples.filter(s=>s.phase===phase);
          group.append(el('strong','',label));
          if(!points.length)group.append(el('small','','暂无样本'));
          for(const point of points){
            group.append(el('small','',time(point.timestamp)));
            if(!list(point.probes).length)group.append(el('p','','未取得网站结果'));
            for(const probe of list(point.probes)){
              const role=item.target&&probe.target===item.target?'服务':'参照';
              const host=replayHost(probe.target);
              const line=el('p','',role+' '+host);
              line.append(el('small','',probeRouteLabel(probe,point.probes)+' · '+probeOutcome(probe,point)));
              group.append(line);
            }
          }
          grid.append(group);
        }
        row.append(grid);
      }
      return row;
    }).reverse();
  }
  let replayKey='', replayAttempt='', replayHistoryKey='';
  function renderReplay(){
    const source=data(),past=list(source.reproduction_history).slice().reverse();
    const historyKey=JSON.stringify([shareSource(),selectedSession,past.map(c=>c.started)]);
    const picker=$('replay-picker');
    if(historyKey!==replayHistoryKey){
      replayHistoryKey=historyKey;
      picker.replaceChildren(el('option','','当前记录'));
      past.forEach(c=>picker.append(el('option','',time(c.started,true)+' · '+(replayText(c.app)||'问题反馈'))));
    }
    const archived=past[picker.selectedIndex-1],item=archived||source.reproduction;
    const readonly=!!(selectedSession||archived),active=replayBusy(source)&&!archived;
    const running=active&&item.status==='running',locked=pending||state.busy||state.monitoring;
    const attempt=list(item?.attempts).at(-1),assessment=item?.assessment;
    const issues=list(sample()?.assessment?.issues);
    const answered=attempt?.outcome==='success';
    $('assessment-section').hidden=answered&&issues.length>0&&issues.every(i=>['app_check','app_proxy_hint'].includes(i.id));
    $('snapshot-guidance').hidden=answered;
    const visible=!!sample()&&(item||past.length||!readonly&&!state.monitoring);
    $('replay').classList.toggle('hidden',!visible);
    picker.hidden=!past.length||replayBusy(source)&&!selectedSession;
    $('replay-quick').hidden=readonly||!!item||state.monitoring;
    $('replay-again').hidden=readonly||!item||active;
    $('replay-watch').hidden=readonly||attempt?.outcome!=='occasional';
    $('replay-active').hidden=readonly||!running;
    $('replay-submit').disabled=!!(readonly||locked);
    $('replay').querySelectorAll('button').forEach(b=>b.disabled=!!(readonly||pending||(!running&&locked)));
    if(replayAttempt!==item?.started){
      replayAttempt=item?.started;
      $('replay-error').value='';
      showInputError('replay-warning','');
    }
    if(!visible)return;
    const ready=list(attempt?.samples).some(s=>s.phase==='before');
    let title=assessment?.title||(readonly?'本次检查没有复现记录':'原来的问题解决了吗？');
    if(active&&!readonly)title=running?(ready?'请回到 App 重做一次操作，再回来反馈':'正在采集操作前的网络状态，请稍候'):'正在采集结束后的网络状态';
    if(item?.status==='timeout')title='复现超时 · '+title;
    if(item?.status==='cancelled')title='复现已取消 · '+title;
    if(readonly)title='历史复现 · 只读　'+title;
    if($('replay-title').textContent!==title)$('replay-title').textContent=title;
    $('replay-context').textContent=[item?.app,item?.operation,item?.symptom].filter(Boolean).map(replayText).concat(replayScope(item)).filter(Boolean).join(' · ');
    $('replay-explanation').textContent=active?'网站探测无法确认 App 内的操作结果。':assessment?.explanation||'';
    $('replay-next').textContent=!active&&assessment?.next_step?'下一项验证 · '+assessment.next_step:'';
    if(running){
      const seconds=item.remaining_seconds;
      $('replay-progress').value=60-seconds;
      $('replay-clock').textContent='剩余 '+seconds+' 秒';
      if(containsCredentials($('replay-error').value))$('replay').querySelector('[data-outcome="failure"]').disabled=true;
    }
    const key=JSON.stringify([item?.started,item?.status,item?.attempts]);
    if(key!==replayKey){
      replayKey=key;
      $('replay-evidence').replaceChildren(...replayEvidence(item));
    }
  }
  function openReplay(){
    const item=state.reproduction;
    for(const name of ['app','operation','symptom','target'])$('replay-'+name).value=item?.[name]||'';
    $('replay-change').value='';
    $('replay-change-label').hidden=!item?.app;
    showInputError('replay-validation','');
    showDialog('replay-dialog');
  }
  async function submitReplay(event){
    event.preventDefault();
    if(selectedSession||pending||state.busy||state.monitoring)return;
    const fields=['app','operation','symptom','target','change'];
    const body=Object.fromEntries(fields.map(k=>[k,$('replay-'+k).value.trim()]));
    if(Object.values(body).some(containsCredentials))return showInputError('replay-validation',credentialWarning);
    if(!body.app||!body.operation)return showInputError('replay-validation','请填写 App 和操作。');
    if(body.target){
      try{validateSettings({targets:body.target});
        if(/[{}\[\]]/.test(new URL(body.target).pathname)||/[{}]/.test(body.target))return showInputError('replay-validation','服务地址只允许单个路径，请移除花括号和方括号。');
      }
      catch(_){return showInputError('replay-validation','请填写完整的 HTTP 或 HTTPS 地址，去掉账号、参数和片段。');}
    }
    invalidateShare();
    if(await action('/api/reproduction/start',body))closeDialog('replay-dialog');
    else showInputError('replay-validation',$('error-banner').textContent);
  }
  async function finishReplay(outcome){
    if(selectedSession||pending||state.monitoring||state.busy&&state.reproduction?.status!=='running')return;
    const error=outcome==='failure'?$('replay-error').value.trim():'';
    if(containsCredentials(error))return showInputError('replay-warning',credentialWarning);
    invalidateShare();
    await action('/api/reproduction/finish',{outcome,error});
  }
  $('replay-picker').addEventListener('change',renderReplay);
  $('replay-open').addEventListener('click',openReplay);
  $('replay-again').addEventListener('click',openReplay);
  $('replay-watch').addEventListener('click',()=>{view('timeline');renderControls();});
  $('replay-form').addEventListener('submit',submitReplay);
  $('replay-error').addEventListener('input',()=>{
    showInputError('replay-warning',containsCredentials($('replay-error').value)?credentialWarning:'');
    renderReplay();
  });
  document.querySelectorAll('[data-outcome]').forEach(b=>b.addEventListener('click',()=>finishReplay(b.dataset.outcome)));
  function renderControls(){
    renderReplay();
    const busy=pending||state.busy,waitingPrefs=!prefsInitialized,current=sample(),hasSamples=!!current,live=!selectedSession,running=live&&!!state.monitoring;
    const assessment=current?.assessment,observed=list(data()?.events).some(e=>e.title==='开始观察'),finished=observed&&!running,settling=live&&state.busy&&!state.monitoring&&observed;
    $('include-logs').disabled=busy||!!state.monitoring;
    $('collect').disabled=busy||waitingPrefs||!!state.monitoring;['targets','extra-proxy','quick-logs'].forEach(id=>$(id).disabled=busy||!!state.monitoring);document.querySelectorAll('[data-recheck]').forEach(n=>n.disabled=busy||waitingPrefs||!!state.monitoring);
    renderTargetControls();
    renderProxyControls();
    $('collect-label').textContent=busy&&live?'正在检查…':selectedSession?'检查现在':hasSamples?'再次检查':'开始检查';
    $('collect').classList.add('primary');$('collect').classList.toggle('is-busy',!!(busy&&live));
    $('next-action').classList.toggle('hidden',!!selectedSession&&assessment?.next_action!=='observe');
    $('next-action').classList.remove('primary');
    $('next-action').textContent=running?'查看观察进度':'持续观察';
    $('next-action').dataset.action='timeline';
    $('next-action').disabled=pending;
    $('settings-toggle').disabled=busy||!!state.monitoring;$('settings-done').disabled=busy||waitingPrefs||!!state.monitoring;
    $('observe-settings').disabled=busy||!!state.monitoring||!!selectedSession;
    $('monitor').classList.toggle('hidden',running||!!selectedSession);$('monitor').disabled=busy||waitingPrefs||!!state.monitoring;
    $('monitor').textContent=`${finished?'重新':'开始'}观察 ${Number($('duration').value)/60} 分钟`;
    $('stop').classList.toggle('hidden',!running);$('stop').disabled=pending;
    $('sample-now').classList.toggle('hidden',!running);$('sample-now').disabled=!!busy||!running;
    ['interval','duration','timeline-interval','timeline-duration'].forEach(id=>$(id).disabled=busy||!!state.monitoring||!!selectedSession);
    $('observation-setup').classList.toggle('hidden',!!selectedSession);
    $('observe-progress').classList.toggle('hidden',!running&&!settling);
    const progress=$('observation-progress');
    progress.value=running?Math.min(100,Math.max(0,100*(1-Number(state.remaining||0)/Number(state.duration||600)))):100;
    progress.parentElement.style.setProperty('--completion',String(progress.value/100));
    $('observation-status').textContent=running?`还剩 ${Math.floor(Number(state.remaining||0)/60)} 分 ${Number(state.remaining||0)%60} 秒 · ${state.busy?'正在检查':'等待下一次检查'}`:'正在完成最后一次检查，结果随后保存。';
    $('observe-title').textContent=selectedSession?'这段时间的检查结果':running?'正在记录网络变化':settling?'正在完成最后一次检查':finished?'这段观察已经完成':'定时检查网络，记录连接变化';
    $('observe-guidance').textContent=selectedSession?'查看当时的网站连接结果、网络设置变化和故障备注。':running?'继续使用出现问题的 App。遇到断连、卡顿或恢复时，在下方保存备注，注明 App 名称和具体操作。':settling?'已停止后续检查。最后一轮完成后，记录会自动保存。':finished?'点击“查看最近一次结果”阅读排查步骤；下方按时间列出了网络设置变化和故障备注。':'按设定间隔自动检查相同网址。使用出现问题的 App，在断连、卡顿或恢复时保存一条备注。';
    $('observation-finish').classList.toggle('hidden',!hasSamples||running||!!state.busy);
    $('note-form').classList.toggle('hidden',!live||(!hasSamples&&!running));$('note').disabled=!live;$('note-form').querySelector('button').disabled=!live||pending;
    $('observation-results').classList.toggle('hidden',!hasSamples&&!list(data()?.events).length);
    ['export-toggle','workspace-export','result-share'].forEach(id=>$(id).disabled=!hasSamples);$('result-share').classList.toggle('hidden',!hasSamples);
    $('workspace-export').classList.toggle('hidden',!hasSamples||['share','overview'].includes(currentView));$('monitor-dot').classList.toggle('hidden',!state.monitoring);
    $('progress-track').classList.toggle('hidden',!busy);
    const runDescription=live&&replayBusy(state)?(state.reproduction.status==='running'?'正在复现，请在下方记录操作结果。':'正在完成复现对照。'):running?`持续观察中，每 ${state.interval||30} 秒检查一次。`:busy&&live?'正在读取 Mac 网络设置并访问所填网址，通常约 20 秒完成。':'';
    if($('run-description').textContent!==runDescription)$('run-description').textContent=runDescription;
    $('history-banner').classList.toggle('hidden',!selectedSession||currentView==='history'||currentView==='guide');
    $('history-context').textContent=current?`历史检查 · ${time(current.timestamp,true)}`:'正在查看历史记录。';$('return-live').textContent=state.monitoring?'查看实时观察':'回到实时检查';$('background-observation').classList.toggle('hidden',!state.monitoring||currentView==='timeline'&&live);$('background-observation-text').textContent=`后台正在观察，每 ${state.interval||30} 秒检查一次。`;const samples=list(data()?.samples),older=selectedSample>=0&&selectedSample<samples.length-1;$('sample-context').classList.toggle('hidden',!older);$('sample-position').textContent=older?`正在查看第 ${selectedSample+1} / ${samples.length} 次结果`:'';$('observation-summary').textContent=`共完成 ${samples.length} 次检查，其中 ${samples.filter(s=>['warn','error'].includes(s.assessment?.level||s.summary?.level)).length} 次需查看。`;
    $('overview-nav-label').textContent='当前检查';
    $('overview-results').classList.toggle('hidden',!hasSamples);$('sample-config').classList.toggle('hidden',!hasSamples);
    const resultLevel=statusLevel(assessment?.level||current?.summary?.level),checking=!!(busy&&live);
    $('result-hero').className=`result-summary ${hasSamples?'has-result '+resultLevel:'welcome'}${checking?' checking':''}`;
    const symbol=$('status-symbol'),symbolName=checking?'collect':({ok:'check',warn:'warning',error:'failure'}[resultLevel]||'overview');
    if(symbol.dataset.icon!==symbolName){symbol.dataset.icon=symbolName;symbol.replaceChildren(icon(symbolName));}
    const title=assessment?.title||current?.summary?.title||(busy&&live?'正在检查这台电脑':selectedSession?'这段记录没有完成的检查':'检查这台 Mac 的网络连接');
    if($('overview-title').textContent!==title)$('overview-title').textContent=title;
    $('overview-detail').classList.toggle('hidden',hasSamples||!!(busy&&live)||running);
    $('journey-label').classList.toggle('hidden',hasSamples||!!(busy&&live)||running);
    $('result-explanation').textContent=assessment?.explanation||'下方列出了网站的 HTTP 状态码、下载结果和 Mac 网络设置。请按排查步骤核对出现错误的项目。';
    renderWorkspaceContext();
    renderManualProxy();
    renderSystemKpis(current,data()?.manual_proxy);
    renderShareControls();
    notifyNative();
  }
  function recordStateLabel(record,current){if(record.id===current.session_id){if(current.monitoring)return '观察中';if(current.busy)return '检查中';}return levelText[record.summary?.level]||'未确认';}
  function recordDeletionBlocked(record,current){return record.id===current.session_id&&!!(current.monitoring||current.busy);}
  function renderSessions(){
    const sessions=list(state.sessions),query=$('history-search').value.trim().toLowerCase();
    $('records-badge').textContent=sessions.length||'';$('history-clear').classList.toggle('hidden',!query);
    const filter=$('history-filter').value;
    const key=JSON.stringify([query,filter,selectedSession,state.session_id,state.monitoring,state.busy,pending,deleteCandidate,sessions]);if(key===lastSessionsKey)return;lastSessionsKey=key;
    const items=sessions.filter(s=>(filter==='all'||filter==='observation'&&s.kind==='observation'||filter==='attention'&&(s.attention_count>0||['warn','error'].includes(s.summary?.level)))).filter(s=>[s.started,s.ended,time(s.started,true),s.headline,s.summary?.title,s.search_text,...list(s.targets),s.kind==='observation'?'持续观察':'手动检查'].join(' ').toLowerCase().includes(query));
    $('history-count').textContent=query||filter!=='all'?`找到 ${items.length} 段记录`:`${sessions.length} 段记录`;
    const root=$('records-list'),focused=document.activeElement,focusedId=root.contains(focused)?focused.closest('.record-entry')?.dataset.recordId:null;
    root.replaceChildren();
    if(!items.length){root.append(empty(query?'没有匹配的记录。试试日期、网站名或检查结果中的词。':'完成一次检查后，记录会自动保存在这里。'));return;}
    items.forEach(s=>{
      const entry=el('div',`record-entry${selectedSession===s.id?' selected':''}`),button=el('button','record-row');
      const date=el('div','record-date'),body=el('div','record-body'),tail=el('div','record-tail');
      const kind=s.kind==='observation'?'持续观察':'手动检查',when=time(s.started,true);
      date.append(icon(s.kind==='observation'?'timeline':'overview'),el('strong','',when));
      body.append(el('strong','',`最后一次：${s.headline||s.summary?.title||'结果未记录'}`),el('span','',targetHosts(s.targets).join(' · ')||'查看该时段的网站连接结果与网络设置'));
      tail.append(el('span','record-kind',kind),el('span',`record-state ${statusLevel(s.summary?.level)}`,recordStateLabel(s,state)),el('span','',`${s.count||0} 次检查${s.attention_count?` · ${s.attention_count} 次需查看`:''}`),icon('chevron'));
      entry.dataset.recordId=s.id;button.append(date,body,tail);
      button.setAttribute('aria-label',`${when}，${kind}，${s.count||0} 次检查，${s.headline||s.summary?.title||'查看记录'}`);
      button.addEventListener('click',async()=>{if(!pending&&await loadSession(s.id===state.session_id?'':s.id)){view(s.kind==='observation'?'timeline':'overview');renderControls();}});
      const actions=el('div','record-actions'),blocked=recordDeletionBlocked(s,state),confirming=!blocked&&deleteCandidate===s.id;
      entry.classList.toggle('confirming',confirming);
      const remove=el('button','record-delete',confirming?'确认删除':'删除');
      remove.disabled=!!pending||blocked;
      remove.setAttribute('aria-label',`${remove.textContent} ${when} 的${kind}记录`);
      remove.addEventListener('click',()=>deleteRecord(s));
      actions.append(remove);
      const cancel=el('button','text-button','取消');
      if(confirming){cancel.addEventListener('click',()=>{deleteCandidate='';renderSessions();});actions.append(cancel);}
      if(blocked){
        const hint=el('span','record-delete-hint','结束后可删除');
        hint.id=`record-delete-hint-${s.id}`;remove.setAttribute('aria-describedby',hint.id);actions.append(hint);
      }
      entry.append(button,actions);root.append(entry);
      if(s.id===focusedId)(focused.matches('.record-actions .text-button')&&confirming?cancel:focused.matches('.record-actions button')&&!remove.disabled?remove:button).focus({preventScroll:true});
    });
  }
  async function deleteRecord(record){
    if(pending||recordDeletionBlocked(record,state))return;
    if(deleteCandidate!==record.id){deleteCandidate=record.id;renderSessions();return;}
    deleteCandidate='';
    await action('/api/delete-session',{session_id:record.id},'记录已删除。',()=>{
      if(shareSource()===record.id)invalidateShare();
      sessionRequest++;
      if(selectedSession===record.id||(!selectedSession&&state.session_id===record.id)){
        selectedSession='';history=null;selectedSample=-1;
      }
    });
  }
  function openHelp(query=''){helpCategory='全部';$('help-search').value=query;renderHelp();view('guide');renderControls();$('help-search').focus();}
  function websiteLink(target,label,cls='website-link'){
    try{const url=new URL(target);if(!['http:','https:'].includes(url.protocol)||url.username||url.password||url.search||url.hash)return null;const a=el('a',cls,label||url.host);a.href=url.href;a.target='_blank';a.rel='noopener noreferrer';a.title=`在浏览器打开 ${url.host}`;return a;}catch(_){return null;}
  }
  function probeOutcome(p,current){
    const code=probeReturnCode(p,current),http=Number(p.http_code)||0;
    if(!http)return ({5:'代理域名解析失败',6:'DNS 解析失败',7:'TCP 连接失败',28:'6 秒内未收到 HTTP 响应',35:'TLS 连接失败',60:'TLS 证书校验失败',97:'代理连接失败',52:'未收到 HTTP 响应',56:'网络连接中断'}[code]||'未取得 HTTP 状态码');
    if(http===401)return 'HTTP 401 · 需要登录';if(http===403)return 'HTTP 403 · 拒绝访问';if(http===407)return 'HTTP 407 · 代理要求认证';if(http===429)return 'HTTP 429 · 请求次数过多';if(http>=500)return `HTTP ${http} · 服务器错误`;if(http>=400)return `HTTP ${http} · 请求失败`;
    if(code===28)return `HTTP ${http} · 下载超时`;if(code===63)return `HTTP ${http} · 达到 1 MiB 限额`;if(code!=null&&code!==0)return `HTTP ${http} · 下载中断`;if(http>=300)return `HTTP ${http} · 网页跳转`;if(code==null)return `HTTP ${http} · 下载状态未记录`;return `HTTP ${http} · 下载完成`;
  }
  function probeTone(probe,current){
    const code=probeReturnCode(probe,current);
    if(probe.status==='timeout'||Number(probe.http_code)>=400||(Number.isInteger(code)&&code>0&&code!==63))return 'error';
    return statusLevel(probe.status);
  }
  function probeEvidence(probe,current){
    return list(current?.evidence).find(e=>e.id===`probe_${probe.route}_${probe.target}`);
  }
  function probeReturnCode(probe,current){
    return Number.isFinite(probe.returncode)?probe.returncode:probeEvidence(probe,current)?.returncode;
  }
  function isSystemProxyProbe(probe){
    return probe.route==='explicit_proxy'&&(probe.proxy_source==='system'||
      (probe.proxy_source==null&&probe.system_proxy_for_target===true));
  }
  function systemProxyForTarget(probes,target){
    return probes.find(p=>p.target===target&&isSystemProxyProbe(p));
  }
  function probeRouteLabel(probe,probes){
    if(probe.route==='no_explicit_proxy'){
      return systemProxyForTarget(probes,probe.target)?'未指定代理（对照）':'未指定代理';
    }
    if(isSystemProxyProbe(probe))return '系统代理';
    return probe.proxy_source==='manual'?'手动对照代理':'指定本机代理';
  }
  function groupProbes(items){
    const groups=new Map();
    for(const p of list(items)){
      if(!groups.has(p.target))groups.set(p.target,[]);
      groups.get(p.target).push(p);
    }
    return groups;
  }
  function primaryProbe(probes,current){
    const severity={ok:0,unknown:1,warn:2,error:3};
    return systemProxyForTarget(probes,probes[0].target)||probes.reduce((primary,p)=>
      severity[probeTone(p,current)]>severity[probeTone(primary,current)]?p:primary);
  }
  function targetResult(probes,current){
    const primary=primaryProbe(probes,current);
    const labels=[...new Set(probes.map(p=>probeOutcome(p,current)))];
    const label=isSystemProxyProbe(primary)?`系统代理 · ${probeOutcome(primary,current)}`:
      labels.length>1?'两条路径的结果不同':labels[0];
    return {label,level:probeTone(primary,current)};
  }
  function renderHeroTargets(current){
    const root=$('hero-targets');root.replaceChildren();root.classList.toggle('hidden',!current);if(!current)return;
    groupProbes(current.probes).forEach((probes,target)=>{
      const {label,level}=targetResult(probes,current),host=targetHosts([target])[0],link=websiteLink(target,undefined,`hero-target ${level}`);
      if(!link)return;
      link.replaceChildren(el('span','target-status-dot'),el('strong','',host),el('span','target-status-text',label),el('span','external-arrow','↗'));
      link.setAttribute('aria-label',`在浏览器打开 ${host}，本次检查：${label}`);root.append(link);
    });
  }
  function issueTargetLinks(issue,current){
    if(issue.id==='app_check')return null;
    const observed=String(issue.observed||''),targets=list(issue.targets).length?issue.targets:list(current?.probes).filter(p=>observed.includes(targetHosts([p.target])[0])).map(p=>p.target),links=el('div','step-links');
    [...new Set(targets)].forEach(target=>{const link=websiteLink(target,`打开 ${targetHosts([target])[0]} ↗`);if(link)links.append(link);});return links.childElementCount?links:null;
  }
  function renderAssessment(current){
    const assessment=current?.assessment,root=$('assessment-issues'),checks=$('assessment-checks');root.replaceChildren();checks.replaceChildren();
    const fallback=list(current?.findings).filter(f=>f.level!=='info').map((f,i)=>({id:`legacy-${i}`,title:f.title,level:f.level,observed:f.evidence,meaning:f.explanation,steps:[{action:f.next_step,expected:'按说明复查后，点击「再次检查」对照结果。'}],help_query:f.search}));
    const issues=list(assessment?.issues).length?assessment.issues:fallback.length?fallback:[{id:'app_check',title:'回到发生问题的 App，重试原来的操作',level:'info',observed:'本轮检查由 curl 访问所填网址，没有使用 App 的登录账号。',meaning:'浏览器与 App 可能使用不同的代理设置和服务地址。请按实际功能继续验证。',steps:[{action:'在浏览器打开同一网址，再回到原来的 App 重试发生故障的操作。',expected:'如果网页可用而 App 失败，优先查看 App 的代理设置、登录状态和具体错误。'},{action:'如果问题偶尔出现，打开“持续观察”并开始；故障发生时，填写 App 名称、操作和报错，再点击“保存备注”。',expected:'查看故障前后的检查时间点，确认哪些网站同时连接失败。'}],help_query:'App'}];
    issues.forEach((issue,index)=>{
      const card=el('article',`action-card ${statusLevel(issue.level)}`);
      const summary=el('header','action-heading');
      summary.append(el('span','action-number',String(index+1)),el('h3','',issue.title||'继续排查'));
      const body=el('div','action-body');
      if(issue.observed){
        const observed=el('div','issue-observed');
        observed.append(el('h4','','现象'),el('p','',stringify(issue.observed)));
        body.append(observed);
      }
      if(issue.meaning)body.append(el('h4','','可能含义'),el('p','meaning',stringify(issue.meaning)));
      const steps=el('ol','action-steps');
      list(issue.steps).forEach((step,stepIndex)=>{
        const item=el('li');
        item.append(el('strong','',step.action||''));
        if(stepIndex===0){
          const links=issueTargetLinks(issue,current);
          if(links)item.append(links);
        }
        if(step.expected)item.append(el('p','',step.expected));
        steps.append(item);
      });
      if(steps.childElementCount)body.append(el('h4','','操作步骤'),steps);

      const controls=el('div','issue-actions');
      const addAction=(label,handler,style='text-button')=>{
        const button=el('button',style,label);
        button.addEventListener('click',handler);
        controls.append(button);
      };
      const probes=list(current?.probes),targets=list(issue.targets);
      const related=probes.filter(p=>!targets.length||targets.includes(p.target));
      const keywords=[...new Set(related.map(safeProbeText))].join('\n')||'macOS 网络连接 DNS 系统代理 VPN 排查';
      addAction('复制技术搜索词',()=>copyToolText(keywords,'已复制技术搜索词，不含网址、IP 或手写内容。'),'secondary-button');
      if(index===0&&probes.length&&probes.every(p=>!p.http_code))addAction('导出资料给其他设备',()=>showDialog('export-dialog'),'secondary-button');
      if(index===0)addAction('持续观察',()=>view('timeline'));
      if(issue.help_query)addAction('查看相关帮助',()=>openHelp(issue.help_query));
      addAction('定位原始信息',()=>openEvidence(issue.id==='dns'?'dns':targets[0]||(/代理/.test(issue.title||'')?'proxy':'curl')));
      body.append(controls);
      card.append(summary,body);
      root.append(card);
    });
    const checkItems=list(assessment?.checks);checkItems.forEach(c=>{const item=el('div',`check-item ${statusLevel(c.status)}`),header=el('div');header.append(el('span','check-dot'),el('strong','',c.label||c.id),el('span','check-status',c.status_text||levelText[c.status]||'未确认'));item.append(header,el('p','',c.detail||levelText[c.status]||'未确认'));checks.append(item);});
    $('assessment-scope').textContent=checkItems.length?`${checkItems.length} 项`:'';$('scope-detail').textContent=assessment?.scope||'读取 Mac 网络设置，使用 curl 下载所填网址的内容。curl 没有使用你的浏览器登录状态。未指定代理的请求仍可能经过系统 VPN；App 内的登录、通话和上传需要另外验证。';
  }
  function factRow(f){const d=el('article','fact'),sum=el('div','fact-heading'),label={vpn_services:'VPN / TUN',default_route:'默认网络接口',dns:'DNS 服务器'}[f.id]||f.label;sum.append(el('span','fact-label',label),el('span','fact-value',stringify(f.value)));d.append(sum);if(f.explanation)d.append(el('p','',f.explanation));return d;}
  function renderFacts(items){const facts=list(items),keyIds=['system_proxy',facts.some(f=>f.id==='vpn_services')?'vpn_services':'tunnel','default_route','dns','proxy_apps'];$('key-facts').replaceChildren();$('facts').replaceChildren();if(!facts.length){$('key-facts').append(empty('尚未读取'));$('fact-count').textContent='';return;}keyIds.forEach(id=>{const f=facts.find(item=>item.id===id);if(f)$('key-facts').append(factRow(f));});const other=facts.filter(f=>!keyIds.includes(f.id));other.forEach(f=>$('facts').append(factRow(f)));$('fact-count').textContent=`${facts.length} 项`;}
  function systemKpis(current,manual){
    const fingerprint=current.fingerprint||{},facts=list(current.facts);
    const fact=id=>facts.find(item=>item.id===id)?.value;
    const route4=fingerprint['IPv4 默认路由']||{},route6=fingerprint['IPv6 默认路由']||{};
    const route=route4.interface?route4:route6;
    const dns=list(fingerprint['DNS 解析器']);
    const servers=(dns.length?dns:String(fact('dns')||'').split('、')).filter(Boolean);
    const firstServer=servers[0];
    const hasDns=!!firstServer&&!/^未/.test(firstServer);
    const proxy=fingerprint['系统代理']||{};
    const protocols=['HTTP','HTTPS','SOCKS'].filter(name=>String(proxy[name+'Enable'])==='1');
    const pac=['ProxyAutoConfigEnable','ProxyAutoDiscoveryEnable'].some(key=>String(proxy[key])==='1');
    const proxyFact=String(fact('system_proxy')||'');
    const proxyEnabled=protocols.length>0||pac||/^(HTTP|HTTPS|SOCKS|自动代理)/.test(proxyFact);
    const proxyOff=/^未启用/.test(proxyFact);
    const proxyTypes=[...protocols,...(pac?['PAC']:[])].join(' / ');
    const proxyDetails=protocols.map(name=>[name,proxy[name+'Port']].filter(Boolean).join(' '));

    const clients=proxyClientGroups(list(current.proxy_runtime?.clients));
    const running=clients.active.filter(c=>c.running===true||(c.running!==false&&(['ok','partial'].includes(c.status)||c.mode)));
    const client=running[0];
    const legacyApp=String(fact('proxy_apps')||'');
    const hasLegacyApp=!!legacyApp&&!/^未/.test(legacyApp);
    const manualMode=manual?.mode&&({pac:'自动代理',unknown:'模式未知'}[manual.mode]||runtimeMode(manual.mode).split(' · ')[0]);
    const hasManual=['software','mode','node','rule'].some(key=>manual?.[key]);
    const app=client?.app||(hasManual?(manual?.software||'手动补充'):(hasLegacyApp?legacyApp.split('、')[0]:''));
    let appNote='运行状态未确认';
    if(client){
      const owners=running.filter(c=>list(c.listener_ports).length);
      const others=running.length-Math.max(1,owners.length);
      appNote=owners.length?owners.map((c,i)=>[
        i?c.app:'',listenerLabel(c),...list(c.listener_processes).filter(name=>name!==c.app),
        c.mode&&runtimeMode(c.mode).split(' · ')[0]
      ].filter(Boolean).join(' · ')).join(' / '):[
        client.system_extension?'已检测到系统网络扩展':'',
        client.mode?runtimeMode(client.mode).split(' · ')[0]:''
      ].filter(Boolean).join(' · ')||'已检测到进程';
      if(others)appNote+=` · 另有 ${others} 项`;
    }
    else if(hasManual)appNote=[manual?.software?'手动补充':'',manualMode,hasLegacyApp?`检测到 ${legacyApp.split('、')[0]}`:''].filter(Boolean).join(' · ')||'手动补充';
    else if(hasLegacyApp)appNote='检测到进程';
    else if(!clients.active.length&&clients.inactive.length)appNote=`${clients.inactive.length} 个软件未运行`;

    const services=list(fingerprint['系统 VPN 服务']);
    const connected=services.filter(s=>s.status==='Connected').map(s=>s.name).filter(Boolean);
    const tunnelRoute=[route4.interface,route6.interface].find(name=>/^(utun|tun|tap)\d+$/.test(name||''));
    const tunnels=list(fingerprint['隧道接口']);
    const vpnFact=fact('vpn_services')||fact('tunnel');
    const vpnOff=services.length>0&&services.every(s=>s.status==='Disconnected');
    const vpn=connected[0]||tunnelRoute||(tunnels.length?`${tunnels.length} 个隧道接口`:vpnOff?'VPN 未连接':vpnFact||'未取得');
    const vpnNote=tunnelRoute?`默认路由 · ${tunnelRoute}`:connected.length?'系统 VPN 已连接':tunnels.length?'接口用途未确认':'系统 VPN 与隧道';
    const legacyRoute=String(fact('default_route')||'');
    const iface=route.interface||(!/^未/.test(legacyRoute)?legacyRoute:'');
    const ports=[...new Set(protocols.map(name=>String(proxy[name+'Port']||'')).filter(port=>/^\d{1,5}$/.test(port)&&Number(port)>0&&Number(port)<=65535))];
    const proxyNote=proxyEnabled?(proxyTypes||proxyFact):(proxyOff?'HTTP / HTTPS / SOCKS':'系统代理配置');
    const dnsNote=servers.length>1?(servers.length===2?`备用 ${servers[1]}`:`${servers[1]} 等 ${servers.length-1} 项`):'系统 DNS 配置';
    return [
      {label:'默认接口',value:iface||'未取得',note:route.gateway?`网关 ${route.gateway}`:'默认网络路由',tone:iface?'ok':'unknown',mono:true},
      {label:'DNS 服务器',value:hasDns?firstServer:'未取得',note:dnsNote,title:hasDns?servers.join(' · '):'',tone:hasDns?'ok':'unknown',mono:hasDns},
      {label:'系统代理',value:ports.length?`端口 ${ports.join('、')}`:proxyEnabled?'已启用':proxyOff?'未启用':'未取得',note:proxyNote,title:[...proxyDetails,...(pac?['PAC']:[])].join(' · ')||proxyFact,tone:proxyEnabled?(pac?'warn':'ok'):'unknown'},
      {label:'本机代理软件',value:app||(client?'已运行':hasManual?'手动补充':!clients.active.length&&clients.inactive.length?'未运行':'未确认'),note:appNote,title:running.map(c=>[c.app,list(c.listener_processes).filter(name=>name!==c.app).join('、'),listenerLabel(c),c.mode&&runtimeMode(c.mode)].filter(Boolean).join(' · ')).join(' / ')||app,tone:client?'ok':hasManual||hasLegacyApp?'warn':'unknown'},
      {label:'VPN / TUN',value:vpn,note:vpnNote,title:connected.join(' · '),tone:connected.length||tunnelRoute?'ok':tunnels.length?'warn':'unknown'},
    ];
  }
  let lastKpiKey='';
  function renderSystemKpis(current,manual){
    const cards=current?systemKpis(current,manual):[],key=JSON.stringify(cards);
    if(key===lastKpiKey)return;
    lastKpiKey=key;
    $('system-kpi-ribbon').replaceChildren(...cards.map(({label,value,note,title,tone,mono},index)=>{
      const card=el('div',`system-kpi ${tone}`),content=el('dd');
      card.style.setProperty('--entry-delay',`${index*38}ms`);
      card.title=[title||value,note].filter(Boolean).join(' · ');
      content.append(el('strong',mono?'mono':'',value),el('small','',note));
      card.append(el('dt','',label),content);
      return card;
    }));
  }
  function isFakeIP(address){return /^198\.(18|19)\.\d{1,3}\.\d{1,3}$/.test(address||'')&&address.split('.').every(octet=>Number(octet)<=255);}
  function probeMatches(status,filter){return filter==='all'||(filter==='ok'?status==='ok':status!=='ok');}
  function probeTimings(probe){
    return [['dns_ms','DNS'],['connect_ms','TCP'],['tls_ms','TLS'],['ttfb_ms','首字节']]
      .map(([key,label])=>[label,Number.isFinite(probe[key])&&probe[key]>=0?Math.round(probe[key]):null]);
  }
  function applyProbeFilter(){
    const rows=[...$('probes').querySelectorAll('[data-probe-status]')];
    let shown=0;
    for(const row of rows){
      const visible=probeMatches(row.dataset.probeStatus,probeFilter);
      row.hidden=!visible;
      const details=row.querySelector('[aria-controls]');
      row.nextElementSibling.hidden=!visible||details.getAttribute('aria-expanded')!=='true';
      if(visible)shown++;
    }
    document.querySelectorAll('[data-probe-filter]').forEach(button=>button.setAttribute('aria-pressed',String(button.dataset.probeFilter===probeFilter)));
    const tests=rows.reduce((count,row)=>count+Number(row.dataset.probeTestCount),0);
    $('probe-count').textContent=probeFilter==='all'?
      `${rows.length} 个网址${tests>rows.length?`（${tests} 项测试）`:''}`:`${shown} / ${rows.length} 个网址`;
    const emptyRow=$('probes').querySelector('.probe-empty-row');
    emptyRow.hidden=shown>0;
    emptyRow.firstElementChild.textContent=rows.length?'没有符合当前筛选的结果。':'尚无测试结果';
  }
  function probeElapsed(probe){
    return Number.isFinite(probe.latency_ms)&&probe.latency_ms>=0?`${Math.round(probe.latency_ms)} ms`:'—';
  }
  function probeComparison(probe,primary,group,current){
    const direct=probe.route==='no_explicit_proxy';
    const label=direct?'直连对照':probeRouteLabel(probe,group);
    const code=probeReturnCode(probe,current),outcome=probeOutcome(probe,current);
    const tone=probeTone(probe,current),elapsed=probeElapsed(probe);
    const dependsOnProxy=direct&&isSystemProxyProbe(primary)&&probeTone(primary,current)==='ok'&&
      !Number(probe.http_code)&&tone==='error';
    const status=tone==='ok'&&Number(probe.http_code)?
      [`HTTP ${probe.http_code}`,elapsed==='—'?'':elapsed].filter(Boolean).join(' · '):outcome;
    const summary=el('span','probe-comparison',`${label}：${dependsOnProxy?'不可达（依赖代理）':status}`);
    summary.title=[outcome,Number.isInteger(code)&&code>0?`curl ${code}`:''].filter(Boolean).join(' · ');
    return summary;
  }
  function renderProbePath(p,group,current){
    const source=probeEvidence(p,current),code=probeReturnCode(p,current),outcome=probeOutcome(p,current);
    const routeLabel=probeRouteLabel(p,group);
    const noExplicitProxy=p.route==='no_explicit_proxy';
    const panel=el('section','probe-path-detail'),stages=el('div','probe-stages');
    const timings=probeTimings(p),lastTime=Math.max(1,...timings.map(([,value])=>value??0));
    timings.forEach(([label,value])=>{
      const stage=el('div','probe-stage'),track=el('span','latency-bar'),marker=el('span');
      marker.style.setProperty('--ratio',String((value??0)/lastTime));
      track.setAttribute('aria-hidden','true');
      track.append(marker);
      stage.append(el('span','',label),el('strong','mono',value===null?'未取得':`${value} ms`),track);
      stages.append(stage);
    });
    const routeDetail=noExplicitProxy?`${routeLabel}。curl 已禁用应用层代理，系统 VPN／TUN 仍可能转发这次请求。`:`${routeLabel}${p.proxy_address?` · ${p.proxy_address}`:''}。`;
    const facts=el('dl','probe-facts');
    for(const [label,value] of [['结果',outcome],['网址',p.target||'—'],['连接方式',routeDetail],['对端 IP',p.remote_ip||'未取得'],['HTTP 状态码',Number(p.http_code)>0?`HTTP ${p.http_code}`:'未取得'],['总耗时',probeElapsed(p)],['退出码',Number.isInteger(code)?`curl ${code}`:'未取得']]){
      facts.append(el('dt','',label),el('dd',['对端 IP','HTTP 状态码','总耗时','退出码'].includes(label)?'mono':'',value));
    }
    const actions=el('div','probe-detail-actions');
    const copy=el('button','secondary-button','复制测试结果'),raw=el('button','text-button','原始输出');
    copy.addEventListener('click',()=>copyToolText(safeProbeText({...p,returncode:code}),'已复制技术结果与错误码，不含网址、IP 或原始日志。'));
    raw.addEventListener('click',()=>openEvidence(`probe_${p.route}_${p.target}`));
    actions.append(copy,raw);
    panel.append(el('h3','probe-path-heading',routeLabel),stages,facts);
    if(p.remote_ip)panel.append(el('p','field-help',isFakeIP(p.remote_ip)?'该对端属于基准测试保留网段，常用于 Fake-IP。':'显式代理请求的对端可能是本机代理。'));
    if(p.detail||source?.error)panel.append(el('pre','probe-raw',[p.detail,source?.error].filter(Boolean).join('\n')));
    panel.append(actions);
    return panel;
  }
  function renderProbes(items){
    const current=sample(),root=$('probes');
    const groups=[...groupProbes(items).values()].map(group=>({group,primary:primaryProbe(group,current)}));
    const longest=Math.max(1,...groups.map(({primary})=>Number.isFinite(primary.latency_ms)?primary.latency_ms:0));
    root.replaceChildren();
    groups.forEach(({group,primary:p},i)=>{
      const comparisons=group.filter(probe=>probe!==p);
      const code=probeReturnCode(p,current);
      const tone=probeTone(p,current);
      const row=el('tr',`probe-main-row ${tone}`);
      row.style.setProperty('--entry-delay',`${Math.min(i,8)*42}ms`);
      row.dataset.probeStatus=tone;
      row.dataset.probeTestCount=String(group.length);

      const host=targetHosts([p.target])[0],target=el('td','target');
      const link=websiteLink(p.target,host,'target-link');
      if(link)link.setAttribute('aria-label',`在浏览器打开 ${host}`);
      target.title=p.target||'';
      target.append(link||el('span','target-name',host||'未记录'));
      const route=el('div','probe-route');
      route.append(el('span','route-label',probeRouteLabel(p,group)));
      target.append(route);

      const result=el('td','probe-result'),outcome=probeOutcome(p,current);
      const status=el('span',`result-text ${tone}`);
      const http=outcome.match(/^HTTP \d+(?= · )/)?.[0];
      if(http){
        const tail=outcome.slice(http.length);
        const label=code===28&&!/超时/.test(tail)?`${tail}（下载超时）`:tail;
        status.append(el('span','mono',http),document.createTextNode(label));
      }else status.textContent=code===28?'请求超时':outcome;
      status.title=outcome;
      result.append(status);
      const summary=el('div','probe-summary');
      if(p.remote_ip){
        const peer=el('span','probe-peer mono',p.remote_ip);
        peer.title=`对端 IP：${p.remote_ip}`;
        peer.setAttribute('aria-label',peer.title);
        route.append(peer);
        if(isFakeIP(p.remote_ip))route.append(el('span','metric-badge fake-ip','Fake-IP'));
      }
      if(Number.isInteger(code)&&code>0){
        summary.append(el('span','mono',`curl ${code}`));
      }
      if(summary.childElementCount)result.append(summary);
      comparisons.forEach(probe=>result.append(probeComparison(probe,p,group,current)));

      const latency=el('td','latency mono');
      const elapsed=Number.isFinite(p.latency_ms)&&p.latency_ms>=0?p.latency_ms:null;
      latency.append(el('span','',probeElapsed(p)));
      const bar=el('span','latency-bar'),fill=el('span');
      if(elapsed!==null){
        fill.style.setProperty('--ratio',String(elapsed/longest));
        bar.setAttribute('aria-hidden','true');
        bar.append(fill);latency.append(bar);
      }

      const cell=el('td','probe-tools'),tools=el('div','probe-tool-group');
      const button=el('button','probe-tool probe-chevron');
      button.append(document.createTextNode('详情'),icon('chevron'));
      button.setAttribute('aria-label',`展开 ${host} 的测试详情`);
      button.setAttribute('aria-expanded','false');
      button.setAttribute('aria-controls',`probe-detail-${i}`);
      const retry=el('button','probe-tool','复查');
      retry.dataset.recheck='1';
      retry.setAttribute('aria-label',`复查 ${host}`);
      retry.disabled=!!(state.busy||state.monitoring||pending||!prefsInitialized);
      retry.addEventListener('click',()=>recheckTarget(p.target));
      tools.append(button,retry);cell.append(tools);
      row.append(target,result,latency,cell);

      const detailRow=el('tr','probe-detail-row');
      detailRow.hidden=true;
      detailRow.id=`probe-detail-${i}`;
      const detail=el('td');detail.colSpan=4;
      const panel=el('div','probe-detail-panel');
      panel.append(el('p','field-help','curl 累计时点，从请求开始计时，不能相加。0 ms 可能表示此阶段未执行。'));
      const paths=el('div','probe-paths');
      for(const probe of [p,...comparisons])paths.append(renderProbePath(probe,group,current));
      panel.append(paths);detail.append(panel);detailRow.append(detail);
      button.addEventListener('click',()=>{
        const open=button.getAttribute('aria-expanded')!=='true';
        detailRow.hidden=!open;
        button.setAttribute('aria-expanded',String(open));
        button.setAttribute('aria-label',`${open?'收起':'展开'} ${host} 的测试详情`);
      });
      root.append(row,detailRow);
    });
    const emptyRow=el('tr','probe-empty-row'),emptyCell=el('td','empty');
    emptyCell.colSpan=4;emptyRow.append(emptyCell);root.append(emptyRow);
    applyProbeFilter();
  }
  function runtimeMatches(item,query){return !query||Object.values(item||{}).flat().join(' ').toLowerCase().includes(query.toLowerCase());}
  function runtimeMode(mode){return {rule:'规则模式 · Rule',global:'全局模式 · Global',direct:'直连模式 · Direct',script:'脚本模式 · Script'}[mode]||'模式未取得';}
  function listenerLabel(client){
    const ports=list(client.listener_ports);
    return ports.length?`监听端口 ${ports.join('、')}`:'';
  }
  function detectionOnly(client){return ['unsupported','detected'].includes(client.status);}
  function connectionDisplay(client,count,query){
    if(!Number.isFinite(client.connection_count)){const reason=(client.errors||[]).find(e=>e.part==='connections')?.reason||client.reason||'未读取到代理连接接口，请按下方步骤在代理软件中手动核对。';return {title:'实际连接 · 未取得',empty:reason,acquired:false};}
    return {title:`实际连接 · ${count} 条${query?'匹配':''}`,empty:query?'没有匹配的连接。可清除筛选，或在代理软件中复现故障后再次检查。':'接口快照没有返回连接。短连接可能已结束，空列表不能证明没有命中规则。',acquired:true};
  }
  function proxyClientGroups(clients){
    const inactive=client=>client.status==='not_running';
    const active=clients.filter(client=>!inactive(client));
    active.sort((a,b)=>Number(!!b.listener_ports?.length)-Number(!!a.listener_ports?.length));
    return {active,inactive:clients.filter(inactive)};
  }
  function containsCredentials(value){
    const credentials=/(?:\b(?:vmess|vless|ss|ssr|trojan|hysteria2?|hysteriav2|hy2|tuic|socks):\/\/|(?:https?|socks5h?|ftp):\/\/[^\s/]+@|https?:\/\/[^\s?#]+(?:\/|\.)(?:sub|subscribe|subscription)(?=[/?#.\s]|$)|(?:^|[^a-z0-9])(?:token|secret|passw(?:or)?d|api[_-]?key|auth(?:orization)?|subscription[_-]?(?:url|link)|cookie)["']?\s*[:=]|\bBearer\s+|-----BEGIN [^-]*PRIVATE KEY-----|\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b|\b[a-z0-9_+-]{32,}={0,2})/i;
    const tokens=/\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|sk-[A-Za-z0-9_-]{16,}|AIza[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/;
    const decoded=value.replace(/(?:%[\da-f]{2})+/gi,encoded=>{
      try{return decodeURIComponent(encoded);}catch(_){return encoded.replace(/%[\da-f]{2}/gi,byte=>String.fromCharCode(parseInt(byte.slice(1),16)));}
    });
    return [value,decoded].some(text=>credentials.test(text)||tokens.test(text)||/(?:密码|密钥|令牌|口令|验证码|订阅链接|token|cookie|secret|password)\s*[:：=]/i.test(text));
  }
  const credentialWarning='请移除凭据、密钥或订阅链接，只填写必要的文字。';
  function showInputError(id,message){
    const warning=$(id);
    if(warning.textContent!==message)warning.textContent=message;
    warning.classList.toggle('hidden',!message);
  }
  function validateManualProxy(){
    let invalid=false;
    for(const field of manualFields){
      const input=$(`manual-proxy-${field}`),unsafe=containsCredentials(input.value);
      input.setAttribute('aria-invalid',String(unsafe));
      input.disabled=pending;
      invalid=invalid||unsafe;
    }
    showInputError('manual-proxy-error',invalid?credentialWarning:'');
    $('manual-proxy-save').disabled=invalid||pending||!!selectedSession||!state.session_id;
    return !invalid;
  }
  function renderManualProxy(){
    const details=data()?.manual_proxy||{},session=shareSource(),key=JSON.stringify(manualFields.map(field=>details[field]||''));
    if(session!==manualSession||key!==manualKey){
      if(manualSession)invalidateShare();
      if(session!==manualSession)manualEdited=false;
      manualSession=session;manualKey=key;
      const labels=['软件','模式','节点','规则'],facts=el('dl','manual-proxy-values');
      manualFields.forEach((field,i)=>{
        if(!details[field])return;
        const row=el('div');row.append(el('dt','',labels[i]),el('dd','',details[field]));facts.append(row);
      });
      const card=$('manual-proxy-card');
      card.replaceChildren(el('strong','','手动补充'),facts);
      card.classList.toggle('hidden',!facts.childElementCount);
      const summary=$('share-manual-summary');
      summary.replaceChildren(el('strong','','手动补充代理信息'));
      summary.append(facts.childElementCount?facts.cloneNode(true):el('p','field-help','尚未补充'));
      if(!manualEdited)manualFields.forEach(field=>{$(`manual-proxy-${field}`).value=details[field]||'';});
    }
    $('manual-proxy-editor').classList.toggle('hidden',!!selectedSession);
    $('share-manual-edit').classList.toggle('hidden',!!selectedSession&&!manualFields.some(field=>details[field]));
    $('share-manual-edit').textContent=selectedSession?'查看来源':manualFields.some(field=>details[field])?'修改代理信息':'补充代理信息';
    validateManualProxy();
  }
  async function saveManualProxy(event){
    event.preventDefault();
    if(!validateManualProxy()||$('manual-proxy-save').disabled)return;
    const body=Object.fromEntries(manualFields.map(field=>[field,$(`manual-proxy-${field}`).value]));
    await action('/api/manual-proxy',body,'代理信息已保存。',()=>{
      manualEdited=false;invalidateShare();
    });
  }
  function renderProxyRuntime(runtime){
    const root=$('runtime-clients'),clients=list(runtime?.clients),query=$('runtime-search').value.trim(),kind=$('runtime-kind').value;root.replaceChildren();$('runtime-time').textContent=runtime?.captured_at?`快照 ${time(runtime.captured_at)}`:'本次未采集';
    if(!clients.length){root.append(empty(runtime?'本轮没有识别到代理软件或 VPN 进程。可在软件中查看监听端口、规则和连接日志。':'这次记录没有代理运行快照。重新检查可读取进程和端口信息。'));return;}
    const groups=proxyClientGroups(clients);
    groups.active.forEach(client=>{
      const block=el('article','runtime-client'),heading=el('div','runtime-client-heading');
      const onlyProcess=detectionOnly(client),listener=listenerLabel(client);
      heading.append(el('strong','',client.app||'代理软件'));
      if(listener)heading.append(el('span','runtime-mode',listener));
      if(client.mode)heading.append(el('span','runtime-mode',runtimeMode(client.mode)));
      heading.append(el('span','',onlyProcess?'控制接口未适配':client.status==='ok'?'已读取':client.status==='partial'?'部分取得':'接口未取得'));
      block.append(heading,el('p','field-help',[client.source||'本机代理状态检测',client.reason].filter(Boolean).join(' · ')));
      const errors=list(client.errors).filter(e=>e.reason!==client.reason||!e.reason);if(errors.length){const ul=el('ul','runtime-errors');errors.forEach(e=>ul.append(el('li','',`${{configs:'模式',proxies:'策略组',connections:'连接'}[e.part]||'状态'}：${e.reason||'未取得'}`)));block.append(ul);}
      const showRecords=kind!=='overview'||!!query;
      if(showRecords&&!onlyProcess&&kind!=='connections'){
        const groups=list(client.groups).filter(g=>runtimeMatches({...g,app:client.app},query)),details=el('section','runtime-groups'),sum=el('h3','',`策略组当前选择 · ${groups.length} / ${list(client.groups).length}`);details.append(sum);
        if(groups.length){const grid=el('div','runtime-group-list');groups.forEach(g=>{const row=el('div');row.append(el('strong','',g.name||'未命名策略组'),el('span','',`→ ${g.selected||'未取得选择'}`),el('small','',g.type||''));grid.append(row);});details.append(grid);}else details.append(empty(query?'没有匹配的策略组。':'没有取得策略组选择；请按下方步骤在代理软件中查看。'));block.append(details);
      }
      if(showRecords&&!onlyProcess&&kind!=='groups'){
        const connections=list(client.connections).filter(c=>runtimeMatches({...c,app:client.app},query)),display=connectionDisplay(client,connections.length,query);
        const drawer=el('section','runtime-connections'),heading=el('h3','',display.title);
        drawer.append(heading);block.append(drawer);
        if(client.connections_truncated)drawer.append(el('p','field-help',`只保留前 128 / ${client.connection_count} 条`));
        if(display.acquired&&connections.length){const wrap=el('div','runtime-table-scroll'),table=el('table','runtime-table'),thead=el('thead'),tr=el('tr');['连接目标','命中规则','实际代理链','连接开始'].forEach(label=>tr.append(el('th','',label)));thead.append(tr);table.append(thead);const body=el('tbody');connections.forEach(c=>{const row=el('tr'),target=el('td');target.append(el('strong','',c.host||c.destination_ip||'未取得目标'),el('small','',`${c.destination_ip||'IP 未取得'}${c.destination_port?':'+c.destination_port:''} · ${c.network||'协议未取得'}`));row.append(target,el('td','',`${c.rule||'未取得规则'}${c.rule_payload?' · '+c.rule_payload:''}`),el('td','',list(c.chains).join(' → ')||'未取得代理链'),el('td','',c.start?time(c.start):'未取得'));body.append(row);});table.append(body);wrap.append(table);drawer.append(wrap);}else drawer.append(empty(display.acquired?display.empty:'未取得连接快照'));
      }
      if((showRecords||client.status!=='ok')&&list(client.manual_steps).length){const d=el('section','runtime-manual'),sum=el('h3','',`在 ${client.app||'代理软件'} 中手动核对`),steps=el('ol');list(client.manual_steps).forEach(step=>steps.append(el('li','',step)));d.append(sum,steps);block.append(d);}root.append(block);
    });
    if(groups.inactive.length){
      const details=el('section','runtime-inactive'),names=groups.inactive.map(client=>client.app||'代理软件');
      details.append(el('h3','',`未运行的代理软件（${names.length}）：${names.join('、')}`));
      const items=el('ul');
      groups.inactive.forEach(client=>items.append(el('li','',`${client.app||'代理软件'} · ${client.reason||'仅发现本机配置'}`)));
      if(kind!=='overview'||query)details.append(items);root.append(details);
    }
    if(groups.active.some(c=>!detectionOnly(c)))root.append(el('p','field-help','连接快照只覆盖采集时仍在接口中的连接。连接目标、节点和规则可能包含私人信息，分享请使用“搜索与求助”。'));
  }
  function safeProbeText(p){
    const parts=['macOS 网络诊断'];
    if(Number.isInteger(p.http_code)&&p.http_code>=100&&p.http_code<=599)parts.push(`HTTP ${p.http_code}`);
    if(Number.isInteger(p.returncode)&&p.returncode>=0&&p.returncode<=99)parts.push(`curl ${p.returncode}`);
    [['dns_ms','DNS'],['connect_ms','TCP'],['tls_ms','TLS'],['ttfb_ms','首字节'],['latency_ms','总耗时']].forEach(([key,label])=>{if(Number.isFinite(p[key])&&p[key]>=0)parts.push(`${label} ${Math.round(p[key])}ms`);});
    if(p.route==='no_explicit_proxy')parts.push('未指定应用层代理');else if(p.route==='explicit_proxy')parts.push('指定本机代理');
    return parts.join(' · ');
  }
  async function copyToolText(text,message){
    const from=currentView;
    try{let copied=false;if(navigator.clipboard&&window.isSecureContext){try{await navigator.clipboard.writeText(text);copied=true;}catch(_){}}
      if(!copied){const area=el('textarea');area.value=text;document.body.append(area);area.select();try{copied=document.execCommand('copy');}finally{area.remove();}}
      if(!copied)throw new Error('系统未允许复制');if(from===currentView)toast(message||'已复制。');
    }catch(e){if(from===currentView)toast(`复制失败：${e.message}`);}
  }
  function openEvidence(query=''){ $('evidence-search').value=query;$('evidence-category').value='all';$('evidence-problems').checked=false;renderEvidence(sample()?.evidence);view('evidence');renderControls();}
  async function recheckTarget(target){
    if(pending||state.busy||state.monitoring){toast('当前检查或持续观察正在进行，请完成或停止后复查。');return;}
    try{
      const {targets,extra_proxy,include_logs}=validateSettings({targets:target,extra_proxy:$('extra-proxy').value,include_logs:$('include-logs').checked});
      invalidateShare();selectedSession='';history=null;selectedSample=-1;view('overview');render(true);
      await action('/api/collect',{targets,extra_proxy,include_logs,save_prefs:false},'已发起单站复查。');
    }catch(e){error(e.message);}
  }
  function snapshotChanges(previous,current){
    if(!previous)return ['这是本段记录的第一次检查，没有上一轮可比较。'];
    const changes=[];
    const oldFacts=new Map((previous.facts||[]).map(f=>[f.id,f]));(current.facts||[]).forEach(f=>{const before=oldFacts.get(f.id);if(before&&JSON.stringify(before.value)!==JSON.stringify(f.value))changes.push(`${f.label||f.id}：${stringify(before.value)} → ${stringify(f.value)}`);});
    const beforeClients=new Map((previous.proxy_runtime?.clients||[]).map(c=>[c.app,c]));(current.proxy_runtime?.clients||[]).forEach(c=>{const old=beforeClients.get(c.app);if(!old)return;if(old.mode!==c.mode)changes.push(`${c.app} 模式：${runtimeMode(old.mode)} → ${runtimeMode(c.mode)}`);const groups=new Map((old.groups||[]).map(g=>[g.name,g.selected]));(c.groups||[]).forEach(g=>{if(groups.has(g.name)&&groups.get(g.name)!==g.selected)changes.push(`${c.app} / ${g.name}：${groups.get(g.name)} → ${g.selected}`);});});
    const probes=new Map((previous.probes||[]).map(p=>[p.target+'|'+p.route,p]));(current.probes||[]).forEach(p=>{const old=probes.get(p.target+'|'+p.route);if(!old)return;if(old.http_code!==p.http_code||old.returncode!==p.returncode)changes.push(`${p.target}（${probeRouteLabel(p,current.probes)}）：${probeOutcome(old,previous)} → ${probeOutcome(p,current)}`);if(Number.isFinite(old.latency_ms)&&Number.isFinite(p.latency_ms)&&p.latency_ms-old.latency_ms>=500&&p.latency_ms>=old.latency_ms*2)changes.push(`${p.target}（${probeRouteLabel(p,current.probes)}）耗时增加：${Math.round(old.latency_ms)} → ${Math.round(p.latency_ms)} ms`);});
    return changes.length?changes:['已采集的配置、代理模式/策略选择和网站状态没有变化；短暂断连仍可能发生在两次采样之间。'];
  }
  function renderSampleComparison(samples){
    const root=$('sample-comparison');root.replaceChildren();if(!samples.length)return;const index=selectedSample>=0&&selectedSample<samples.length?selectedSample:samples.length-1,current=samples[index],heading=el('div','section-heading');heading.append(el('h2','',`第 ${index+1} / ${samples.length} 次 · ${time(current.timestamp)}`));const open=el('button','text-button','查看这次完整结果');open.addEventListener('click',()=>{selectedSample=index;render(true);view('overview');});heading.append(open);root.append(heading);
    const outputs=el('div','sample-probe-results');list(current.probes).forEach(p=>outputs.append(el('p',probeTone(p),`${targetHosts([p.target])[0]} · ${probeRouteLabel(p,current.probes)} · ${probeOutcome(p,current)} · ${Number.isFinite(p.latency_ms)?Math.round(p.latency_ms)+' ms':'耗时未取得'}`)));root.append(outputs,el('h3','',index?'与上一次相比':'比较结果'));const changes=el('ul','sample-diff');snapshotChanges(samples[index-1],current).forEach(change=>changes.append(el('li','',change)));root.append(changes);
  }
  function evidenceCategory(e){const text=[e.id,e.label].join(' ').toLowerCase();if(/probe_|网站|curl/.test(text))return 'probe';if(/dns|解析/.test(text))return 'dns';if(/log|日志/.test(text))return 'logs';if(/proxy|vpn|tunnel|代理|隧道/.test(text))return 'proxy';if(/route|ifconfig|interface|netstat|接口|路由|网卡/.test(text))return 'network';return 'other';}
  function renderFindings(items){const all=list(items),hasAssessment=list(sample()?.assessment?.issues).length>0,issues=all.filter(f=>f.level!=='info'&&!/默认流量入口经过隧道/.test(f.title||'')&&(!hasAssessment||!/指定本机代理后收到 HTTP|部分网站测试失败|部分网站返回 HTTP/.test(f.title||'')));const root=$('findings');root.replaceChildren();root.closest('.additional-findings').classList.toggle('hidden',!issues.length);$('finding-count').textContent=issues.length?`${issues.length} 项`:'';if(!issues.length)return;issues.forEach(f=>{const row=el('article',`finding ${statusLevel(f.level)}`),sum=el('h3','finding-title',f.title);const body=el('div','finding-body');[['检查结果',f.evidence],['可能原因',f.explanation],['排查建议',f.next_step]].forEach(([label,value])=>{if(value){const p=el('p');p.append(el('b','',`${label}：`),document.createTextNode(stringify(value)));body.append(p);}});if(f.search){const b=el('button','text-button','生成可分享的搜索词');b.addEventListener('click',openShare);body.append(b);}row.append(sum,body);root.append(row);});}
  function renderRepairs(current){
    const note=current?.assessment?.snapshot_note;
    $('snapshot-note').textContent=note||'';
    $('snapshot-guidance').classList.toggle('hidden',!note);
    const options=list(current?.remedies),root=$('repair-options');
    $('repair-section').classList.toggle('hidden',!options.length);
    root.replaceChildren();
    options.forEach(item=>{
      const card=el('article','action-card'),summary=el('header','action-heading'),body=el('div','action-body');
      summary.append(el('h3','',item.title),el('span','field-help',`风险：${item.risk}`));
      body.append(el('h4','','触发证据'),el('p','',item.evidence),el('h4','','操作影响'),el('p','',item.explanation));
      const steps=el('ol','action-steps');
      list(item.gui_steps).forEach(step=>steps.append(el('li','',step)));
      body.append(el('h4','','操作步骤'),steps);
      list(item.commands).forEach(command=>{
        const row=el('div','repair-command'),copy=el('button','text-button','复制');
        copy.type='button';
        copy.setAttribute('aria-label',`复制命令：${command.cmd}`);
        copy.addEventListener('click',()=>copyToolText(command.cmd,'已复制命令。'));
        row.append(el('code','',command.cmd),copy);
        if(command.needs_admin)row.append(el('strong','command-admin','需要管理员密码'));
        body.append(row,el('p','',command.note));
      });
      body.append(el('h4','','恢复方法'),el('p','',item.undo),el('h4','','验证方法'),el('p','',item.verify));
      card.append(summary,body);root.append(card);
    });
  }
  function renderSessionConclusion(session,count){
    const root=$('session-conclusion');
    root.replaceChildren();
    if(!session?.enough){
      const rounds=session?.sample_count??count;
      root.append(el('p','description',rounds<3?`已观察 ${rounds} 轮，至少 3 轮后给出结论`:'本段记录缺少会话结论。'));
      return;
    }
    root.append(el('h3','',session.title),el('p','',session.explanation),el('p','',`影响范围：${session.scope_explanation}`));
    const targets=Object.entries(session.targets||{});
    if(targets.length){
      const rows=el('ul','session-targets');
      for(const [key,stats] of targets){
        const split=key.lastIndexOf('|'),url=key.slice(0,split);
        const route=key.slice(split+1)==='explicit_proxy'?'指定本机代理':'未指定代理';
        const latency=value=>Number.isFinite(value)?`${value} 毫秒`:'未取得';
        const row=el('li');
        row.append(el('strong','',url),el('span','',route),
          el('span','',`网络可达率 ${Number((stats.success_rate*100).toFixed(1))}%`),
          el('span','',`最长连续失败 ${stats.longest_fail_streak} 轮`),
          el('span','',`P50 ${latency(stats.latency?.p50)}`),el('span','',`P95 ${latency(stats.latency?.p95)}`));
        rows.append(row);
      }
      root.append(rows);
    }
    const triggers=list(session.triggers);
    if(triggers.length){
      root.append(el('h3','','疑似触发因素'));
      for(const trigger of triggers){
        const changes=list(trigger.changes);
        root.append(el('p','',`${time(trigger.timestamp,true)} · ${changes.length?changes.join('；'):'没有可对照的配置变化'}`));
      }
    }
  }
  function renderTimeline(items,samples){renderSampleComparison(samples);const strip=$('sample-strip');strip.replaceChildren();samples.forEach((s,i)=>{const b=el('button',`sample-tick ${statusLevel(s.summary?.level)}${selectedSample===i||(selectedSample===-1&&i===samples.length-1)?' selected':''}`);b.title=`${time(s.timestamp)} · ${s.assessment?.title||s.summary?.title||'检查记录'}`;b.textContent=time(s.timestamp).slice(0,5);b.setAttribute('aria-label',b.title);b.setAttribute('aria-pressed',String(b.classList.contains('selected')));b.addEventListener('click',()=>{selectedSample=i;render(true);strip.children[i]?.focus({preventScroll:true});});strip.append(b);});$('timeline-range').textContent=samples.length?`${time(samples[0].timestamp)} — ${time(samples[samples.length-1].timestamp)}`:'尚无记录';$('timeline-hint').classList.toggle('hidden',!samples.length);$('observation-latest').classList.toggle('hidden',!samples.length);$('observation-latest').textContent=samples.length?`最近一次：${samples[samples.length-1].summary?.title||'检查已完成'}`:'';$('observation-counts').textContent=`${samples.length} 次检查 · ${items.length} 条变化与备注`;const root=$('timeline');root.replaceChildren();if(!items.length){root.append(empty('尚未记录到网络设置变化或故障备注。'));return;}items.filter(e=>$('timeline-filter').value==='all'||($('timeline-filter').value==='notes'?e.title==='人工标记':!['人工标记','开始观察','停止观察','观察结束'].includes(e.title))).slice().reverse().forEach(e=>{const row=el('div','timeline-item'),content=el('div');const eventTitle=e.title==='人工标记'?'故障备注':e.title||'记录';let detail=stringify(e.detail);if(e.title==='开始观察')detail=detail.replace(/目标间隔 (\d+) 秒，最长 (\d+) 秒；.*$/,(_,interval,duration)=>`每 ${interval} 秒检查一次，计划观察 ${Number(duration)/60} 分钟。`);content.append(el('strong','',eventTitle),el('p','',detail));row.append(el('time','',time(e.timestamp)),content);root.append(row);});}
  function evidenceMatches(e,query,onlyProblems){const searchable=[e.label,e.id,Array.isArray(e.command)?e.command.join(' '):e.command,e.output,e.error].join(' ').toLowerCase();return (!query||searchable.includes(query.toLowerCase()))&&(!onlyProblems||e.status!=='ok'||Number(e.returncode)>0);}
  function renderEvidence(items){const root=$('evidence'),all=list(items),query=$('evidence-search').value.trim(),onlyProblems=$('evidence-problems').checked;root.replaceChildren();$('evidence-clear').classList.toggle('hidden',!query&&!onlyProblems);const category=$('evidence-category').value;const filtered=all.filter(e=>evidenceMatches(e,query,onlyProblems)&&(category==='all'||evidenceCategory(e)===category));$('evidence-count').textContent=`${filtered.length} / ${all.length} 项`;if(!filtered.length){root.append(empty(all.length?'没有匹配的原始信息。清除搜索和筛选可查看全部项目。':'完成一次检查后，这里会显示系统命令和原始输出。'));return;}filtered.forEach(e=>{const d=el('article','evidence-item'),sum=el('h3','evidence-heading',e.label||e.id);sum.append(el('span',`evidence-status ${e.status}`,`${levelText[e.status]||e.status||'未知'}${Number.isFinite(e.duration_ms)?` · ${Math.round(e.duration_ms)} ms`:''}`));const meta=el('div','evidence-meta',`命令：${Array.isArray(e.command)?e.command.join(' '):e.command||'程序内读取，无系统命令'}`),pre=el('pre','',`${e.output||'（没有标准输出）'}${e.error?`\n\n错误 / 限制：\n${e.error}`:''}`);const copy=el('button','text-button','复制本机命令与输出');copy.title='含本机敏感信息，仅供本机核对；对外分享请使用预览';copy.addEventListener('click',()=>copyToolText(`${meta.textContent}\n${pre.textContent}`,'已复制本机原文，可能包含私人信息。对外分享请使用“搜索与求助”预览。'));d.append(sum,meta,pre,copy);root.append(d);});}
  function render(force=false){renderControls();renderSessions();const current=sample(),samples=list(data()?.samples),events=list(data()?.events);const key=JSON.stringify([selectedSession,selectedSample,samples.length,current?.timestamp,events.length,state.error]);if(!force&&key===lastRenderKey)return;lastRenderKey=key;$('sample-time').textContent=current?`${selectedSample>=0?'选中检查 · ':''}${time(current.timestamp,true)}${Number.isFinite(current.duration_ms)?` · 耗时 ${(current.duration_ms/1000).toFixed(1)} 秒`:''}`:'';$('evidence-time').textContent=current?time(current.timestamp,true):'';renderFacts(current?.facts);renderProbes(current?.probes);renderFindings(current?.findings);renderHeroTargets(current);renderAssessment(current);renderRepairs(current);renderSessionConclusion(data()?.session_assessment, samples.length);renderTimeline(events,samples);renderEvidence(current?.evidence);renderProxyRuntime(current?.proxy_runtime);}
  async function refresh(){if(quitting)return;if(refreshing)return refreshing;clearTimeout(pollTimer);refreshing=(async()=>{try{const next=await api('/api/state');if(!next||typeof next!=='object')throw new Error('本地工具返回了空状态。');if(!selectedSession&&(sharePreview||shareGenerating)&&JSON.stringify(state.reproduction)!==JSON.stringify(next.reproduction))invalidateShare();state=next;restorePrefs(state.prefs);$('connection-status').textContent='';error(state.error||'');render();}catch(e){error(`无法读取本地工具：${e.message} 已有结果仍可查看；如果工具已退出，请重新启动。`);$('connection-status').textContent='本地连接中断';}finally{refreshing=null;if(!quitting)pollTimer=setTimeout(refresh,2000);}})();return refreshing;}
  async function action(path,body,message,afterSuccess){
    if(pending)return false;
    const from=currentView;pending=true;renderControls();renderSessions();
    try{
      await api(path,body);
      if(afterSuccess)await afterSuccess();
      if(refreshing)await refreshing;
      await refresh();
      if(message&&from===currentView)toast(message);
      return true;
    }catch(e){error(e.message);return false;}
    finally{pending=false;renderControls();renderSessions();}
  }
  async function start(kind){if(!prefsInitialized)return;try{clearQuickError();invalidateShare();$('settings-error').classList.add('hidden');const config=options();selectedSession='';history=null;selectedSample=-1;view(kind==='start'?'timeline':'overview');render(true);await action(`/api/${kind}`,config,kind==='start'?'已开始观察。':'已开始检查。');}catch(e){showInputError('settings-error',e.message);view('overview');markQuickError(e);}}
  async function loadSession(id){const request=++sessionRequest;try{const result=id?await api(`/api/session?id=${encodeURIComponent(id)}`):null;if(request!==sessionRequest)return;if(id!==selectedSession)invalidateShare();history=id?{...(result||{}),samples:list(result?.samples),events:list(result?.events)}:null;selectedSession=id;selectedSample=-1;render(true);return true;}catch(e){if(request!==sessionRequest)return;error(e.message);return false;}}
  function shareActionAllowed(preview,reviewed,kind){return !!preview?.review_id&&(kind==='search'||reviewed===true);}
  function shareResponseCurrent(request,currentRequest,session,currentSession){return request===currentRequest&&session===currentSession;}
  function shareSource(){return selectedSession||state.session_id||'';}
  function shareOptions(){return {include_domains:$('share-domains').checked,include_notes:$('share-notes').checked,include_raw:$('share-raw').checked,include_connections:$('share-connections').checked,include_proxy_details:$('share-proxy-details').checked,context:$('share-context').value.trim()};}
  function changeSharePreset(preset){
    const privateMode=preset==='private', personalMode=preset==='personal';
    $('preset-private').checked=privateMode;
    $('preset-personal').checked=personalMode;
    if(privateMode||personalMode){
      $('share-domains').checked=personalMode;
      $('share-proxy-details').checked=personalMode;
      for(const id of ['share-notes','share-raw','share-connections'])$(id).checked=false;
    }
    $('share-custom').classList.toggle('hidden',privateMode||personalMode);
    invalidateShare();
    renderShareControls();
  }
  function invalidateShare(){
    sharePreview=null;shareSession='';shareGeneration++;shareGenerating=false;$('share-reviewed').checked=false;
    ['share-ai-text','share-search-text','share-question-text','share-agent-text','share-preview-text'].forEach(id=>$(id).value='');
    $('export-status').classList.add('hidden');$('share-error').classList.add('hidden');$('share-after-export').classList.add('hidden');$('share-ready').classList.add('hidden');
  }
  function renderShareControls(){
    if(sharePreview&&shareSession!==shareSource())invalidateShare();
    const count=list(data()?.samples).length,ready=!!sharePreview,reviewed=$('share-reviewed').checked;
    $('share-empty').classList.toggle('hidden',!!count);$('share-workspace').classList.toggle('hidden',!count);$('share-draft').classList.toggle('hidden',ready);$('share-state').textContent=!count?'待检查':shareGenerating?'生成中':ready?(reviewed?'已复核':'待复核'):'待生成';$('share-context-count').textContent=`${$('share-context').value.length} / 500`;$('share-builder').classList.toggle('hidden',!count);$('share-ready').classList.toggle('hidden',!ready);
    $('share-source').textContent=count?`${selectedSession?'所选历史记录':'当前记录'} · ${count} 次检查`:'';
    const invalidContext=containsCredentials($('share-context').value);
    $('share-context').setAttribute('aria-invalid',String(invalidContext));
    showInputError('share-context-error',invalidContext?credentialWarning:'');
    $('share-proxy-details-hint').textContent=$('share-proxy-details').checked?'保留节点原名，分享清理后的规则文字。域名按上方选项处理':'关闭时用节点代号，隐藏手动规则文字';
    $('share-personal-warning').classList.toggle('hidden',!$('share-domains').checked||!$('share-proxy-details').checked);
    $('share-refresh').disabled=replayBusy(data())||invalidContext||pending||shareGenerating;
    $('share-generate').disabled=replayBusy(data())||!count||invalidContext||pending||shareGenerating;$('share-generate').textContent=shareGenerating?'正在生成…':ready?'重新生成':'生成求助资料';
    $('share-pending').textContent=replayBusy(data())?'复现结束后，请重新生成并核对预览。':shareGenerating?'仅在本机处理，正在隐藏身份信息。':ready?'修改后请重新生成。':'仅在本机处理，不会自动发送。';
    $('copy-search').disabled=!shareActionAllowed(sharePreview,reviewed,'search');
    ['copy-ai','export-ai','copy-summary','copy-agent','export-zip','export-html','export-md'].forEach(id=>$(id).disabled=!shareActionAllowed(sharePreview,reviewed,'support')||(id.startsWith('export-')&&shareDownloading));
    $('share-review-required').classList.toggle('hidden',reviewed);
    $('share-state').classList.toggle('ok',ready&&reviewed);
    const newData=ready&&count>Number(sharePreview.scope?.sample_count||0);$('share-new-data-wrap').classList.toggle('hidden',!newData);
    $('share-new-data').textContent=newData?'有新检查结果；当前预览仍是生成时的快照。':'';
  }
  function openShare(){view('share');renderControls();}
  async function generateShare(){
    if(replayBusy(data())||shareGenerating||pending||containsCredentials($('share-context').value))return;invalidateShare();const request=++shareGeneration,session=shareSource();
    shareGenerating=true;$('share-error').classList.add('hidden');renderShareControls();
    try {
      const result=await api('/api/share-preview',{session,options:shareOptions()});
      if(!shareResponseCurrent(request,shareGeneration,session,shareSource()))return;
      if(!result?.review_id)throw new Error('没有生成有效的资料，请重新生成。');
      sharePreview=result;shareSession=session;
      $('share-ai-text').value=String(result.ai_chat_text||'');
      selectPreview('ai');
      $('share-search-text').value=String(result.search_text||'');$('share-question-text').value=String(result.question_text||'');$('share-agent-text').value=String(result.agent_prompt||'');$('share-preview-text').value=String(result.preview_text||'');
      const scope=result.scope||{};$('export-scope').textContent=`${time(scope.started,true)} — ${time(scope.ended,true)} · ${scope.sample_count||0} 次检查`;
      [['share-included','included'],['share-removed','removed'],['share-warnings','warnings']].forEach(([id,key])=>{$(id).replaceChildren(...list(result.privacy?.[key]).map(text=>el('li','',stringify(text))));});
      $('share-ready').classList.remove('hidden');if(currentView==='share')toast('资料已生成，请核对要发给 AI 的全文。');
    }catch(e){if(request===shareGeneration){$('share-error').textContent=`生成失败：${e.message}`;$('share-error').classList.remove('hidden');}}
    finally{if(request===shareGeneration)shareGenerating=false;renderShareControls();}
  }
  async function copyShare(kind){
    if(!shareActionAllowed(sharePreview,$('share-reviewed').checked,kind))return;
    const field={ai:'ai_chat_text',search:'search_text',question:'question_text',agent:'agent_prompt'}[kind],text=String(sharePreview[field]||'');
    let copied=false;
    try {
      if(navigator.clipboard&&window.isSecureContext){try{await navigator.clipboard.writeText(text);copied=true;}catch(_){}}
      if(!copied){const area=el('textarea');area.value=text;area.style.position='fixed';area.style.opacity='0';document.body.append(area);area.focus();area.select();try{copied=document.execCommand('copy');}finally{area.remove();}}
      if(!copied)throw new Error('请选中预览中的文字，按 ⌘C 复制。');
      const message={ai:'全文已复制，可粘贴到 AI 对话。',search:'关键词已复制。粘贴到搜索引擎；请勿一并粘贴原始日志。',question:'问题描述已复制。可粘贴给协助者；需要详细参数时，再附上求助 ZIP。',agent:'Agent 提示词已复制。上传求助 ZIP 后粘贴，让对方先读“交给Agent.md”。'}[kind];
      if(currentView==='share')toast(message);$('export-status').textContent=message;$('export-status').classList.remove('hidden');
    }catch(e){if(currentView==='share')toast(`复制未完成：${e.message}`);}
  }
  async function download(format){
    if(shareDownloading||!shareActionAllowed(sharePreview,$('share-reviewed').checked,'support'))return;
    const review=sharePreview.review_id,request=shareGeneration,session=shareSession;shareDownloading=true;renderShareControls();
    try {
      const blob=await api(`/api/export?review=${encodeURIComponent(review)}&reviewed=1&format=${format}`,undefined,true);
      if(request!==shareGeneration||review!==sharePreview?.review_id||!$('share-reviewed').checked)return;
      const url=URL.createObjectURL(blob),a=el('a');a.href=url;a.download=format==='ai'?`NetworkLens-AI对话-${new Date().toISOString().replace(/[:.]/g,'-')}.md`:`NetworkLens-${session||'report'}.${format}`;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
      $('export-status').textContent=window.netlensNative?'请选择文件保存位置。':'下载已发起，请在浏览器下载列表确认文件。';$('export-status').classList.remove('hidden');$('share-after-export').classList.toggle('hidden',format!=='zip'||!!window.netlensNative);
    }catch(e){if(request===shareGeneration){$('export-status').textContent=`导出未完成：${e.message} 如预览已过期，请重新生成并核对。`;$('export-status').classList.remove('hidden');}}
    finally{shareDownloading=false;renderShareControls();}
  }
  document.querySelectorAll('[data-icon]').forEach(node=>node.append(icon(node.dataset.icon)));
  document.querySelectorAll('dialog').forEach(dialog=>{dialog.addEventListener('close',notifyNative);dialog.addEventListener('cancel',()=>setTimeout(notifyNative,0));});
  if(window.netlensNative)document.documentElement.classList.add('native');
  const helpArticles=[
  {title:'自动跟随系统代理和手动对照代理有什么区别？',category:'代理与 VPN',keywords:'端口识别 监听端口 系统代理 对照代理 自动跟随 手动指定 scutil netstat',paras:['自动跟随会读取 macOS 当前启用的本机系统代理，用其地址和端口进行指定代理测试。手动选用端口或填写地址后，这项测试改用你选的对照代理。点击“恢复自动跟随”，下次检查会重新读取系统代理。','同一网址有已确认适用的系统代理时，检查和观察结论依据系统代理的结果。未指定代理的请求仍可能经过 VPN 或 TUN。只有这条对照路径失败时，若 App 仍不可用，可核对它是否跟随系统代理。','未启用本机系统代理时，工具会列出本机正在监听的常见代理端口。监听只说明有程序在使用该端口，协议和用途请以代理软件设置为准。选择前不会自动通过这些候选端口发送请求。','手动指定只影响本工具的对照检查，不会更改 Mac 或其他软件的代理设置。']},

  {title:'怎样把检查结果发给 AI、自己搜索或交给技术人员？',category:'记录与分享',keywords:'搜索 求助 交接 交给Agent AI 提示词 ZIP 导出',paras:['完成检查或选取历史记录后，打开“搜索与求助”，补充实际失败的 App、操作、时间和现象，再生成资料。','核对预览后，复制对话全文粘贴到 Cherry Studio 或 ChatGPT，也可以将保存的 .md 文件拖入对话框。自己搜索时，复制搜索关键词即可。默认关键词不带网址、IP 和手写内容。','技术人员或支持解压的 Agent 可以使用完整 ZIP。解压后打开 report.html 可查看报告，交给Agent.md 包含分析指引。','保存的资料只包含生成预览时已有的检查。持续观察有新结果时，重新生成后再核对和导出。']},
  {title:'默认隐藏哪些隐私项？分享前怎样核对？',category:'记录与分享',keywords:'隐私 安全 密码 订阅 链接 token Cookie 凭据 私密 分享 明文',paras:['密码、验证码、Cookie、访问令牌和代理订阅链接可能被用于登录账号或使用你的服务。请勿填写在问题描述中，也不要上传到论坛、搜索引擎或其他 AI。','IP 地址、公司内网域名、设备名称、邮箱、用户目录和手写备注可能识别个人或组织。隐私导出默认隐藏域名、IP、设备和节点标识，不附备注、代理连接快照或原始命令输出。完整导出会保留域名和节点名，只建议发给自己配置的 AI。连接快照、备注和原始输出需在高级选项中单独开启。','自动清理不能识别所有人名、业务内容和自由文本。生成后逐项检查问题描述与完整预览；发现私人内容时，取消相应选项或修改补充说明，再重新生成。','“原始信息”页面显示本机原文。不要直接截图或复制全部原始日志外发；应使用已预览的导出文件。发给 AI 也属于向外分享。']},
  {title:'连接关闭或接收数据中断（curl 52 / curl 56）',category:'网站与应用',keywords:'连接关闭 连接中断 接收失败 curl 52 curl 56',paras:['curl 52 表示连接建立后，对方没有返回 HTTP 状态码就关闭了连接；curl 56 表示接收服务器数据时发生错误。','点击本条结果中的网址，在浏览器打开并记录具体提示。使用代理时，打开代理软件的日志，查找同一域名和时间附近的连接关闭或传输错误。','再次检查后，对照其他网址：多个网址同时中断时核对本机网络和代理连接；仅一个网址反复失败时，核对该网站及其代理规则。']},
  {
    "title": "第一次使用：从检查到排查",
    "category": "开始使用",
    "keywords": "开始检查 再次检查 使用方法",
    "paras": [
      "点击“当前检查”中的“开始检查”。通常约 20 秒后，页面会显示所查网址、HTTP 状态码，以及网页下载是否完成。每个网址只代表该网址本次请求的结果。",
      "从第一张“排查步骤”卡片开始：先看记录到的错误，再按编号操作。点击卡片中的网址可打开浏览器，验证同一个网站。完成建议的操作后，回到本页点击“再次检查”。",
      "如果问题时有时无，打开“持续观察”，选择间隔和时长后开始。发生卡顿、断连或恢复时，写明 App 名称、正在进行的操作和报错，再点击“保存备注”。"
    ]
  },
  {
    "title": "本工具到底检查了什么",
    "category": "开始使用",
    "keywords": "这次会检查什么 只读 检查范围 目标 对象 curl 超时 下载限制 1MiB",
    "paras": [
      "本工具只读采集这台 Mac 的网络接口、默认路由、DNS 服务器、系统代理和 VPN／TUN 信息。检查和修复建议均不会修改网络设置。在“当前检查”可将默认的五个网址替换为出现问题的网站，最多六个。",
      "每个网址在未指定代理的路径上发送一次 HTTP GET 请求。有可用的对照代理时，会额外通过该代理请求同一网址。每条路径分别记录域名解析、TCP 连接、TLS 安全连接和内容下载的结果。建立连接限时 3 秒，一次请求总计限时 6 秒；正文最多下载 1 MiB。检查不会加载页面里的图片、脚本等其他资源，也不会跟随网页跳转。",
      "curl 没有使用浏览器的 Cookie 和登录账号。需要登录、视频通话、上传或长时间连接的功能，请回到对应 App 实际操作，再结合这里同一时刻的结果判断。",
      "“未指定代理”路径仍可能经过系统 VPN 或 TUN。打开“原始信息”可查看本轮实际配置、检查范围和命令输出。",
      "“本机代理软件”优先显示正在监听系统代理或手动对照代理端口的进程。即使软件未适配控制接口，也可据此找到对应软件，手动查看模式、规则和连接日志。仅检测到软件在运行时，还需核对它是否接管了故障 App 的流量。已适配的控制接口可以提供模式、策略组和连接快照，短连接可能在采集前已结束。"
    ]
  },
  {
    "title": "HTTP 200，但网页下载超时（curl 28）",
    "category": "网站与应用",
    "keywords": "下载 超时 HTTP 200 curl 28 正文 6秒",
    "paras": [
      "HTTP 200 表示服务器已接受这次请求并开始返回正常响应；curl 28 表示请求达到时间限制。本工具中，两者一起出现时，说明已收到 HTTP 200，但网页内容未在 6 秒内下载完。",
      "点击结果中的域名，在浏览器打开同一网址。若页面能正常显示，请回到原来的 App 重试发生故障的功能；若页面持续加载或内容缺失，记录浏览器报错和时间，再点击“再次检查”。",
      "若多次检查都超时，打开“持续观察”并保存故障备注。对照其他网址：仅一个网站超时，优先核对该网站、代理规则和代理服务器；多个网站同时超时，再检查当前 Wi‑Fi／有线网络及 VPN 连接。"
    ]
  },
  {
    "title": "网页能打开，App 却连不上",
    "category": "网站与应用",
    "keywords": "网页能打开App却连不上 应用 软件 浏览器正常 聊天 登录",
    "paras": [
      "浏览器和 App 可能使用不同的代理设置、登录账号和服务地址。网站首页可以下载时，App 的登录接口、消息连接或上传接口仍可能失败。",
      "回到发生问题的 App，重复原来的操作，例如发送消息或上传文件，记录完整错误和时间。打开该 App 的“设置”，查找“网络”“连接”或“代理”；若存在代理设置，核对地址、端口和代理类型是否与当前代理软件一致。",
      "如果 App 报“登录过期”或“需要认证”，按 App 提示重新登录；如果报连接超时，先保存错误，在本工具开始持续观察。把 App 故障时间与相邻检查结果对照，可以判断网页请求是否也在同一时段失败。"
    ]
  },
  {
    "title": "DNS 解析失败：网址未转换为 IP 地址",
    "category": "基础概念",
    "keywords": "DNS 域名 curl 5 curl 6 找不到服务器 无法解析",
    "paras": [
      "DNS 解析是把域名（例如 www.apple.com）转换为 IP 地址。curl 6 表示目标网站域名解析失败；curl 5 表示代理服务器域名解析失败。解析失败时，后续网站连接通常还没有开始。",
      "先在“检查设置”核对网址拼写，再点击“再次检查”。如果只有一个域名失败，在浏览器打开同一网址，确认是否存在拼写错误或网站已停止服务。",
      "如果多个域名都失败，打开苹果菜单 → 系统设置 → 网络 → 当前使用的网络 → 详细信息 → DNS，记录 DNS 服务器地址。使用公司网络或 VPN 时，向管理员核对这些地址是否符合当前网络要求；更改前保留原设置，以便恢复。"
    ]
  },
  {
    "title": "TCP 连接失败（curl 7）",
    "category": "基础概念",
    "keywords": "连接失败 Connection refused 端口 curl 7 TCP",
    "paras": [
      "TCP 连接用于让电脑与网站服务器或代理服务器建立通信。curl 7 表示连接失败。具体失败对象请查看该网址的“详情”和“原始信息”。",
      "如果失败对象是 127.0.0.1 或 localhost，这是本机代理。打开代理软件，确认它正在运行，并找到 HTTP／SOCKS 监听端口；把“检查设置”中的代理地址与软件显示的协议、地址和端口逐项核对。",
      "如果失败对象是网站服务器，在浏览器打开同一网址。仅这个网站失败时，核对网站服务和代理规则；多个网站都失败时，打开系统设置 → 网络，确认当前网络已连接，并查看 VPN 是否显示错误。"
    ]
  },
  {
    "title": "TLS 连接失败或证书校验失败",
    "category": "基础概念",
    "keywords": "TLS SSL 证书 证书校验 curl 35 curl 60 安全连接",
    "paras": [
      "TLS 是 HTTPS 使用的加密连接。curl 35 表示建立 TLS 连接时失败；curl 60 表示服务器证书未通过校验。证书用于确认连接的服务器身份。",
      "在浏览器打开同一网址，记录证书或安全连接提示；同时确认 Mac 的日期、时间和时区正确。如果多个网站都出现证书错误，核对代理软件、公司网络或安全软件是否进行了 HTTPS 检查。",
      "公司网络需要专用证书时，请管理员确认应安装的证书和来源。保留完整证书错误进行搜索，避免跳过证书校验后继续输入账号或密码。"
    ]
  },
  {
    "title": "HTTP 401、403、407、429 分别表示什么",
    "category": "网站与应用",
    "keywords": "拒绝访问 登录 认证 限流 HTTP 状态码 HTTP 401 HTTP 403 HTTP 407 HTTP 429",
    "paras": [
      "HTTP 状态码由网站或代理返回，用来说明如何处理请求。401 通常要求登录；403 表示拒绝本次访问；407 表示代理要求身份认证；429 表示请求过于频繁。",
      "401 或 403：点击域名在浏览器打开，完成网站要求的登录或验证，再重试原来的功能。如果浏览器可用而本工具仍报 403，网站可能限制了 curl 这类自动请求。",
      "407：打开代理软件或联系网络管理员，核对代理账号和认证设置。429：按网站提示等待后重试；持续观察时可适当延长检查间隔。记录状态码和域名，方便搜索该服务的具体处理方法。"
    ]
  },
  {
    "title": "HTTP 500、502、503、504：服务器错误",
    "category": "网站与应用",
    "keywords": "服务器错误 服务端错误 HTTP 500 502 503 504",
    "paras": [
      "5xx 状态码表示处理请求的服务器或中间代理出现错误。500 是服务器内部错误，502 是网关收到无效响应，503 是服务暂时不可用，504 是网关等待上游服务器超时。",
      "在浏览器打开同一网址，查看是否显示维护公告或相同错误。只有这个网站出错时，稍后再试，并查询该网站的服务状态；使用代理时，也核对代理软件是否报告连接失败。",
      "保存发生时间、域名和状态码。多次复查仍失败时，用问题卡的“搜索关键词”查找该网站对应的错误说明。"
    ]
  },
  {
    "title": "HTTP 3xx：网站要求跳转到其他页面",
    "category": "网站与应用",
    "keywords": "网页跳转 重定向 301 302 307 308",
    "paras": [
      "301、302、307、308 等状态码表示网站要求转到另一个地址，常见于登录页面、地区页面或网址更换。本工具保留首次响应，不继续访问跳转地址。",
      "点击检查结果中的网址，在浏览器查看跳转后的页面。若进入正常页面，说明这次跳转可以完成；若反复跳转或进入错误页，请记录最终网址和浏览器提示，再检查网站登录状态及代理设置。"
    ]
  },
  {
    "title": "下载达到 1 MiB 限额（curl 63）",
    "category": "网站与应用",
    "keywords": "1MiB 下载限额 大小 curl 63",
    "paras": [
      "为控制每次检查的流量，本工具最多下载 1 MiB 正文，约 1.05 MB。curl 63 表示内容大小触发了这个限制；此时可能已收到 HTTP 状态码，但正文没有全部下载。",
      "点击域名，在浏览器查看页面是否能完整显示。若正常显示，可以继续验证原来的 App 功能；若浏览器也加载不完，记录现象并再次检查。"
    ]
  },
  {
    "title": "系统代理、App 代理和本机代理地址",
    "category": "代理与 VPN",
    "keywords": "系统代理 本机代理 HTTP SOCKS 监听 127.0.0.1 端口 环境变量 curl 97 代理协议协商",
    "paras": [
      "代理服务器代替应用转发请求。系统代理由 macOS 保存；有些 App 使用自己的代理设置；终端程序还可能读取 HTTP_PROXY、HTTPS_PROXY 等环境变量。它们可以分别配置，结果也可能不同。",
      "查看系统代理：苹果菜单 → 系统设置 → 网络 → 当前使用的网络 → 详细信息 → 代理。记录已开启的类型、服务器和端口；若使用代理软件，也查看该软件是否开启了“系统代理”。",
      "127.0.0.1、localhost 和 [::1] 表示这台 Mac。按代理软件显示的端口与协议填写本机地址。HTTP 使用 http://，SOCKS5 使用 socks5h://，后者由代理软件解析域名。",
      "填写后再次检查，在“网站连接与下载结果”里对照“未指定代理”和“指定本机代理”。若只有指定代理失败，先核对代理软件运行状态、监听地址和端口。"
    ]
  },
  {
    "title": "VPN、TUN 和 utun 接口是什么",
    "category": "代理与 VPN",
    "keywords": "VPN TUN utun 隧道 默认路由",
    "paras": [
      "VPN 可以把网络流量送到另一台服务器。TUN 是供软件收发 IP 数据包的虚拟网络接口；macOS 常用 utun0、utun1 等名称表示这类接口。",
      "看到 utun 接口，说明系统存在虚拟接口。是否影响当前请求，还需要结合默认路由、VPN 状态和网站连接结果查看。接口数量本身不表示故障。",
      "“未指定代理”的请求也可能经过 VPN／TUN。打开正在使用的 VPN 或代理软件，查看连接状态和运行模式；在保存当前模式后，每次只调整一项，再回到本工具检查，以便确定是哪项调整改变了结果。"
    ]
  },
  {
    "title": "PAC 自动代理配置是什么",
    "category": "代理与 VPN",
    "keywords": "PAC 自动代理 脚本 规则 URL",
    "paras": [
      "PAC 是一段决定哪些网站使用代理的配置脚本。系统代理中开启“自动代理配置”时，会保存该脚本的网址。不同网站可能按脚本规则采用不同连接方式。",
      "查看位置：苹果菜单 → 系统设置 → 网络 → 当前网络 → 详细信息 → 代理 → 自动代理配置。核对脚本网址是否来自你使用的代理软件或网络管理员。",
      "本工具读取 PAC 设置，不执行脚本。“未指定代理”结果不能直接代表遵循 PAC 规则的 App；请在原 App 中重试，并核对代理软件对该网站的规则。"
    ]
  },
  {
    "title": "默认路由、网络接口和 DNS 服务器怎么看",
    "category": "基础概念",
    "keywords": "接口 en0 en1 WiFi 以太网 默认路由 DNS",
    "paras": [
      "网络接口是电脑连接网络的位置：可能是 Wi‑Fi、有线网卡，也可能是 VPN 虚拟接口。en0、en1 是系统分配的接口名，具体对应哪块网卡应查看采集结果中的接口说明。",
      "默认路由决定没有更具体规则时，流量交给哪个网络接口和网关。网关通常是路由器，也可能属于 VPN。切换 Wi‑Fi、插拔网线或连接 VPN 后，这些信息可能变化。",
      "如果多个网站连接失败，先打开系统设置 → 网络，确认正在使用的网络已连接，再看本工具是否记录到可用接口、默认路由和 DNS 服务器。将缺失项目与系统设置中的状态一起保存，便于继续排查。"
    ]
  },
  {
    "title": "没有取得日志或部分信息",
    "category": "开始使用",
    "keywords": "权限 不可用 未取得 采集失败 日志 错误 系统命令",
    "paras": [
      "部分系统命令可能因为权限、macOS 版本差异或执行超时而无法返回结果。“未取得”表示该项信息没有读到，请展开“原始信息”查看具体错误。",
      "需要系统日志时，打开“检查设置”，勾选“附带最近 5 分钟系统网络日志”，再开始检查。日志可能记录 Wi‑Fi 切换、VPN 连接或系统网络事件；命令失败时会保留错误说明。",
      "如果其余网址检查已经完成，可以先按这些结果排查。寻求帮助时，连同失败命令和原始错误一起提供，方便判断是权限问题还是网络故障。"
    ]
  },
  {
    "title": "如何回看断连前后的检查",
    "category": "记录与分享",
    "keywords": "持续观察 时段 历史 记录 断网 断连 时间",
    "paras": [
      "打开“检查记录”，用日期、域名或结果关键词查找。列表标题显示该段记录最后一次检查的结果；“需查看”的次数包含该段记录中曾出现的警告或错误。",
      "打开一段记录后，在“持续观察”页点击时间点，可查看对应检查的完整结果。对照故障发生前后的网站结果、网络设置变化和你的备注，确认变化发生在什么时候。",
      "每次检查之间仍有间隔。例如每隔 30 秒检查一次，持续几秒的断连可能没有被请求碰到。使用中遇到故障时，立即保存备注，写明 App、具体操作和报错。"
    ]
  },
  {
    "title": "导出报告、复制搜索关键词与隐私",
    "category": "记录与分享",
    "keywords": "分享 导出 ZIP 报告 搜索 隐私 脱敏",
    "paras": [
      "从问题卡或侧栏打开“搜索与求助”，生成不含网址、IP 和自由文本的搜索关键词，再粘贴到搜索引擎。帮助页的搜索只查本机内置文章，不访问互联网。",
      "在“搜索与求助”生成资料，检查完整预览并勾选确认后，点击“保存求助 ZIP”。ZIP 内含网页报告、检查数据和交接说明；解压后打开 report.html 核对，再将 ZIP 与 Agent 提示词交给协助者。",
      "默认隐藏域名和设备标识，并排除原始输出、手写备注。IP 和 MAC 等以代号关联；确需保留域名、备注或原始输出时，请逐项勾选并检查完整预览。原始本机记录仍留在本机，请勿直接转发。"
    ]
  }
];
  const normalizeHelp=text=>String(text||'').toLowerCase().replace(/[\s\p{P}\p{S}]+/gu,'');
  function helpQueryTokens(query){return (String(query).toLowerCase().match(/(?:curl|http)\s*\d+|[^\s\p{P}\p{S}]+/gu)||[]).map(normalizeHelp).filter(Boolean);}
  function helpMatchScore(article,query){
    if(!query.trim())return 1;
    const normalized=normalizeHelp(query),title=normalizeHelp(article.title),aliases=normalizeHelp(article.keywords),body=normalizeHelp(article.paras.join(' ')),full=[title,aliases,body].join(' '),tokens=helpQueryTokens(query);
    const match=term=>/^(curl|http)\d+$/.test(term)?new RegExp(term+'(?![0-9])').test(full):/^\d+$/.test(term)?new RegExp('(?<![0-9])'+term+'(?![0-9])').test(full):full.includes(term);
    if(!tokens.length||!tokens.every(match))return 0;
    if(title===normalized)return 2000;if(title.includes(normalized))return 1500;
    return 100+tokens.filter(t=>title.includes(t)).length*100+tokens.filter(t=>aliases.includes(t)).length*30;
  }
  function renderHelp(){
    const query=$('help-search').value.trim().toLowerCase();$('help-clear').classList.toggle('hidden',!query);
    const categories=['全部','开始使用','网站与应用','代理与 VPN','基础概念','记录与分享'];$('help-categories').replaceChildren();categories.forEach(category=>{const b=el('button',category===helpCategory?'filter-chip active':'filter-chip',category);b.setAttribute('aria-pressed',String(category===helpCategory));b.addEventListener('click',()=>{helpCategory=category;renderHelp();});$('help-categories').append(b);});
    const found=helpArticles.map((article,index)=>({article,index,score:helpMatchScore(article,query)})).filter(item=>(helpCategory==='全部'||item.article.category===helpCategory)&&item.score>0).sort((a,b)=>b.score-a.score||a.index-b.index).map(item=>item.article);
    $('help-results-label').textContent=query?'搜索结果':helpCategory==='全部'?'常见问题':helpCategory;$('help-count').textContent=`${found.length} 篇`;
    const root=$('guide-topics');root.replaceChildren();if(!found.length){root.append(empty('没有同时包含这些关键词的文章。请减少关键词，或清除搜索；错误码请使用 curl 28、HTTP 403 这样的写法。'));return;}
    found.forEach(a=>{const d=el('details','guide-topic'),summary=el('summary');summary.append(el('span','topic-category',a.category),el('strong','',a.title),icon('chevron'));d.append(summary);a.paras.forEach(p=>d.append(el('p','',p)));root.append(d);});
  }
  renderHelp();renderTargetScope();
  document.querySelectorAll('[data-view]').forEach(n=>n.addEventListener('click',()=>{view(n.dataset.view);renderControls();}));
  document.querySelector('.skip').addEventListener('click',e=>{e.preventDefault();$('main').setAttribute('tabindex','-1');$('main').focus();});
  $('settings-toggle').addEventListener('click',()=>showDialog('settings'));
  $('observe-settings').addEventListener('click',()=>showDialog('settings'));
  $('snapshot-observe').addEventListener('click',()=>{view('timeline');renderControls();});
  $('next-action').addEventListener('click',()=>{view('timeline');renderControls();});
  $('target-add-form').addEventListener('submit',addTarget);
  $('target-add-input').addEventListener('input',()=>{clearQuickError();renderTargetControls();});
  $('target-bulk-toggle').addEventListener('click',()=>{
    const open=$('target-bulk').hidden;
    setBulkEditor(open);
    if(open&&!$('targets').disabled)$('targets').focus();
  });
  $('targets').addEventListener('input',()=>{editedPrefs.add('targets');clearQuickError();renderTargetScope();});
  $('extra-proxy').addEventListener('input',()=>{editedPrefs.add('extra-proxy');clearQuickError();renderProxyControls();});
  $('proxy-toggle').addEventListener('click',()=>{
    const open=$('proxy-editor').hidden;
    setProxyEditor(open);
    if(open)$('extra-proxy').focus();
  });
  $('proxy-auto').addEventListener('click',followSystemProxy);
  $('proxy-follow').addEventListener('click',followSystemProxy);
  $('try-listener').addEventListener('click',()=>selectProxy($('try-listener').dataset.address));
  document.querySelectorAll('[data-probe-filter]').forEach(button=>button.addEventListener('click',()=>{
    probeFilter=button.dataset.probeFilter;
    applyProbeFilter();
  }));
  function setPanelVisible(button,panel,visible){
    panel.hidden=!visible;
    button.setAttribute('aria-expanded',String(visible));
  }
  [['manual-proxy-toggle','manual-proxy-form'],['share-advanced','share-switches']].forEach(([toggleId,panelId])=>{
    const button=$(toggleId),panel=$(panelId);
    button.addEventListener('click',()=>setPanelVisible(button,panel,panel.hidden));
  });
  $('manual-proxy-form').addEventListener('input',()=>{manualEdited=true;validateManualProxy();});
  $('manual-proxy-form').addEventListener('submit',saveManualProxy);
  $('share-manual-edit').addEventListener('click',()=>{
    view('overview');renderControls();
    if(selectedSession){$('manual-proxy-card').focus();return;}
    setPanelVisible($('manual-proxy-toggle'),$('manual-proxy-form'),true);$('manual-proxy-software').focus();
  });
  $('assessment-help').addEventListener('click',()=>openHelp('本工具到底检查了什么'));
  $('workspace-export').addEventListener('click',()=>showDialog('export-dialog'));
  $('observe-results').addEventListener('click',()=>{selectedSample=-1;render(true);view('overview');});
  $('history-search').addEventListener('input',renderSessions);$('history-clear').addEventListener('click',()=>{$('history-search').value='';renderSessions();$('history-search').focus();});
  $('help-search').addEventListener('input',renderHelp);$('help-clear').addEventListener('click',()=>{$('help-search').value='';renderHelp();$('help-search').focus();});
  $('export-toggle').addEventListener('click',()=>showDialog('export-dialog'));
  document.querySelectorAll('[data-close]').forEach(b=>b.addEventListener('click',()=>closeDialog(b.dataset.close)));$('settings-done').addEventListener('click',async()=>{
    if(!validateSettingsDialog())return;
    if(await action('/api/prefs',options(),'检查设置已保存。'))closeDialog('settings');
    else showInputError('settings-error',$('error-banner').textContent);
  });
  ['interval','duration'].forEach(id=>{const settings=$(id),timeline=$(`timeline-${id}`);settings.addEventListener('change',()=>{editedPrefs.add(id);timeline.value=settings.value;renderControls();});timeline.addEventListener('change',()=>{editedPrefs.add(id);settings.value=timeline.value;renderControls();});});
  $('collect').addEventListener('click',()=>start('collect'));
  $('monitor').addEventListener('click',()=>start('start'));
  $('sample-now').addEventListener('click',()=>{
    if(!state.monitoring||state.busy||selectedSession||pending)return;
    return action('/api/sample-now',{},'已开始补采。');
  });
  $('stop').addEventListener('click',()=>action('/api/stop',{},'已停止定时检查；当前正在执行的检查会完成并保存。'));
  async function returnLive(){await loadSession('');view(state.monitoring?'timeline':'overview');renderControls();}$('return-live').addEventListener('click',returnLive);$('view-live-observation').addEventListener('click',returnLive);$('return-records').addEventListener('click',()=>{view('history');renderControls();});$('latest-sample').addEventListener('click',()=>{selectedSample=-1;render(true);});
  $('note-form').addEventListener('submit',async e=>{e.preventDefault();const text=$('note').value.trim();if(!text){$('note-error').textContent='请输入发生的问题再保存，例如 App 名称、操作和报错。';$('note-error').classList.remove('hidden');$('note').focus();return;}$('note-error').classList.add('hidden');const saved=await action('/api/note',{text},'备注已保存。');if(saved)$('note').value='';});
  ['ai','zip','html','md'].forEach(format=>$(`export-${format}`).addEventListener('click',()=>download(format)));
  $('preset-private').addEventListener('change',()=>changeSharePreset('private'));
  $('preset-personal').addEventListener('change',()=>changeSharePreset('personal'));
  $('copy-ai').addEventListener('click',()=>copyShare('ai'));
  $('copy-summary').addEventListener('click',()=>copyShare('question'));$('copy-search').addEventListener('click',()=>copyShare('search'));$('copy-agent').addEventListener('click',()=>copyShare('agent'));$('share-generate').addEventListener('click',generateShare);$('share-reviewed').addEventListener('change',renderShareControls);$('share-privacy-help').addEventListener('click',()=>openHelp('隐私'));$('result-share').addEventListener('click',openShare);
  ['share-domains','share-notes','share-raw','share-connections','share-proxy-details'].forEach(id=>$(id).addEventListener('change',()=>changeSharePreset('custom')));
  $('share-context').addEventListener('input',()=>{invalidateShare();renderShareControls();});
  $('evidence-search').addEventListener('input',()=>renderEvidence(sample()?.evidence));$('evidence-problems').addEventListener('change',()=>renderEvidence(sample()?.evidence));$('evidence-clear').addEventListener('click',()=>{$('evidence-search').value='';$('evidence-problems').checked=false;$('evidence-category').value='all';renderEvidence(sample()?.evidence);$('evidence-search').focus();});
  ['open-folder','export-open-folder'].forEach(id=>$(id).addEventListener('click',()=>action('/api/open-folder',{},'已请求打开记录文件夹。')));
  $('quit').addEventListener('click',async()=>{try{await api('/api/quit',{});quitting=true;clearTimeout(pollTimer);$('connection-status').textContent='工具已退出';toast('工具已退出，记录保存在本机。');document.querySelectorAll('button').forEach(b=>b.disabled=true);}catch(e){error(e.message);}});
  window.netlensCommand=function(command){
    if(!token||quitting)return;
    if(command==='find'){if(currentView==='history')$('history-search').focus();else if(currentView==='guide')$('help-search').focus();else{view('evidence');renderControls();$('evidence-search').focus();}return;}
    if(['overview','timeline','history','evidence','guide','share'].includes(command)){view(command);renderControls();return;}
    if(command==='collect'&&!pending&&!state.busy&&!state.monitoring)return start('collect');
    if(command==='observe'&&!pending){if(state.monitoring)return action('/api/stop',{},'已停止定时检查；当前正在执行的检查会完成并保存。');view('timeline');return;}
    if(command==='settings')showDialog('settings');
    if(command==='export')showDialog('export-dialog');
  };
  window.netlensDownloadStatus=function(status,filename){
    const message=status==='saved'?`已保存 ${String(filename||'求助资料')}。`:status==='cancelled'?'已取消保存，没有生成本次下载文件；检查记录仍保留在本机。':'保存失败，请重新导出或选择其他保存位置。';
    $('export-status').textContent=message;$('export-status').classList.remove('hidden');$('share-after-export').classList.toggle('hidden',status!=='saved'||!String(filename).toLowerCase().endsWith('.zip'));
  };

  $('runtime-search').addEventListener('input',()=>renderProxyRuntime(sample()?.proxy_runtime));$('runtime-kind').addEventListener('change',()=>renderProxyRuntime(sample()?.proxy_runtime));$('runtime-clear').addEventListener('click',()=>{$('runtime-search').value='';$('runtime-kind').value='overview';renderProxyRuntime(sample()?.proxy_runtime);});
  $('history-filter').addEventListener('change',renderSessions);$('evidence-category').addEventListener('change',()=>renderEvidence(sample()?.evidence));$('timeline-filter').addEventListener('change',()=>renderTimeline(list(data()?.events),list(data()?.samples)));
  $('quick-logs').addEventListener('change',()=>{editedPrefs.add('include-logs');$('include-logs').checked=$('quick-logs').checked;});$('include-logs').addEventListener('change',()=>{editedPrefs.add('include-logs');$('quick-logs').checked=$('include-logs').checked;});
  document.addEventListener('keydown',e=>{if((e.metaKey||e.ctrlKey)&&!e.altKey&&/^[1-6]$/.test(e.key)&&!document.querySelector('dialog[open]')){e.preventDefault();view(['overview','timeline','share','history','evidence','guide'][Number(e.key)-1]);renderControls();}});
  function findPreview(){const input=$('preview-search'),area=$('share-preview-text'),query=input.value.toLowerCase(),text=area.value.toLowerCase();if(!query){$('preview-match-count').textContent='';return;}const matches=[];let index=text.indexOf(query);while(index!==-1){matches.push(index);index=text.indexOf(query,index+Math.max(1,query.length));}const next=matches.find(i=>i>=area.selectionEnd)??matches[0];if(next===undefined){$('preview-match-count').textContent='未找到';return;}area.focus();area.setSelectionRange(next,next+query.length);area.scrollTop=area.value.slice(0,next).split('\n').length*19-80;$('preview-match-count').textContent=`${matches.indexOf(next)+1} / ${matches.length}`;}
  $('preview-find-next').addEventListener('click',findPreview);$('preview-search').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();findPreview();}});$('preview-search').addEventListener('input',()=>{$('share-preview-text').setSelectionRange(0,0);$('preview-match-count').textContent='';});
  document.querySelectorAll('[data-note]').forEach(b=>b.addEventListener('click',()=>{$('note').value=b.dataset.note;$('note').focus();}));
  function selectPreview(name){document.querySelectorAll('[data-preview]').forEach(b=>{const active=b.dataset.preview===name;b.classList.toggle('active',active);b.setAttribute('aria-selected',String(active));b.tabIndex=active?0:-1;});['ai','full'].forEach(key=>$(`preview-${key}`).classList.toggle('hidden',key!==name));}
  document.querySelectorAll('[data-preview]').forEach(b=>{b.addEventListener('click',()=>selectPreview(b.dataset.preview));b.addEventListener('keydown',e=>{if(['ArrowLeft','ArrowRight','Home','End'].includes(e.key)){e.preventDefault();const names=['ai','full'],i=names.indexOf(b.dataset.preview),next=e.key==='Home'?0:e.key==='End'?1:1-i;selectPreview(names[next]);$(`tab-${names[next]}`).focus();}});});
  $('share-privacy-toggle').addEventListener('click',()=>{const open=$('share-privacy-panel').classList.toggle('hidden')===false;$('share-privacy-toggle').setAttribute('aria-expanded',String(open));});$('share-refresh').addEventListener('click',generateShare);
  document.querySelectorAll('[data-help-query]').forEach(b=>b.addEventListener('click',()=>openHelp(b.dataset.helpQuery)));
  notifyNative();
  if(!token){error('缺少本地访问凭证，请通过工具的启动入口打开界面。');$('connection-status').textContent='缺少访问凭证';document.querySelectorAll('button').forEach(b=>{if(!b.dataset.view&&!b.dataset.close)b.disabled=true;});}else refresh();
})();
