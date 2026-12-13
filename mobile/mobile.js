'use strict';
// Mobile-only lifecycle. No PIN, pairing code or passkey secret is persisted by JavaScript.
let biometricBusy=false,hiddenAt=0,mobilePasskeys=false,mobileRegistered=false,mobilePaired=false,pinReady=false,pinBusy=false,pinDigits='',pinEpoch=0;
let autoFaceArmed=true,autoFaceTimer=0,facePromptActive=false;
const fLogin=$('face-login'),fRegister=$('face-register'),dots=[...document.querySelectorAll('.pin-dot')],keys=[...document.querySelectorAll('[data-pin]')];
// Prevent viewport zoom (iOS Safari can ignore the viewport scale limit).
for(const event of ['gesturestart','gesturechange','gestureend'])document.addEventListener(event,e=>e.preventDefault(),{passive:false});
document.addEventListener('touchmove',e=>{if(e.touches.length>1&&e.cancelable)e.preventDefault()},{passive:false});
document.addEventListener('dblclick',e=>{if(!e.target.closest('input,textarea,select'))e.preventDefault()},{passive:false});
document.addEventListener('wheel',e=>{if(e.ctrlKey&&e.cancelable)e.preventDefault()},{passive:false});
function scrollMobileTop(){ $('mobile-main').scrollTop=0;window.scrollTo(0,0) }
function cancelAutoFace(){autoFaceArmed=false;clearTimeout(autoFaceTimer);autoFaceTimer=0}
function scheduleAutoFace(){
 if(!autoFaceArmed||autoFaceTimer||document.hidden||authenticated||$('login').hidden||!pinReady||!mobilePaired||!mobileRegistered||!mobilePasskeys||pinBusy||biometricBusy||pinDigits.length||!window.isSecureContext||!window.PublicKeyCredential||!navigator.credentials?.get)return;
 autoFaceTimer=setTimeout(()=>{
  autoFaceTimer=0;if(!autoFaceArmed||document.hidden||authenticated||$('login').hidden||pinDigits.length||pinBusy||biometricBusy)return;
  cancelAutoFace();void face(false,true);
 },180);
}
function mobileButtons(){
 const supported=window.isSecureContext&&!!window.PublicKeyCredential&&!!navigator.credentials;
 fLogin.disabled=!(pinReady&&mobilePaired&&supported&&mobilePasskeys&&mobileRegistered&&!pinBusy&&!biometricBusy);
 fRegister.hidden=!(supported&&mobilePasskeys);
 fRegister.disabled=biometricBusy;
 fRegister.textContent=mobileRegistered?'Заменить Face ID':'Настроить Face ID';
 if(!pinBusy)text('pin-hint',!pinReady?'Подключение…':mobilePaired&&!mobileRegistered&&supported&&mobilePasskeys?'Face ID можно настроить после входа.':' ');
}
function paintPin(){
 dots.forEach((d,i)=>d.classList.toggle('filled',i<pinDigits.length));
 $('pin-dots').setAttribute('aria-label','Введено '+pinDigits.length+' из 6 цифр');
 const disabled=!pinReady||!mobilePaired||pinBusy||biometricBusy;
 for(const k of keys)k.disabled=disabled;
 $('pin-delete').disabled=disabled||!pinDigits.length;
 mobileButtons();
 if(pinBusy)text('pin-hint','Проверяем…');
}
function clearPin(){
 pinDigits='';$('password').value='';paintPin();
}
function closeSheet(id){const d=$(id);if(d?.open)d.close('cancel')}
function lockServer(){
 try{fetch('/api/lock',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',credentials:'same-origin',keepalive:true}).catch(()=>{})}catch(_){}
}
function revokeMobile(){
 pinEpoch++;clearPin();
 closeSheet('mobile-more');closeSheet('device-detail-modal');closeSheet('confirm');closeSheet('domain-group-editor');closeSheet('glass-node-sheet');closeSheet('glass-domain-add');
 if(!authenticated)return;
 lockServer();lock();
}
async function submitPin(){
 if(pinBusy||biometricBusy||!pinReady||!mobilePaired||pinDigits.length!==6||$('login').hidden)return;
 const attempt=pinDigits,epoch=pinEpoch;pinBusy=true;paintPin();text('login-error','');
 try{
   await api('login',{password:attempt});
   if(epoch!==pinEpoch||document.hidden){lockServer();lock();return}
   clearPin();await launch();scrollMobileTop();
 }catch(e){
   if(epoch===pinEpoch){
    $('pin-dots').classList.add('pin-error');text('login-error',e.message);
    clearPin();
   }
 }finally{pinBusy=false;clearPin()}
}
function pressDigit(d){
 if(!pinReady||!mobilePaired||pinBusy||biometricBusy||$('login').hidden||pinDigits.length>=6)return;
 cancelAutoFace();$('pin-dots').classList.remove('pin-error');text('login-error','');
 pinDigits+=d;paintPin();
 if(pinDigits.length===6)submitPin();
}
function deleteDigit(){
 if(pinBusy||biometricBusy||!mobilePaired)return;
 pinDigits=pinDigits.slice(0,-1);paintPin();
}
for(const k of keys)k.addEventListener('click',()=>pressDigit(k.dataset.pin));
$('pin-delete').addEventListener('click',deleteDigit);
$('login-form').addEventListener('submit',e=>{e.preventDefault();e.stopImmediatePropagation();if(mobilePaired)submitPin();else pairDevice()},true);
document.addEventListener('keydown',e=>{
 if($('login').hidden||!mobilePaired||pinBusy||biometricBusy||!pinReady||e.ctrlKey||e.metaKey||e.altKey)return;
 if(/^[0-9]$/.test(e.key)){e.preventDefault();pressDigit(e.key)}
 else if(e.key==='Backspace'){e.preventDefault();deleteDigit()}
});
function fromB64(s){const str=atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'='));return Uint8Array.from(str,c=>c.charCodeAt(0))}
function toB64(buf){return btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')}
function decodeOptions(opts,register){
 if(register&&PublicKeyCredential.parseCreationOptionsFromJSON)return PublicKeyCredential.parseCreationOptionsFromJSON(opts);
 if(!register&&PublicKeyCredential.parseRequestOptionsFromJSON)return PublicKeyCredential.parseRequestOptionsFromJSON(opts);
 opts.challenge=fromB64(opts.challenge);
 if(register){opts.user.id=fromB64(opts.user.id);for(const c of opts.excludeCredentials||[])c.id=fromB64(c.id)}
 else for(const c of opts.allowCredentials||[])c.id=fromB64(c.id);
 return opts;
}
function encodeCredential(c,register){
 if(c.toJSON)return c.toJSON();
 const r=c.response,response={clientDataJSON:toB64(r.clientDataJSON)};
 if(register){response.attestationObject=toB64(r.attestationObject);response.transports=r.getTransports?.()||[]}
 else{response.authenticatorData=toB64(r.authenticatorData);response.signature=toB64(r.signature);response.userHandle=r.userHandle?toB64(r.userHandle):null}
 return {id:c.id,rawId:toB64(c.rawId),type:c.type,authenticatorAttachment:c.authenticatorAttachment,response,clientExtensionResults:c.getClientExtensionResults?.()||{}}
}
async function face(register,automatic=false){
 if(biometricBusy||pinBusy||!mobilePaired||document.hidden)return;
 if(register&&!authenticated)return;
 if(!register&&(!mobileRegistered||authenticated||$('login').hidden||!pinReady))return;
 if(automatic&&pinDigits.length)return;
 cancelAutoFace();const epoch=pinEpoch;biometricBusy=true;clearPin();
 const b=register?fRegister:fLogin;b.disabled=true;
 if(!register){text('login-error','');text('pin-hint','Ожидаем Face ID…')}
 try{
   const kind=register?'register':'auth';
   const {options,challengeId}=await api('passkey/'+kind+'-options',{});
   if(epoch!==pinEpoch||document.hidden)return;
   // WebAuthn is still mandatory: iOS owns the passkey confirmation sheet.
   facePromptActive=true;
   let cred;
   try{cred=await navigator.credentials[register?'create':'get']({publicKey:decodeOptions(options,register)})}
   finally{facePromptActive=false}
   if(!cred)throw Error('Подтверждение отменено');
   if(epoch!==pinEpoch||document.hidden)return;
   await api('passkey/'+kind+'-finish',{challengeId,credential:encodeCredential(cred,register)});
   if(epoch!==pinEpoch||document.hidden){lockServer();lock();return}
   if(register){mobileRegistered=true;mobileButtons();closeSheet('mobile-more');msg('Face ID настроен.')}
   else{await launch();scrollMobileTop()}
 }catch(e){
   if(register){if(epoch===pinEpoch)msg('Не удалось подключить ключ доступа. PIN продолжает работать.',true)}
   else if(epoch===pinEpoch&&!automatic)text('login-error','Не удалось войти с Face ID. Введи PIN.');
 }finally{facePromptActive=false;biometricBusy=false;hiddenAt=0;paintPin();if(document.hidden)revokeMobile()}
}
fLogin.addEventListener('click',()=>face(false));
fRegister.addEventListener('click',()=>face(true));
$('logout').addEventListener('click',cancelAutoFace,true);
function suspendMobile(){
 if(facePromptActive)return; // iOS's own Face ID sheet may toggle visibility.
 if(authenticated)autoFaceArmed=true;
 clearTimeout(autoFaceTimer);autoFaceTimer=0;
 revokeMobile();
}
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){hiddenAt=Date.now();suspendMobile();return}
 if(hiddenAt&&Date.now()-hiddenAt>20000&&!facePromptActive){if(authenticated)autoFaceArmed=true;revokeMobile()}
 hiddenAt=0;scheduleAutoFace();
});
window.addEventListener('pagehide',suspendMobile);
window.addEventListener('pageshow',scheduleAutoFace);
function pairingView(paired){
 mobilePaired=paired;pinReady=true;
 $('device-pair').hidden=paired;$('pin-fields').hidden=!paired;
 $('password').disabled=!paired;clearPin();
}
async function pairDevice(){
 if(mobilePaired||!pinReady)return;
 const b=$('pair-submit');if(b.disabled)return;b.disabled=true;text('login-error','');
 try{
  const v=await api('pair',{code:$('pair-code').value.trim()});
  $('pair-code').value='';
  if(!v.trustedDevice)throw Error('Привязка не подтверждена');
  mobilePasskeys=!!v.passkeyAvailable;mobileRegistered=!!v.passkeyRegistered;pairingView(true);
 }catch(e){text('login-error',e.message)}finally{b.disabled=false}
}
$('pair-submit').addEventListener('click',pairDevice);
$('pair-code').addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();pairDevice()}});
$('mobile-more-button').addEventListener('click',()=>{if(authenticated&&!$('mobile-more').open)$('mobile-more').showModal()});
for(const b of document.querySelectorAll('[data-close-sheet]'))b.addEventListener('click',()=>closeSheet(b.dataset.closeSheet));
for(const d of [$('mobile-more'),$('device-detail-modal')])d.addEventListener('click',e=>{if(e.target===d)closeSheet(d.id)});
const glassTabs=['overview','nodes','domains'];
const glassTitles={overview:'HP Gateway',nodes:'VPN',domains:'Домены',devices:'Устройства',monitor:'Мониторинг HP',filters:'DNS-фильтр',history:'История'};
const glassIcons={overview:'router',nodes:'shield',domains:'layers',devices:'monitor',monitor:'server',zapret:'layers',filters:'filter',updates:'refresh',diagnostics:'activity',history:'history'};
function refreshMobileNav(){
 $('app').dataset.page=view;
 const more=!glassTabs.includes(view);
 $('mobile-more-button').classList.toggle('chosen',more);
 $('new-domain-group').hidden=view!=='domains';
 $('glass-domain-dock').hidden=view!=='domains';
 $('glass-settings').hidden=view!=='overview';
 $('refresh').hidden=view==='domains'||view==='overview';
 $('connected').hidden=view!=='overview';
 $('glass-header-icon').replaceChildren(svgIcon(glassIcons[view]||'server'));
 text('title',glassTitles[view]||titles[view]);
 for(const button of $('nav').querySelectorAll('button')){
  const active=button.dataset.view===view||(button.id==='mobile-more-button'&&more);
  if(active)button.setAttribute('aria-current','page');else button.removeAttribute('aria-current');
 }
}
function showGlassMore(){if(authenticated&&!$('mobile-more').open)$('mobile-more').showModal()}
$('glass-settings').addEventListener('click',showGlassMore);
for(const b of document.querySelectorAll('[data-view],[data-go]'))b.addEventListener('click',()=>{
 closeSheet('mobile-more');closeSheet('device-detail-modal');refreshMobileNav();scrollMobileTop();
});
// Keep the chart and its readouts connected to gateway telemetry.
graphHours=1;
const renderGlassTelemetry=renderTelemetry;
renderTelemetry=function(){
 renderGlassTelemetry();
 if(!telemetry)return;
 const rates=telemetry.rates||{};
 for(const route of ['direct','vpn']){
  const value=(rates[route+'_rx']||0)+(rates[route+'_tx']||0);
  text('glass-'+route+'-rate',telemetry.available?speed(value):'—');
 }
 const online=telemetry.devices.filter(device=>device.status==='online'&&!device.infrastructure).length;
 text('online-count',online+' онлайн');
};
const loadGlassStatus=loadStatus;
loadStatus=async function(){
 await loadGlassStatus();
 const d=state?.time;
 if(d&&$('connected').classList.contains('good'))text('glass-updated','Обновлено в '+new Date(d*1000).toLocaleTimeString('ru-RU',{hour:'2-digit',minute:'2-digit'}));
};
const renderGlassState=renderState;
renderState=function(){
 renderGlassState();
 if(state)text('ad-summary',state.adblock.enabled?'Включён':'Выключен');
};
function shortMobileNodeName(name){
 return name.replace(/^[\s\p{Extended_Pictographic}\p{Regional_Indicator}\uFE0F\u200D]+/u,'').replace(/\s*\[[^\]]+\]\s*$/,'').replace(/\s*\|\s*/g,' · ').trim()||name;
}
const sharedLoadNodes=loadNodes;
loadNodes=async function(){
 await sharedLoadNodes();
 const current=catalog?.nodes.find(n=>n.active);
 if(current){text('active-node',shortMobileNodeName(current.name));$('active-node').title=current.name;}
};
$('device-list').addEventListener('click',e=>{
 if(e.target.closest('tr[role="button"]')&&authenticated&&selectedMac&&!$('device-detail-modal').open)$('device-detail-modal').showModal();
});
$('device-list').addEventListener('keydown',e=>{
 if(['Enter',' '].includes(e.key)&&e.target.closest('tr[role="button"]')&&authenticated&&selectedMac&&!$('device-detail-modal').open)$('device-detail-modal').showModal();
});
let sortByLatency=false;
let selectedNodeId=null;
const flagColors={DE:['#15171a','#e3453d','#ffd346'],NL:['#cc4338','#f2f4f6','#2e58ae'],RU:['#fff','#2252ac','#d83643']};
function glassFlag(name){
 const pair=name.match(/\p{Regional_Indicator}{2}/u)?.[0];
 const country=pair?Array.from(pair,c=>String.fromCharCode(c.codePointAt(0)-0x1F1E6+65)).join(''):'';
 const flag=sv('svg',{class:'glass-flag',viewBox:'0 0 30 21','aria-hidden':'true'});
 const path=(d,fill)=>flag.append(sv('path',{d,fill}));
 const bands=flagColors[country];
 if(bands)bands.forEach((color,index)=>path(`M0 ${index*7}h30v7H0z`,color));
 else if(country==='SE'){
  path('M0 0h30v21H0z','#1669ad');path('M9 0h4v21H9zM0 8.5h30v4H0z','#ffd359');
 }else if(country==='JP'){
  path('M0 0h30v21H0z','#f4f5f6');flag.append(sv('circle',{cx:15,cy:10.5,r:5.1,fill:'#d9214c'}));
 }else if(country==='US'){
  path('M0 0h30v21H0z','#fff');flag.append(sv('path',{d:'M0 1h30M0 5h30M0 9h30M0 13h30M0 17h30M0 21h30',stroke:'#d7324d','stroke-width':2}));path('M0 0h13v11H0z','#364b86');
  flag.append(sv('path',{d:'M2 3h10M2 5.5h10M2 8h10',stroke:'#fff','stroke-dasharray':'1 2'}));
 }else return svgIcon('globe');
 return flag;
}
function glassButton(label,cls,callback){
 const b=el('button',label,cls);b.type='button';b.addEventListener('click',callback);return b;
}
function openGlassNode(id){
 const node=catalog?.nodes.find(item=>item.id===id);
 if(!node||!authenticated)return;
 selectedNodeId=id;
 text('glass-node-sheet-title',shortMobileNodeName(node.name));
 $('glass-node-sheet-title').title=node.name;
 $('glass-node-sheet-flag').replaceChildren(glassFlag(node.name));
 const testInfo=fullMetric(node);
 text('glass-node-sheet-info',node.supported?testInfo:'Узел не поддерживается');
 const root=$('glass-node-sheet-actions');root.replaceChildren();
 if(node.supported){
  for(const [label,style,action,idIcon,disabled] of [['Тест','ghost','node.test','speed',false],[assigned(node)?'Выбран':'Выбрать · '+scopeNames[vpnScope],'primary','node.switch','check',assigned(node)]]){
   const b=glassButton(label,style+' mutation',()=>{
    closeSheet('glass-node-sheet');
    startAction(action,{id,revision:catalog.revision,...(action==='node.switch'?{group:vpnScope}:{})});
   });
   b.prepend(svgIcon(idIcon));b.disabled=isBusy||disabled;
   if(disabled)b.dataset.fixedDisabled='1';
   root.append(b);
  }
 }
 if(!$('glass-node-sheet').open)$('glass-node-sheet').showModal();
 renderNodes();
}
$('glass-node-active').addEventListener('click',()=>{
 const active=catalog?.nodes.find(assigned);
 if(active)openGlassNode(active.id);
});
$('glass-node-sheet').addEventListener('close',()=>{selectedNodeId=null;if(authenticated)renderNodes()});
for(const [id,favorites] of [['glass-node-favorites',true],['glass-node-all',false]])$(id).addEventListener('click',()=>{
 $('favorites-only').checked=favorites;page=0;renderNodes();
});
$('glass-sort').addEventListener('click',()=>{vpnOrder=vpnOrder==='https'?'default':'https';page=0;renderNodes()});
renderNodes=function(){
 if(!catalog)return;vpnControls();sortByLatency=vpnOrder==='https';
 const query=$('node-search').value.trim().toLowerCase();
 const favorites=$('favorites-only').checked;
 for(const [id,selected] of [['glass-node-favorites',favorites],['glass-node-all',!favorites]]){
  $(id).classList.toggle('selected',selected);$(id).setAttribute('aria-pressed',String(selected));
 }
 const sort=$('glass-sort');sort.replaceChildren(sortByLatency?'По задержке':'Сортировка',svgIcon('swap'));sort.setAttribute('aria-pressed',String(sortByLatency));
 const active=catalog.nodes.find(assigned);
 text('glass-node-active-name',active?shortMobileNodeName(active.name):'Активный узел вне каталога');
 $('glass-node-active').disabled=!active;
 $('glass-node-active').querySelector('small').textContent=active?metric(active):'Активный узел';
 const entries=catalog.nodes.filter(node=>(fastOnly?node.fast:!assigned(node))&&(!$('supported-only').checked||node.supported)&&(!favorites||node.favorite)&&(!query||node.name.toLowerCase().includes(query)||String(node.id)===query));
 entries.sort((a,b)=>rankNodes(a,b)||Number(b.favorite)-Number(a.favorite)||a.id-b.id);
 const size=6,pages=Math.max(1,Math.ceil(entries.length/size));
 page=Math.max(0,Math.min(page,pages-1));
 text('node-summary',num.format(entries.length)+' найдено · '+num.format(catalog.nodes.length)+' всего');
 text('page-label',page+1+' / '+pages);$('prev').disabled=page===0;$('next').disabled=page===pages-1;
 const rows=entries.slice(page*size,(page+1)*size).map(node=>{
  const row=el('div',undefined,'glass-node-row'+(node.id===selectedNodeId?' selected':''));
  const detail=glassButton('','glass-node-open',()=>openGlassNode(node.id));
  const copy=el('span',undefined,'glass-node-copy');
  const name=el('strong',shortMobileNodeName(node.name));name.title=node.name;
  const latency=node.supported?metric(node):'Не поддерживается';
  copy.append(name,el('small',latency));detail.append(glassFlag(node.name),copy,svgIcon('chevron'));
  const star=mutation('','glass-node-favorite','node.favorite',{id:node.id,revision:catalog.revision,favorite:!node.favorite});
  star.append(svgIcon('star'));star.setAttribute('aria-pressed',String(node.favorite));star.setAttribute('aria-label',(node.favorite?'Убрать из избранного: ':'В избранное: ')+node.name);
  row.append(detail,star);return row;
 });
 $('nodes-list').replaceChildren(...(rows.length?rows:[el('p','Ничего не найдено','glass-empty muted')]));
};
for(const id of ['prev','next'])$(id).addEventListener('click',scrollMobileTop);

const openDomainGroups=new Set(['whatsapp']);
let glassGroupMenu=null;
$('glass-add-domain').addEventListener('click',()=>{
 if(!authenticated||!state||isBusy)return;
 const dialog=$('glass-domain-add'),groups=editableDomainGroups();
 updateDomainGroupSelect(groups);
 const visible=[...openDomainGroups].filter(key=>Object.hasOwn(groups,key));
 if(visible.length===1)$('domain-group').value=visible[0];
 if(!dialog.open)dialog.showModal();
});
$('domain-form').addEventListener('submit',()=>closeSheet('glass-domain-add'),true);
renderDomains=function(){
 if(!state)return;
 const groups=editableDomainGroups();updateDomainGroupSelect(groups);
 const query=$('domain-search').value.trim().toLowerCase();
 const priority=['chatgpt','whatsapp','custom'];
 const keys=[...priority.filter(key=>Object.hasOwn(groups,key)),...Object.keys(groups).filter(key=>!priority.includes(key))];
 text('domain-total',Object.values(groups).reduce((count,group)=>count+group.domains.length,0)+' доменов');
 const sections=[];
 for(const key of keys){
  const group=groups[key],match=domainGroupMatches(key,group,query);
  const domains=group.domains.filter(domain=>match||domain.includes(query));
  if(!match&&!domains.length)continue;
  const open=Boolean(query)||openDomainGroups.has(key);
  const title=domainGroupTitle(key,group);
  const box=el('section',undefined,'glass-domain-group');
  const head=el('div',undefined,'glass-domain-head');
  const expand=glassButton('','glass-domain-open',()=>{
   if(openDomainGroups.has(key))openDomainGroups.delete(key);else openDomainGroups.add(key);
   glassGroupMenu=null;renderDomains();
  });
  expand.setAttribute('aria-expanded',String(open));
  expand.append(svgIcon(open?'down':'chevron'),el('strong',title),el('span',String(group.domains.length),'muted'));
  const menu=glassButton('','glass-domain-menu-button',()=>{
   glassGroupMenu=glassGroupMenu===key?null:key;renderDomains();
  });
  menu.append(svgIcon('more'));menu.setAttribute('aria-label','Меню группы '+title);menu.setAttribute('aria-expanded',String(glassGroupMenu===key));
  head.append(expand,menu);box.append(head);
  if(glassGroupMenu===key){
   const popover=el('div',undefined,'glass-domain-menu');
   const rename=glassButton('Переименовать','ghost mutation',()=>{
    glassGroupMenu=null;renderDomains();editDomainGroup(key);
   });
   rename.prepend(svgIcon('edit'));rename.disabled=isBusy;popover.append(rename);box.append(popover);
  }
  if(open){
   const list=el('div',undefined,'glass-domain-entries');
   for(const domain of domains){
    const entry=el('div',undefined,'glass-domain-entry');
    const remove=mutation('','glass-domain-remove','domain.remove',{group:key,domain});
    remove.append(svgIcon('close'));remove.setAttribute('aria-label','Удалить '+domain);
    entry.append(svgIcon('globe'),el('span',domain),remove);list.append(entry);
   }
   if(!domains.length)list.append(el('p','Доменов пока нет','glass-empty muted'));
   if(group.networks.length)list.append(el('small',group.networks.length+' IP-сетей','muted'));
   box.append(list);
  }
  sections.push(box);
 }
 $('domain-list').replaceChildren(...(sections.length?sections:[el('p','Ничего не найдено','glass-empty muted')]));
 if(typeof renderDirectDomains==='function')renderDirectDomains(query);
 else $('direct-domains').replaceChildren(...Object.values(state.directGroups).flatMap(group=>group.domains.map(domain=>el('span',domain,'chip'))));
};
document.addEventListener('click',event=>{
 if(glassGroupMenu!==null&&!event.target.closest('.glass-domain-group')){glassGroupMenu=null;if(authenticated)renderDomains()}
});
refreshMobileNav();
let historyExpanded=false;
function updateHistoryButton(){
 const root=$('history-list'),count=root.querySelectorAll('.row').length;
 root.classList.toggle('history-collapsed',!historyExpanded);
 $('history-more').hidden=count<=8;
 $('history-more').textContent=historyExpanded?'Свернуть':'Показать ещё ('+Math.max(0,count-8)+')';
}
$('history-more').addEventListener('click',()=>{historyExpanded=!historyExpanded;updateHistoryButton()});
new MutationObserver(updateHistoryButton).observe($('history-list'),{childList:true});
new MutationObserver(()=>{
 if(!$('login').hidden){clearPin();closeSheet('mobile-more');closeSheet('device-detail-modal');closeSheet('confirm');closeSheet('domain-group-editor');closeSheet('glass-node-sheet');closeSheet('glass-domain-add');scrollMobileTop()}
}).observe($('login'),{attributes:true,attributeFilter:['hidden']});
(async()=>{
 paintPin();
 try{
   const v=await api('session');mobilePasskeys=!!v.passkeyAvailable;mobileRegistered=!!v.passkeyRegistered;
   if(v.authenticated)await api('lock',{});
   lock();pairingView(v.trustedDevice!==false);scheduleAutoFace();
 }catch(_){lock();text('login-error','Нет связи с HP. Обнови страницу.');pinReady=false;paintPin()}
})();
