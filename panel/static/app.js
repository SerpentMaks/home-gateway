'use strict';
const $=id=>document.getElementById(id),num=new Intl.NumberFormat('ru-RU'),stamp=new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',dateStyle:'short',timeStyle:'short'});
const mobileClient=document.body?.dataset.client==='mobile';
let state=null,catalog=null,telemetry=null,historyEntries=[],page=0,view='overview',isBusy=false,authenticated=false,lastJob=null,poll=null,refreshTimer=null,selectedMac=null,graphHours=6,scheduleSignature='';
const groupNames={telegram:'Telegram',instagram:'Instagram',whatsapp:'WhatsApp',chatgpt:'ChatGPT',claude:'Claude',gemini:'Gemini',grok:'Grok',custom:'Мои сайты',youtube:'YouTube',discord:'Discord'};
const titles={overview:'Управление шлюзом',devices:'Подключённые устройства',diagnostics:'Диагностика',history:'История изменений',monitor:'Мониторинг HP',nodes:'VPN-узлы',domains:'Домены',zapret:'Zapret2',filters:'Фильтрация',updates:'Обновления'};
const services={gateway:'Шлюз и маршрутизация',vpn:'VPN · Xray',dns:'DNS · dnsmasq',zapret:'Zapret2',adTimer:'Обновление блокировки',subTimer:'Обновление подписки'};
const actionNames={'node.fast':'Тест быстрых серверов','node.test':'Проверка VPN-узла','node.switch':'Переключение VPN-узла','domain.add':'Добавление VPN-домена','domain.remove':'Удаление VPN-домена','zapret.mode':'Изменение стратегии YouTube','zapret.enable':'Включение Zapret2','zapret.disable':'Отключение Zapret2','adblock.enable':'Включение фильтра','adblock.disable':'Отключение фильтра','adblock.update':'Обновление блокировки','adblock.allow':'Добавление исключения','adblock.unallow':'Удаление исключения','adblock.timerOn':'Включение автообновления блокировки','adblock.timerOff':'Отключение автообновления блокировки','sub.refresh':'Обновление подписки','sub.timerOn':'Включение автообновления подписки','sub.timerOff':'Отключение автообновления подписки'};
Object.assign(actionNames,{'device.scan':'Сканирование сети','device.rename':'Название устройства','node.favorite':'Избранные VPN-узлы','site.check':'Диагностика домена','history.undo':'Откат настройки','schedule.adblock':'Расписание блокировки','schedule.subscription':'Расписание подписки'});
Object.assign(actionNames,{'domain.group.create':'Создание группы доменов','domain.group.rename':'Переименование группы доменов'});
const desc={'node.fast':'Последовательно проверим поддерживаемые узлы до раздела мобильных операторов. Примерно 2,5 МиБ на сервер плюс служебный трафик. До завершения другие операции панели будут заняты. Выход VPN не переключится.','node.switch':'Новый узел будет предварительно проверен. При успехе Xray кратковременно перезапустится, IP защищённых сервисов изменится. Автоматического переключения не будет.', 'node.test':'Запустится отдельная проверка узла; текущая VPN-сессия не изменится.', 'domain.add':'Домен и его поддомены будут направляться через VPN. Xray и DNS кратко перезапустятся.', 'domain.remove':'Домен будет удалён из указанной VPN-группы. Если он не покрывается другими правилами, новые соединения пойдут напрямую. Xray и DNS кратко перезапустятся.', 'zapret.mode':'Запрет2 кратковременно перезапустится. Остальные правила и VPN сохранятся.', 'zapret.disable':'YouTube и Discord могут перестать загружаться напрямую. VPN и DNS будут работать как прежде.', 'adblock.disable':'DNS-фильтрация будет отключена для всех устройств. VPN-домены не изменятся.', 'adblock.update':'Источник списка будет проверен; DNS перезапустится только при изменении фильтра.','history.undo':'Последняя обратимая настройка будет отменена, если конфигурация не изменилась. Может потребоваться краткий перезапуск соответствующей службы.','schedule.adblock':'Изменится только таймер блокировщика.','schedule.subscription':'Изменится только расписание обновления каталога, активный VPN-узел сохранится.'};
function text(id,value){$(id).textContent=value??'—'}
function el(tag,txt,cls){let n=document.createElement(tag);if(txt!==undefined)n.textContent=txt;if(cls)n.className=cls;return n}
function badge(txt,cls=''){return el('span',txt,`badge ${cls}`)}
function setBadge(id,on,onText='Активно',offText='Выключено'){const n=$(id);n.textContent=on?onText:offText;n.className='badge '+(on?'good':'bad')}
function bytes(v){return Number.isFinite(v)?`${(v/2**30).toLocaleString('ru-RU',{maximumFractionDigits:1})} ГиБ`:'—'}
function date(v){if(!v)return '—';const d=new Date(v);return Number.isFinite(+d)?stamp.format(d)+' МСК':String(v)}
let noticeTimer=null;let currentJob=null;function msg(value,err=false){clearTimeout(noticeTimer);const n=$('notice');n.textContent=value;n.hidden=!value;n.classList.toggle('error',err);if(value)noticeTimer=setTimeout(()=>{n.hidden=true},err?7000:3500)}
function syncJobCard(){$('job-card').hidden=!currentJob||view==='overview'}
async function api(path,body){let opt={cache:'no-store',credentials:'same-origin'};if(body!==undefined){opt.method='POST';opt.headers={'Content-Type':'application/json'};opt.body=JSON.stringify(body)}const r=await fetch('/api/'+path,opt);const d=await r.json();if(!r.ok){if(r.status===401&&path!=='login')lock();throw Error(d.error||'Ошибка запроса')}return d}
function lock(){authenticated=false;clearInterval(poll);clearInterval(refreshTimer);$('app').hidden=true;$('login').hidden=false;state=null;catalog=null;telemetry=null;historyEntries=[];isBusy=false;currentJob=null;lastJob=null;clearChartHover()}
async function launch(){if(authenticated)return;authenticated=true;$('login').hidden=true;$('app').hidden=false;await Promise.allSettled(mobileClient?[loadStatus(),loadTelemetry(),loadNodes(),loadJob()]:[loadStatus(),loadNodes(),loadTelemetry(),loadHistory(),loadJob()]);if(!authenticated)return;refreshTimer=setInterval(()=>{if(authenticated&&!document.hidden){loadStatus();if(['overview','devices','filters','monitor'].includes(view))loadTelemetry()}},mobileClient?60000:12000);poll=setInterval(()=>{if(authenticated&&!document.hidden&&isBusy)loadJob()},2000)}

function setView(name){if(name!=='overview')clearChartHover();view=name;for(const n of document.querySelectorAll('.view'))n.hidden=n.id!==name;for(const n of document.querySelectorAll('[data-view]'))n.classList.toggle('chosen',n.dataset.view===name);text('title',titles[name]);syncJobCard();if(name==='nodes'&&!catalog)loadNodes();if(name==='history')loadHistory();if(['overview','devices','filters','monitor'].includes(name))loadTelemetry();if(state)renderState();if(name==='nodes')renderNodes();if(name==='devices')renderDevices()}
function toggleBusy(flag){isBusy=flag;for(const b of document.querySelectorAll('[data-action], [data-mode], .mutation, #domain-form button, #allow-form button, #device-rename-form button, #diagnostic-form button, #sub-schedule-form button, #ad-schedule-form button'))b.disabled=flag||b.dataset.fixedDisabled==='1'||((b.hasAttribute('data-mode'))&&state?.services?.zapret?.state!=='active')}
async function loadStatus(){try{state=await api('status');renderState();text('connected','HP онлайн');$('connected').className='pill good';$('host-dot').className='dot online'}catch(e){text('connected','Нет связи с HP');$('connected').className='pill bad';$('host-dot').className='dot';if(authenticated)msg(e.message,true)}}
async function loadNodes(){try{catalog=await api('nodes');renderNodes();const current=catalog.nodes.find(n=>n.active);text('active-node',current?current.name:'Действующий узел вне каталога');$('active-node').title=current?current.name:''}catch(e){if(authenticated)msg(e.message,true)}}
function setUpdateIcon(id,result){const row=$(id);row.className='update-item '+(result==='ok'?'update-ok':result==='failed'?'update-failed':'');row.replaceChild(svgIcon(result==='ok'?'check':result==='failed'?'alert':'history'),row.firstElementChild)}
function renderState(){if(!state)return;const s=state.services;const ad=state.adblock;let up=state.uptime||0;const days=Math.floor(up/86400),hours=Math.floor(up/3600)%24;text('uptime','Время работы: '+(days?`${days} д ${hours} ч`:`${hours} ч ${Math.floor(up/60)%60} мин`));text('client-count',`Разрешённый диапазон: ${state.clientCount} адресов`);text('blocked-count',num.format(ad.count));text('ad-summary',ad.enabled?'Блокируемых доменов':'Фильтр отключён');text('overview-mode',s.zapret.state!=='active'?'Выключен':state.mode==='all'?'Multidisorder':state.mode==='tv'?'Multidisorder · TV':'Adaptive 1');text('filter-count',num.format(ad.count));text('filter-skipped',num.format(ad.skipped));text('failure-mode',state.vpnFailure==='block'?'Блокировка':'Неизвестно');$('failure-mode').className='badge good';text('rx',bytes(state.traffic.rx_bytes));text('tx',bytes(state.traffic.tx_bytes));setBadge('topology-health',['gateway','vpn','dns'].every(k=>s[k]?.state==='active'),'Службы активны','Проверь службы');$('services').replaceChildren(...Object.entries(services).map(([k,name])=>{let r=el('div',undefined,'service-mini'),dot=el('span',undefined,'dot '+(s[k]?.state==='active'?'online':''));r.append(dot,el('span',name),el('small',s[k]?.state==='active'?'Активно':s[k]?.state||'Нет данных'));return r}));setBadge('zap-status',s.zapret.state==='active');setBadge('filter-status',ad.enabled);setBadge('sub-status',s.subTimer.enabled,'Авто включено','Авто выключено');setBadge('ad-timer-status',s.adTimer.enabled,'Авто включено','Авто выключено');text('sub-last',date(state.subscription.time_utc));text('ad-last',date(ad.refresh.time_utc));text('overview-sub',date(state.subscription.time_utc));text('overview-ad',date(ad.refresh.time_utc));setUpdateIcon('overview-sub-state',state.subscription.result);setUpdateIcon('overview-ad-state',ad.refresh.result);text('sub-next',s.subTimer.enabled?s.subTimer.next:'—');text('ad-next',s.adTimer.enabled?s.adTimer.next:'—');for(const b of document.querySelectorAll('[data-mode]'))b.classList.toggle('selected',b.dataset.mode===state.mode);renderSchedules();renderDomains();renderAllow();toggleBusy(isBusy)}
function renderSchedules(){const v=state.schedules||{},a=v.adblock,n=v.subscription;const days={Mon:'Пн',Tue:'Вт',Wed:'Ср',Thu:'Чт',Fri:'Пт',Sat:'Сб',Sun:'Вс'};text('sub-schedule-label',n?`Каждые ${n.hours} ч`:'Расписание неизвестно');text('ad-schedule-label',a?`${a.frequency==='daily'?'Ежедневно':days[a.day]} ${String(a.hour).padStart(2,'0')}:${String(a.minute).padStart(2,'0')} МСК`:'Расписание неизвестно');let sig=JSON.stringify(v);if(sig!==scheduleSignature){scheduleSignature=sig;if(n)$('sub-interval').value=n.hours;if(a){$('ad-frequency').value=a.frequency;$('ad-day').value=a.day;$('ad-time').value=`${String(a.hour).padStart(2,'0')}:${String(a.minute).padStart(2,'0')}`}}$('ad-day').disabled=$('ad-frequency').value==='daily'}
function mutation(label,style,action,args){const b=el('button',label,style+' mutation');b.type='button';b.disabled=isBusy;b.addEventListener('click',()=>startAction(action,args));return b}
let vpnScope='default',fastOnly=false,vpnOrder='default',benchReload=0;
const scopeNames={default:'Общий',ai:'AI',meta:'Meta'};
function assigned(n){return n.groups?.includes(vpnScope)??n.active}
function metric(n){
 const m=n.quality;
 if(!m)return 'Нет замеров';
 if(m.error)return m.error;
 return (m.load>=40?'Под нагрузкой · ':'')+(m.ok?'':'Сбой · ')+(m.https==null?'HTTPS —':m.https+' мс')+' · ↓ '+(m.down??'—')+' ↑ '+(m.up??'—')+' Мбит/с';
}
function fullMetric(n){
 const m=n.quality;
 if(!m)return 'Запусти тест для измерения скорости и отклика.';
 const when=date(m.at*1000);
 const hist='Успешные проверки за 24 ч · '+m.passes+' из '+m.tries;
 if(m.error)return [when,m.error,hist].join('\n');
 const sites=Object.entries(m.sites).map(([k,v])=>k+' '+(v||'—')).join('   ');
 return [when,metric(n),'HTTPS до первого байта · '+m.httpCount+'/3   Выход VPN '+(m.exit?'подтверждён':'не подтверждён'),
   'UDP DNS · '+m.udp+'/8 ответов, RTT '+(m.rtt??'—')+' мс, джиттер '+(m.jitter??'—')+' мс',hist,'Трафик HP перед замером · '+(m.load??'—')+' Мбит/с',sites,
   'Коды HTTP без входа. Прочерк означает отсутствие замера.'].join('\n');
}
function rankNodes(a,b){
 if(vpnOrder==='default')return 0;
 const m=a.quality,n=b.quality;
 const status=x=>x?.ok?2:x?1:0;
 const first=status(n)-status(m);
 if(first||!m||!n)return first;
 if(vpnOrder==='speed')return (n.down??-1)-(m.down??-1);
 if(vpnOrder==='https')return (m.https??Infinity)-(n.https??Infinity);
 const sites=vpnScope==='ai'?['GPT','Claude','Gemini','Grok']:vpnScope==='meta'?['IG','FB','WA']:[];
 const hit=x=>sites.filter(k=>x.sites?.[k]>=200&&x.sites[k]<400).length;
 return hit(n)-hit(m)||(n.udp??0)-(m.udp??0)||(n.httpCount??0)-(m.httpCount??0)||
 (m.jitter??Infinity)-(n.jitter??Infinity)||(m.https??Infinity)-(n.https??Infinity)||(n.down??0)-(m.down??0);
}
function vpnControls(){
 let panel=$('vpn-choices');
 if(!panel){
  panel=el('div',undefined,'vpn-choices');panel.id='vpn-choices';
  const anchor=mobileClient?$('glass-node-active'):$('node-search').closest('.toolbar');
  anchor.before(panel);
 }
 const tabs=el('div',undefined,'vpn-tabs');
 for(const [key,name] of Object.entries(scopeNames)){
  const b=el('button',name,'ghost');b.type='button';b.setAttribute('aria-pressed',String(key===vpnScope));
  b.onclick=()=>{vpnScope=key;page=0;renderNodes()};tabs.append(b);
 }
 if(!catalog.fastRange)fastOnly=false;
 const current=catalog.nodes.find(assigned);
 const pinned=catalog.pinned?.includes(vpnScope);
 const info=el('div',undefined,'vpn-info');
 info.append(el('strong',vpnScope==='default'?'Основной выход VPN':vpnScope==='ai'?'ChatGPT · Claude · Gemini · Grok':'Instagram · Facebook · WhatsApp'));
 const count=catalog.coverage?.[vpnScope];
 const mode=vpnScope==='ai'?(pinned?'Закреплён':'Текущий узел AI'):vpnScope==='meta'?(pinned?'Отдельный':'Как общий'):'Общий';
 info.append(el('small',mode+(current?' · № '+current.id:' · вне списка')+(count!=null?' · доменов '+count:'')));
 if(!mobileClient&&current)info.append(el('span',current.name));
 if(vpnScope==='meta'&&pinned)info.append(mutation('Вернуть общий','ghost','node.switch',{id:0,group:'meta',revision:catalog.revision}));
 const tools=el('div',undefined,'vpn-tools'),order=el('select');order.setAttribute('aria-label','Порядок узлов');
 for(const [value,title] of Object.entries({default:'По списку',quality:'По качеству',speed:'По скорости',https:'По отклику'}))order.add(new Option(title,value));
 order.value=vpnOrder;order.onchange=()=>{vpnOrder=order.value;page=0;renderNodes()};
 const fast=el('button','До 10 Гбит/с','ghost');fast.type='button';fast.setAttribute('aria-pressed',String(fastOnly));fast.disabled=!catalog.fastRange;
 fast.onclick=()=>{fastOnly=!fastOnly;if(fastOnly){vpnOrder='quality';$('favorites-only').checked=false;$('node-search').value=''}page=0;renderNodes()};
 tools.append(fast,order);
 panel.replaceChildren(tabs,info,tools);
 if(!catalog.fastRange)panel.append(el('small','Границы подборки не найдены. Проверь названия разделов подписки.'));
 if(fastOnly&&catalog.fastRange){
  const [a,b]=catalog.fastRange;
  const count=catalog.nodes.filter(n=>n.fast&&n.supported).length;
  panel.append(el('small','№ '+a+'–'+(b-1)+' · поддерживаются '+count+' · до раздела мобильных операторов'),
    mutation('Проверить подборку','ghost','node.fast',{revision:catalog.revision}));
 }
 const details=el('details');details.append(el('summary','Как читать замеры'),el('small','Сначала учитываются успешность теста и ответы сайтов группы (200–399), затем UDP, HTTPS и стабильность задержки. Скорость — короткая передача через Cloudflare, зависит от загрузки сети. UDP измеряется по ответам двух DNS-серверов. Код 403 не доказывает блокировку приложения.'));
 panel.append(details);
}
function renderNodes(){if(!catalog)return;vpnControls();const q=$('node-search').value.trim().toLowerCase();const entries=catalog.nodes.filter(n=>(!fastOnly||n.fast)&&(!$('supported-only').checked||n.supported)&&(!$('favorites-only').checked||n.favorite)&&(!q||n.name.toLowerCase().includes(q)||String(n.id)===q)).sort((a,b)=>rankNodes(a,b)||Number(b.favorite)-Number(a.favorite)||Number(assigned(b))-Number(assigned(a))||a.id-b.id);
const size=18,pages=Math.max(1,Math.ceil(entries.length/size));page=Math.max(0,Math.min(page,pages-1));
text('node-summary',entries.length+' найдено · '+catalog.nodes.length+' всего');text('page-label',(page+1)+' / '+pages);$('prev').disabled=page===0;$('next').disabled=page===pages-1;
const rows=entries.slice(page*size,(page+1)*size).map(n=>{
 const selected=assigned(n),tr=el('tr',undefined,selected?'active-row':''),td=el('td');
 const star=mutation(n.favorite?'★':'☆','favorite-btn','node.favorite',{id:n.id,revision:catalog.revision,favorite:!n.favorite});star.title=n.favorite?'Убрать из избранного':'В избранное';
 td.append(star,el('span',n.name,'name'),el('small','№ '+n.id));
 const status=el('td');status.append(badge(selected?'Выбран':n.supported?'Доступен':'Не поддерживается',selected?'good':n.supported?'':'bad'));
 const latency=el('td');const details=el('details',undefined,'vpn-measure');details.append(el('summary',metric(n)),el('small',fullMetric(n)));latency.append(details);
 const act=el('td');if(n.supported){
 const a=mutation('Тест','ghost','node.test',{id:n.id,revision:catalog.revision});
 const b=mutation('Выбрать · '+scopeNames[vpnScope],'primary','node.switch',{id:n.id,revision:catalog.revision,group:vpnScope});
 if(selected)b.dataset.fixedDisabled='1';b.disabled=selected||isBusy;act.append(a,b)}
 tr.append(td,status,latency,act);return tr});
 if(!rows.length){const tr=el('tr');const td=el('td','Ничего не найдено','muted');td.colSpan=4;tr.append(td);rows.push(tr)}$('nodes-list').replaceChildren(...rows)}
function domainGroupTitle(key,value){return value?.label||groupNames[key]||key}
function editableDomainGroups(){
  return {custom:{domains:[],networks:[]},...state.vpnGroups};
}
function updateDomainGroupSelect(groups){
  const select=$('domain-group'),previous=select.value||'custom';
  select.replaceChildren(...Object.entries(groups).map(([key,value])=>{
    const option=el('option',domainGroupTitle(key,value));option.value=key;return option;
  }));
  select.value=Object.hasOwn(groups,previous)?previous:'custom';
}
function domainGroupMatches(key,value,query){
  return !query||key.includes(query)||domainGroupTitle(key,value).toLowerCase().includes(query);
}
function editDomainGroup(key=''){
  if(!state||isBusy)return;
  const dialog=$('domain-group-editor'),input=$('domain-group-label');
  const group=editableDomainGroups()[key];
  dialog.dataset.group=group?key:'';
  text('domain-group-editor-title',group?'Переименовать группу':'Новая группа');
  input.value=group?domainGroupTitle(key,group):'';
  dialog.showModal();input.focus();input.select();
}
function domainGroupContents(box,key,value,domains){
  const actions=el('div',undefined,'domain-group-actions');
  const rename=el('button','Переименовать','ghost mutation');
  rename.type='button';rename.disabled=isBusy;rename.addEventListener('click',()=>editDomainGroup(key));
  actions.append(rename);box.append(actions);
  const chips=el('div',undefined,'chips');
  for(const domain of domains){
    const chip=el('div',undefined,'domain-chip');
    const remove=mutation('×','ghost','domain.remove',{group:key,domain});
    remove.title='Удалить '+domain;remove.setAttribute('aria-label',remove.title);
    chip.append(el('span',domain),remove);chips.append(chip);
  }
  if(!domains.length)chips.append(el('span','Пусто','muted'));
  box.append(chips);
  if(value.networks.length)box.append(el('small',value.networks.length+' IP-сетей'));
}
function renderDirectDomains(query){
  const list=$('direct-domains');
  const opened=new Set([...list.querySelectorAll('details[open]')].map(section=>section.dataset.service));
  const sections=[];
  for(const [key,group] of Object.entries(state.directGroups)){
    const title={youtube:'YouTube',discord:'Discord'}[key]||key;
    const domains=group.domains.filter(domain=>title.toLowerCase().includes(query)||domain.includes(query));
    if(!domains.length)continue;
    const section=el('details',undefined,'group');
    section.dataset.service=key;
    section.open=Boolean(query)||opened.has(key);
    const chips=el('div',undefined,'chips');
    chips.append(...domains.map(domain=>el('span',domain,'chip')));
    section.append(el('summary',title+' · '+domains.length),chips);
    sections.push(section);
  }
  list.replaceChildren(...sections);
}
function renderDomains(){
  const groups=editableDomainGroups();updateDomainGroupSelect(groups);
  const query=$('domain-search').value.trim().toLowerCase();
  const total=Object.values(groups).reduce((count,group)=>count+group.domains.length,0);
  text('domain-total',`${total} доменов · редакция ${state.policyRevision}`);
  const sections=[];
  for(const [key,value] of Object.entries(groups)){
    const groupMatch=domainGroupMatches(key,value,query);
    const domains=value.domains.filter(domain=>groupMatch||domain.includes(query));
    if(!groupMatch&&!domains.length)continue;
    const box=el('div',undefined,'group');
    box.append(el('h4',domainGroupTitle(key,value)+' · '+domains.length));
    domainGroupContents(box,key,value,domains);sections.push(box);
  }
  $('domain-list').replaceChildren(...sections);
  renderDirectDomains(query);
}
function renderAllow(){const a=state.adblock.allow;const rows=a.map(d=>{const r=el('div',undefined,'row');r.append(el('span',d),mutation('Удалить','ghost','adblock.unallow',{domain:d}));return r});$('allow-list').replaceChildren(...(rows.length?rows:[el('p','Ручных исключений пока нет.','muted')]))}
async function confirmAction(action,args){const d=$('confirm');text('confirm-title',actionNames[action]||action);let extra=args.domain?`Домен: ${args.domain}. `:args.id?`Узел № ${args.id}. `:args.mode?`Режим: ${args.mode}. `:'';if(action==='node.switch')extra=(args.id===0?'Meta снова будет использовать общий узел. ':scopeNames[args.group||'default']+' · '+extra)+'Подключения всех VPN-групп могут кратко прерваться. ';text('confirm-text',extra+(desc[action]||'Применить выбранное изменение?'));d.returnValue='cancel';d.showModal();return await new Promise(res=>d.addEventListener('close',()=>res(d.returnValue==='ok'),{once:true}))}
async function startAction(action,args={}){if(isBusy)return;if(!['node.favorite','device.rename','device.scan','site.check','domain.group.create','domain.group.rename'].includes(action)&&!await confirmAction(action,args))return;try{msg('');toggleBusy(true);await api('action',{action,args});await loadJob()}catch(e){toggleBusy(false);msg(e.message,true)}}
async function loadJob(){try{const j=await api('job');currentJob=j;syncJobCard();if(j?.action==='node.fast'&&j.state==='running'&&view==='nodes'&&Date.now()-benchReload>20000){benchReload=Date.now();loadNodes()}if(!j){toggleBusy(false);return}text('job-name',actionNames[j.action]||j.action);text('job-log',j.log.join('\n')||'Операция запущена…');const b=$('job-state');b.textContent=j.state==='running'?'Выполняется':j.state==='done'?'Готово':'Ошибка';b.className='badge '+(j.state==='done'?'good':j.state==='failed'?'bad':'blue');const key=j.id+':'+j.state;if(key!==lastJob){const notify=lastJob!==null||isBusy;lastJob=key;if(j.state!=='running'){await Promise.allSettled([loadStatus(),loadTelemetry(),loadHistory()]);if(j.action.startsWith('node.')||j.action.startsWith('sub.')||j.action==='history.undo')await loadNodes();if(j.data&&j.action==='site.check')renderDiagnostic(j.data);if(notify)msg(j.state==='done'?(j.action==='node.fast'||j.action==='node.test'?'Проверка завершена.':'Настройки обновлены.'):'Операция не завершилась. Проверь журнал.',j.state==='failed')}}toggleBusy(j.state==='running');if(view==='nodes')renderNodes()}catch(e){if(authenticated)msg(e.message,true)}}
$('login-form').addEventListener('submit',async e=>{e.preventDefault();text('login-error','');try{await api('login',{password:$('password').value});$('password').value='';await launch()}catch(err){text('login-error',err.message)}});$('logout').addEventListener('click',async()=>{try{await api('logout',{})}finally{lock()}});$('refresh').addEventListener('click',()=>{loadStatus();loadNodes();loadTelemetry();loadHistory();loadJob()});$('reload-nodes').addEventListener('click',()=>{page=0;loadNodes()});for(const b of document.querySelectorAll('[data-view]'))b.addEventListener('click',()=>setView(b.dataset.view));for(const b of document.querySelectorAll('[data-action]'))b.addEventListener('click',()=>startAction(b.dataset.action));for(const b of document.querySelectorAll('[data-mode]'))b.addEventListener('click',()=>startAction('zapret.mode',{mode:b.dataset.mode}));$('node-search').addEventListener('input',()=>{page=0;renderNodes()});$('supported-only').addEventListener('change',()=>{page=0;renderNodes()});$('prev').addEventListener('click',()=>{page--;renderNodes()});$('next').addEventListener('click',()=>{page++;renderNodes()});$('domain-search').addEventListener('input',()=>{if(state)renderDomains()});$('domain-form').addEventListener('submit',e=>{e.preventDefault();startAction('domain.add',{group:$('domain-group').value,domain:$('domain-name').value.trim()})});$('allow-form').addEventListener('submit',e=>{e.preventDefault();startAction('adblock.allow',{domain:$('allow-domain').value.trim()})});initializeNewViews();if(!mobileClient)api('session').then(x=>{if(x.authenticated)launch();else lock()}).catch(()=>lock());

function speed(v){return Number.isFinite(v)?`${v.toLocaleString('ru-RU',{maximumFractionDigits:1})} Мбит/с`:'—'}
function deviceBadge(d){return badge(d.status==='online'?'Активно':d.status==='recent'?'Недавно':'Не подтверждено',d.status==='online'?'good':'')}
function durationDate(t){return t?date(t*1000):'Пока нет данных'}
async function loadTelemetry(){try{telemetry=await api('telemetry');renderTelemetry()}catch(e){if(authenticated)text('telemetry-note','Сбор статистики недоступен. '+e.message)}}
function renderTelemetry(){if(!telemetry)return;const t=telemetry,r=t.rates||{},m=t.metrics||{},online=t.devices.filter(d=>d.status==='online'&&!d.infrastructure);let down=(r.direct_rx||0)+(r.vpn_rx||0),up=(r.direct_tx||0)+(r.vpn_tx||0);text('live-speed',t.available?speed(down+up):'—');text('live-down',t.available?speed(down):'—');text('live-up',t.available?speed(up):'—');text('online-count','('+online.length+')');text('total-direct',bytes(t.totals.direct));text('total-vpn',bytes(t.totals.vpn));text('blocked-queries',t.available?num.format(t.blocked24h):'—');text('telemetry-note',t.available?`Учёт с установки новой версии · IPv4 через HP · пропуски буфера: ${num.format(t.drops||0)}`:'Пассивный сбор пока недоступен.');const list=t.devices.filter(d=>!d.infrastructure).sort((a,b)=>Number(b.status==='online')-Number(a.status==='online')||b.seen-a.seen).slice(0,4);$('device-preview').replaceChildren(...(list.length?list.map(d=>{const row=el('div',undefined,'overview-device-row'),info=el('div',undefined,'device-name-cell');info.append(svgIcon(deviceIcon(d)),el('strong',d.name===('Устройство '+d.ip)?'Устройство':d.name));row.append(info,el('span',d.ip,'device-ip'),deviceBadge(d));return row}):[el('p','Устройства пока не замечены.','muted')]));text('cpu-value',m.cpu==null?'—':`${m.cpu.toLocaleString('ru-RU')}%`);$('cpu-bar').value=m.cpu||0;text('ram-value',m.ramTotal?`${bytes(m.ramUsed)} / ${bytes(m.ramTotal)}`:'—');$('ram-bar').value=m.ramTotal?100*m.ramUsed/m.ramTotal:0;text('disk-value',m.diskTotal?`${bytes(m.diskUsed)} / ${bytes(m.diskTotal)}`:'—');$('disk-bar').value=m.diskTotal?100*m.diskUsed/m.diskTotal:0;text('temp-value',m.temp==null?'—':`${m.temp} °C`);renderDevices();drawChart()}
function renderDevices(){if(!telemetry)return;const q=$('device-search').value.toLowerCase().trim(),filter=$('device-filter').value;const list=telemetry.devices.filter(d=>(filter==='all'||(filter==='online'?d.status==='online':d.status!=='online'))&&(!q||`${d.name} ${d.ip} ${d.mac}`.toLowerCase().includes(q))).sort((a,b)=>Number(b.status==='online')-Number(a.status==='online')||a.name.localeCompare(b.name,'ru'));const rows=list.map(d=>{const tr=el('tr',undefined,d.mac===selectedMac?'selected-device':'');tr.tabIndex=0;tr.setAttribute('role','button');tr.setAttribute('aria-label','Открыть '+d.name);const addr=el('td',d.ip);addr.append(el('small',d.mac));const nameCell=el('td'),nameWrap=el('div',undefined,'device-name-cell');nameWrap.append(svgIcon(deviceIcon(d)),el('span',d.name));nameCell.append(nameWrap);tr.append(nameCell,addr,el('td',durationDate(d.seen)),el('td',d.infrastructure?'—':bytes(d.rx+d.tx)),el('td'));tr.lastChild.append(deviceBadge(d));const select=()=>{selectedMac=d.mac;$('device-name').value=d.name;renderDevices()};tr.addEventListener('click',select);tr.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();select()}});return tr});if(!rows.length){const tr=el('tr'),td=el('td','Не найдено. Нажми «Сканировать сеть».','muted');td.colSpan=5;tr.append(td);rows.push(tr)}$('device-list').replaceChildren(...rows);const selected=telemetry.devices.find(d=>d.mac===selectedMac);$('device-rename-form').hidden=!selected;if(selected){text('device-detail-title',selected.name);text('device-detail-address',selected.ip+' · '+selected.mac);text('device-rx',selected.infrastructure?'—':bytes(selected.rx));text('device-tx',selected.infrastructure?'—':bytes(selected.tx))}}
const NS='http://www.w3.org/2000/svg';function svgIcon(name){const svg=document.createElementNS(NS,'svg');svg.setAttribute('class','icon');svg.setAttribute('viewBox','0 0 24 24');svg.setAttribute('aria-hidden','true');svg.setAttribute('focusable','false');const use=document.createElementNS(NS,'use');use.setAttribute('href','#icon-'+name);svg.append(use);return svg}function deviceIcon(d){const n=d.name.toLowerCase();if(d.infrastructure)return n.includes('роутер')?'router':'server';if(/iphone|android|телефон|смартфон|ipad|планшет/.test(n))return 'phone';if(/tv|телевизор|samsung/.test(n))return 'tv';if(/ноутбук|laptop|macbook/.test(n))return 'laptop';return 'monitor'}function sv(tag,attrs,txt){const e=document.createElementNS(NS,tag);for(const [k,v] of Object.entries(attrs))e.setAttribute(k,v);if(txt!=null)e.textContent=txt;return e}
// Shape-preserving cubic interpolation: no overshoot or negative invented speeds.
function smoothPath(points){
  if(!points.length)return '';
  let d=`M ${points[0][0]} ${points[0][1]}`;
  if(points.length===1)return d;
  const dx=[],slopes=[],tangent=[];
  for(let i=0;i<points.length-1;i++){
    dx[i]=points[i+1][0]-points[i][0];
    slopes[i]=(points[i+1][1]-points[i][1])/dx[i];
  }
  tangent[0]=slopes[0];tangent[points.length-1]=slopes.at(-1);
  for(let i=1;i<points.length-1;i++){
    if(slopes[i-1]*slopes[i]<=0)tangent[i]=0;
    else {const w1=2*dx[i]+dx[i-1],w2=dx[i]+2*dx[i-1];tangent[i]=(w1+w2)/(w1/slopes[i-1]+w2/slopes[i]);}
  }
  for(let i=0;i<slopes.length;i++){
    if(slopes[i]===0){tangent[i]=0;tangent[i+1]=0;continue}
    const norm=Math.hypot(tangent[i]/slopes[i],tangent[i+1]/slopes[i]);
    if(norm>3){const scale=3/norm;tangent[i]*=scale;tangent[i+1]*=scale}
  }
  for(let i=0;i<slopes.length;i++){
    const [x,y]=points[i],[nx,ny]=points[i+1],third=dx[i]/3;
    d+=` C ${x+third} ${y+tangent[i]*third}, ${nx-third} ${ny-tangent[i+1]*third}, ${nx} ${ny}`;
  }
  return d;
}
const chartClock=new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',hour:'2-digit',minute:'2-digit'});
const chartDay=new Intl.DateTimeFormat('ru-RU',{timeZone:'Europe/Moscow',day:'2-digit',month:'2-digit',year:'numeric'});
const chartNumber=new Intl.NumberFormat('ru-RU',{maximumFractionDigits:2});
const chartMbps=v=>chartNumber.format(v)+' Мбит/с';
let chartModel=null, chartHoverAt=null;
function clearChartHover(){
  chartHoverAt=null;
  $('chart-tooltip').hidden=true;
  if(chartModel)chartModel.cursor.setAttribute('visibility','hidden');
}
function showChartPoint(index){
  const m=chartModel;if(!m||!m.data.length)return;
  index=Math.max(0,Math.min(m.data.length-1,index));
  const d=m.data[index],x=m.x(index);
  chartHoverAt=d.at;
  m.cursor.setAttribute('visibility','visible');
  m.cross.setAttribute('x1',x);m.cross.setAttribute('x2',x);
  for(const k of ['direct','vpn']){
    m.dots[k].setAttribute('cx',x);m.dots[k].setAttribute('cy',m.y(d[k]));
  }
  const start=new Date(d.at*1000),end=new Date((d.at+300)*1000);
  text('chart-time',chartDay.format(start)+' · '+chartClock.format(start)+'–'+chartClock.format(end)+' МСК');
  text('chart-tip-direct',chartMbps(d.direct));
  text('chart-tip-vpn',chartMbps(d.vpn));
  text('chart-tip-total',chartMbps(d.direct+d.vpn));
  text('chart-tip-note',d.partial?'Текущий интервал, ещё идёт':'Средняя скорость за 5 минут');
  const tip=$('chart-tooltip');tip.hidden=false;
  const wrap=tip.parentElement,svg=$('traffic-chart'),rect=svg.getBoundingClientRect(),box=wrap.getBoundingClientRect();
  const anchor=rect.left-box.left+x/m.W*rect.width;
  const width=tip.offsetWidth;
  let left=anchor+13;
  if(left+width>box.width-4)left=anchor-width-13;
  tip.style.left=Math.max(4,Math.min(left,box.width-width-4))+'px';
}
function drawChart(){
  if(!telemetry)return;
  const chart=$('traffic-chart'),rect=chart.getBoundingClientRect();
  const W=Math.max(280,Math.round(rect.width||640)),H=Math.max(160,Math.round(rect.height||198));
  const L=43,R=12,T=12,B=29, routes=['direct','vpn'];
  chart.setAttribute('viewBox',`0 0 ${W} ${H}`);
  const raw=Array.isArray(telemetry.history)?telemetry.history.slice(-(graphHours*12+1)):[];
  const data=raw.filter(d=>Number.isFinite(d.at)).map((d,i)=>{
    const sampleAt=Number(telemetry.at),last=i===raw.length-1;
    const partial=last; // API history ends at the current, still-open 5-minute bucket.
    const elapsed=partial?Math.max(5,Math.min(300,Number.isFinite(sampleAt)?sampleAt-d.at:Date.now()/1000-d.at)):300;
    return {at:d.at,partial,...Object.fromEntries(routes.map(k=>[k,Math.max(0,Number(d[k])||0)*8/elapsed/1e6]))};
  });
  if(!data.length||telemetry.available===false){
    chartModel=null;clearChartHover();
    chart.replaceChildren(sv('text',{x:W/2,y:H/2,'text-anchor':'middle',class:'chart-label'},'Данные пока недоступны'));
    return;
  }
  const peak=Math.max(0.1,...data.flatMap(d=>routes.map(k=>d[k])));
  const power=10**Math.floor(Math.log10(peak)),max=([1,2,2.5,5,10].find(n=>n*power>=peak)||10)*power;
  const base=H-B, x=i=>L+i*(W-L-R)/Math.max(1,data.length-1),y=v=>base-v/max*(base-T);
  const colors={direct:'#60dca8',vpn:'#79a9f5'},children=[];
  const defs=sv('defs',{});
  for(const k of routes){
    const gradient=sv('linearGradient',{id:'traffic-fill-'+k,x1:'0%',y1:'0%',x2:'0%',y2:'100%'});
    gradient.append(sv('stop',{offset:'0%','stop-color':colors[k],'stop-opacity':'.30'}),sv('stop',{offset:'100%','stop-color':colors[k],'stop-opacity':'.015'}));
    defs.append(gradient);
  }
  children.push(defs);
  for(let i=0;i<=4;i++){
    const v=max*i/4,py=y(v);
    children.push(sv('line',{x1:L,x2:W-R,y1:py,y2:py,class:i===0?'chart-baseline':'chart-grid'}),sv('text',{x:L-8,y:py+4,'text-anchor':'end',class:'chart-label'},chartNumber.format(v)));
  }
  const labels=Math.min(data.length,W<400?4:7);
  for(let i=0;i<labels;i++){
    const j=labels===1?0:Math.round(i*(data.length-1)/(labels-1));
    children.push(sv('text',{x:x(j),y:H-7,class:'chart-label','text-anchor':i===0?'start':i===labels-1?'end':'middle'},chartClock.format(data[j].at*1000)));
  }
  const lines=[];
  for(const k of routes){
    const points=data.map((d,i)=>[x(i),y(d[k])]),path=smoothPath(points);
    if(points.length>1)children.push(sv('path',{d:path+` L ${points.at(-1)[0]} ${base} L ${points[0][0]} ${base} Z`,fill:`url(#traffic-fill-${k})`,class:'chart-area'}));
    lines.push(points.length>1?sv('path',{d:path,stroke:colors[k],class:'chart-series'}):sv('circle',{cx:points[0][0],cy:points[0][1],r:3,fill:colors[k]}));
  }
  children.push(...lines);
  const cursor=sv('g',{visibility:'hidden','pointer-events':'none'});
  const cross=sv('line',{x1:L,x2:L,y1:T,y2:base,class:'chart-crosshair'}),dots={};
  cursor.append(cross);
  for(const k of routes){dots[k]=sv('circle',{cx:L,cy:base,r:4.4,fill:colors[k],class:'chart-point'});cursor.append(dots[k])}
  children.push(cursor);
  chart.replaceChildren(...children);
  chartModel={data,W,H,L,R,x,y,cursor,cross,dots};
  if(chartHoverAt!==null){
    const index=data.findIndex(d=>d.at===chartHoverAt);
    if(index>=0)showChartPoint(index);else clearChartHover();
  }
}
function initTrafficChart(){
  const chart=$('traffic-chart');
  const move=e=>{
    const m=chartModel,rect=chart.getBoundingClientRect();if(!m||!rect.width)return;
    const x=(e.clientX-rect.left)/rect.width*m.W;
    if(x<m.L-5||x>m.W-m.R+5){clearChartHover();return}
    const i=Math.round((x-m.L)/(m.W-m.L-m.R)*Math.max(0,m.data.length-1));
    if(m.data[Math.max(0,Math.min(m.data.length-1,i))]?.at!==chartHoverAt)showChartPoint(i);
  };
  chart.addEventListener('pointermove',move);
  chart.addEventListener('pointerdown',move);
  chart.addEventListener('pointerleave',clearChartHover);
  chart.addEventListener('blur',clearChartHover);
  chart.addEventListener('keydown',e=>{
    const m=chartModel;if(!m)return;
    if(e.key==='Escape'){clearChartHover();return}
    if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key))return;
    e.preventDefault();let i=m.data.findIndex(d=>d.at===chartHoverAt);
    if(e.key==='Home')i=0;
    else if(e.key==='End')i=m.data.length-1;
    else if(i<0)i=m.data.length-1;
    else i+=e.key==='ArrowLeft'?-1:1;
    showChartPoint(i);
  });
  let resizeTimer;
  window.addEventListener('resize',()=>{clearTimeout(resizeTimer);resizeTimer=setTimeout(()=>{if(view==='overview')drawChart()},100)});
}
async function loadHistory(){try{historyEntries=await api('history');renderHistory()}catch(e){if(authenticated)msg(e.message,true)}}
$('new-domain-group')?.addEventListener('click',()=>editDomainGroup());
$('domain-group-editor-cancel')?.addEventListener('click',()=>$('domain-group-editor').close());
$('domain-group-editor-form')?.addEventListener('submit',event=>{
  event.preventDefault();
  const dialog=$('domain-group-editor'),group=dialog.dataset.group;
  const name=$('domain-group-label').value.trim();
  if(!name||isBusy)return;
  dialog.close();
  startAction(group?'domain.group.rename':'domain.group.create',group?{group,name}:{name});
});
function prettyArgs(a){return Object.entries(a||{}).filter(([k])=>!['revision','mac'].includes(k)).map(([k,v])=>`${k==='domain'?'Домен':k==='id'?'№':k==='name'?'Имя':k==='mode'?'Режим':k}: ${v}`).join(' · ')}
function renderHistory(){const newest=historyEntries.find(x=>x.undoable);const rows=historyEntries.map(h=>{let r=el('div',undefined,'row'),info=el('div');info.append(el('strong',actionNames[h.action]||h.action),el('small',prettyArgs(h.args),'history-args'),el('small',date(h.at*1000)));const controls=el('div',undefined,'actions');controls.append(badge(h.result==='done'?(h.undone?'Отменено':'Готово'):'Ошибка',h.result==='done'?'good':'bad'));if(newest&&h.id===newest.id)controls.append(mutation('Отменить','ghost','history.undo',{id:h.id}));r.append(info,controls);return r});$('history-list').replaceChildren(...(rows.length?rows:[el('p','История пока пуста.','muted')]));}
function renderDiagnostic(d){const root=$('diagnostic-result');const row=(l,v)=>{let r=el('div',undefined,'row');r.append(el('span',l),el('strong',v));return r};root.replaceChildren(row('Домен',d.domain),row('Маршрут',({VPN:'Через VPN',DNS_BLOCK:'Блокируется DNS-фильтром',ZAPRET:'Direct + Zapret2',DIRECT:'Напрямую'})[d.route]||d.route),row('Ответ DNS',d.dns),row('Ожидаемый ответ',d.expected),row('Соответствие правилам',d.dns===d.expected?'Соответствует':'Нужна проверка'),row('Время DNS',d.dnsMs+' мс'),row('Совпадения правил',d.matched.join(', ')||'Нет'),el('p','Проверка показывает правила и фактический DNS HP. HTTP-запросы к сайту не отправлялись.','muted'))}
function initializeNewViews(){initTrafficChart();for(const b of document.querySelectorAll('[data-go]'))b.addEventListener('click',()=>setView(b.dataset.go));$('favorites-only').addEventListener('change',()=>{page=0;renderNodes()});$('device-search').addEventListener('input',renderDevices);$('device-filter').addEventListener('change',renderDevices);$('reload-history').addEventListener('click',loadHistory);$('device-rename-form').addEventListener('submit',e=>{e.preventDefault();if(selectedMac)startAction('device.rename',{mac:selectedMac,name:$('device-name').value.trim()})});$('diagnostic-form').addEventListener('submit',e=>{e.preventDefault();startAction('site.check',{domain:$('diagnostic-domain').value.trim()})});$('ad-frequency').addEventListener('change',()=>{$('ad-day').disabled=$('ad-frequency').value==='daily'});$('sub-schedule-form').addEventListener('submit',e=>{e.preventDefault();startAction('schedule.subscription',{hours:Number($('sub-interval').value)})});$('ad-schedule-form').addEventListener('submit',e=>{e.preventDefault();let [hour,minute]=$('ad-time').value.split(':').map(Number);startAction('schedule.adblock',{frequency:$('ad-frequency').value,day:$('ad-day').value,hour,minute})});for(const b of document.querySelectorAll('[data-hours]'))b.addEventListener('click',()=>{graphHours=Number(b.dataset.hours);clearChartHover();for(const x of document.querySelectorAll('[data-hours]'))x.classList.toggle('selected',x===b);drawChart()})}
