// Offline prototype measurements. Run with node design-assets/study/measure.cjs.
const {chromium}=require('playwright');
const fs=require('node:fs');
const path=require('node:path');
const {pathToFileURL}=require('node:url');
const assert=require('node:assert/strict');
const out=process.env.STUDY_OUT||__dirname;
fs.mkdirSync(out,{recursive:true});
const samples=[],errors=[],guards=[],geometry=[];
// Feed a synthetic, read-only catalog into the existing plugin front end in memory.
// No panel session, HTTP listener or production files are used for state.
async function originalDialog(browser,rows){
 const p=await browser.newPage({viewport:{width:1297,height:952}});
 try{
  p.setDefaultTimeout(3500);
  const read=file=>fs.readFileSync(path.join(__dirname,'../../anqidock',file),'utf8');
  const markup=read('index.html').replace(/<link [^>]*>/,'').replace(/<script.*?<\/script>/s,'');
  await p.setContent('<style>*{padding:0;margin:0}.layui-layer-page{position:absolute}</style><div class="layui-layer-page"><div style="height:40px"></div><div class="layui-layer-content">'+markup+'</div></div>');
  await p.addStyleTag({content:read('static/app.css')});
  await p.evaluate(source=>{
   const sites=source.map(r=>({...r,domain:r.host,checks:['ok','ok','ok','ok'],issues:[],protected:false,bad:false,eligible:true}));
   const catalog={jobs:[],windows:[],instances:[{id:'offline',name:'anqicms',port:8001,running:true,sites}],inspected:1,writable:false,evidence:[],notice:'仅预览'};
   window.fetch=async()=>({ok:true,json:async()=>({ok:true,data:catalog})});
  },rows);
  await p.addScriptTag({content:read('static/app.js')});
  await p.click('[data-a=create]');
  const rect=()=>p.evaluate(()=>{
   const b=document.querySelector('dialog').getBoundingClientRect();
   return {left:b.left,top:b.top,width:b.width,height:b.height,
    dx:Math.round(b.left+b.width/2-innerWidth/2),dy:Math.round(b.top+b.height/2-innerHeight/2)}
  });
  const resetStyle=await rect();
  await p.addStyleTag({content:'#anqidock dialog{margin:auto;position:fixed;inset:0}'});
  return {viewport:[1297,952],resetStyle,centered:await rect()};
 }finally{await p.close()}
}

const test=async()=>{
 const browser=await chromium.launch();
 try{
 const page=await browser.newPage({viewport:{width:1200,height:900},locale:'zh-CN'});
 page.setDefaultTimeout(3800);
 page.on('pageerror',e=>errors.push(e.message));
 page.on('request',r=>{if(!r.url().startsWith('file:'))errors.push('Network request')});
 await page.goto(pathToFileURL(path.join(__dirname,'index.html')).href);
 await page.evaluate(()=>{
  Object.defineProperty(navigator,'clipboard',{value:{writeText:async text=>{window.copied=text}}});
  document.addEventListener('click',e=>{
   if(!e.isTrusted)return;
   const b=e.target.closest('button,input,textarea,select');
   trace.clicks.push(b?.dataset?.act||b?.id||b?.dataset?.field||b?.dataset?.fix||(b?.dataset?.pick?'pick':'row'));
  },true);
  document.addEventListener('input',e=>{
   if(e.target.type!=='checkbox')trace.edits++;
  },true);
 });
 const reset=async(options={})=>page.evaluate(cfg=>{
  window.lab.reset(cfg);window.trace={clicks:[],edits:0};
 },options);
 const btn=(a,id)=>'[data-act="'+a+'"]'+(id===undefined?'':'[data-id="'+id+'"]');
 const click=async(a,id)=>page.locator(btn(a,id)).first().click();
 const at=q=>page.locator(q).first();
 const shot=async name=>{await page.screenshot({path:path.join(out,name+'.png')})};
 const metrics=()=>page.evaluate(()=>lab.metrics());
 const inspect=()=>page.evaluate(()=>{
  const box=document.querySelector('.rows')?.getBoundingClientRect();
  const shown=[...document.querySelectorAll('[data-row]')].filter(el=>{
   const r=el.getBoundingClientRect();return r.top>=box.top-.5&&r.bottom<=box.bottom+.5
  });
  const rect=document.querySelector('dialog[open]')?.getBoundingClientRect();
  const d=document.querySelector('[data-detail]')?.getBoundingClientRect();
  const inline=document.querySelector('.detail');
  const fits=inline?d.top>=box.top-.5&&d.bottom<=box.bottom+.5:!d||d.top>=0&&d.bottom<=innerHeight;
  const area=shown.filter(el=>{
   if(!rect)return true;
   const r=el.getBoundingClientRect();return r.bottom<=rect.top||r.top>=rect.bottom
  });
  return {clicks:trace.clicks.slice(),edits:trace.edits,fullRows:area.length,scroll:document.querySelector('.rows')?.scrollTop||0,
   firstId:shown[0]?.dataset.row,focus:document.activeElement.closest('[data-row]')?.dataset.row||document.activeElement.id||document.activeElement.dataset.act||document.activeElement.tagName,
   pathWidth:Math.round(document.querySelector('.path')?.getBoundingClientRect().width||0),
   panelHeight:Math.round(d?.height||0),visible:fits,
   checks:lab.metrics().previewCalls,reads:lab.metrics().readCount};
 });
 const record=async(task,variant,fields={})=>{const s={task,variant,...await inspect(),...fields};samples.push(s);return s};
 function ok(condition,name){assert(condition,name);guards.push(name)}
 const prepare=async(domain,extraStep=false)=>{
  await click('new');
  await page.fill('#source',domain);
  if(extraStep)await click('next');
  await at('[data-plan]').waitFor();
 };
 const build=async()=>{await click('build');await at('[data-detail]').waitFor()};
 const db=(i=0)=>'[data-field=db][data-index="'+i+'"]';
 const actRow=(a,id)=>at('[data-row="'+id+'"] .end '+btn(a)).click();
 const input3='liulan.com.cn\nchunfeng.cn\nshop.qiushan.cn';
 await reset();await shot('sites');
 await record('home','recommended');
 const baseline=await originalDialog(browser,(await metrics()).rows);
 ok(baseline.resetStyle.left===0&&baseline.resetStyle.top===0&&!baseline.centered.dx&&!baseline.centered.dy,'original-dialog-isolated-reset');
 ok(await at('[data-row]').evaluate(el=>el.offsetHeight)===38,'row-height-38');
 for(const detail of ['inline','center','drawer']){
  await reset({detail});
  await page.evaluate(()=>document.querySelector('.rows').scrollTop=38*3);
  const before=await inspect();
  const id=Number(before.firstId)+before.fullRows-1;
  await at('[data-row="'+id+'"] .name').click();
  const s=await record('details-at-fold',detail,{id,beforeScroll:before.scroll});
  assert(s.visible);
  if(detail==='center')await click('close');
  else if(detail==='drawer')await click('collapse');
  else await at('[data-row="'+id+'"] .name').click();
  const after=await inspect();s.afterScroll=after.scroll;s.afterFocus=after.focus;
  ok(s.afterScroll===s.beforeScroll&&s.afterFocus===String(id),'restore-position-'+detail);
  await reset({detail});
  await at('[data-row="2"] .name').click();
  if(detail==='center')await click('close');
  await at('[data-row="3"] .name').click();
  await record('two-details',detail);
 }
 await reset();
 await page.evaluate(()=>document.querySelector('.rows').scrollTop=114);
 const name=id=>at('[data-row="'+id+'"] .name').click();
 await name(20);await name(19);await name(19);
 ok((await inspect()).scroll===114,'adjacent-at-fold-restores-origin');
 await name(20);await click('inspect',20);await name(20);
 ok((await inspect()).scroll===114,'recheck-at-fold-restores-origin');
 for(const input of ['multi','single']){
  for(const many of [false,true]){
   await reset({input});
   await click('new');if(many&&input==='single')await click('multi');
   await page.fill('#source',many?input3:'liulan.com.cn');
   await at('[data-plan]').waitFor();
   const form=await inspect();assert.equal(await page.locator('[data-plan]').count(),many?3:1);
   await build();
   await record(many?'input-batch':'input-single',input,{focusAtPreview:form.focus});
  }
 }
 await reset();
 for(const domain of input3.split('\n')){await prepare(domain);await build()}
 await record('repeat-three','single-submissions');
 for(const preview of ['auto','step']){
  await reset({preview});await prepare('liulan.com.cn',preview==='step');
  const form=await inspect();await build();await record('preview',preview,{focusAtPreview:form.focus});
 }
 for(const conflict of ['inline','dialog']){
  await reset({conflict});await prepare(input3.replace('chunfeng','huamu'));
  ok(await at(btn('build')).isDisabled(),'blocked-conflict-'+conflict);
  if(conflict==='inline')await shot('create');
  if(conflict==='dialog')await click('repair');
  const q=conflict==='inline'?db(1):'[data-fix=db]';
  await at(q).click();await page.fill(q,'huamu_site');
  if(conflict==='dialog')await click('applyfix');
  await page.waitForSelector('[data-act=build]:enabled');
  const form=await inspect();await build();await record('conflict',conflict,{focusAfterFix:form.focus});
  assert((await metrics()).rows.some(r=>r.db==='huamu_site'));
 }
 for(const status of ['text','bars']){
  await reset({status});const first=await inspect();
  assert((await at('[data-row="2"]').innerText()).includes('反代端口错误'));
  const marks=await page.locator('.row .micro i').count();
  await actRow('more',2);
  ok((await at('.detail').innerText()).includes('缺少模板'),'two-causes-'+status);
  await record('diagnose',status,{beforeRows:first.fullRows,marks});
 }
 for(const actions of ['direct','inside']){
  await reset({actions});
  if(actions==='inside')await actRow('more',6);
  await click('enable',6);await click('activate');await record('activate',actions);
  ok((await metrics()).rows.find(r=>r.id===6).state==='ok','explicit-enable-'+actions);
 }
 const back=async(entries)=>{
  await click('outside');
  for(const [id,value] of Object.entries(entries))await page.selectOption('[data-sim="'+id+'"]',value);
  await click('return');
 };
 const byId=async id=>(await metrics()).rows.find(r=>r.id===id);
 for(const refresh of ['auto','manual']){
  await reset({refresh});await back({4:'ready'});
  const before=await inspect();
  ok(before.reads===(refresh==='manual'?0:1)&&(await byId(4)).state===(refresh==='manual'?'wait':'ready'),'before-refresh-'+refresh);
  if(refresh==='manual')await click('refresh');
  ok((await byId(4)).state==='ready','return-no-enable-'+refresh);
  const s=await record('return',refresh,{externalTriggers:before.clicks.length,readsBeforeAction:before.reads});
  await click('enable',4);await click('activate');s.untilLive=(await inspect()).clicks.length;
 }
 for(const filter of ['todo','mixed']){
  await reset({filter});
  if(filter==='todo')await click('filter','todo');
  const hits=await page.locator('[data-row]').count();
  const ready=await page.locator('.end [data-act=enable]').count();
  const before=await inspect();
  await click('reviewbatch');await click('activate');
  const result=await record('finish-ready',filter,{itemsToScan:hits,ready,initialFullRows:before.fullRows});
  result.reviews=result.clicks.filter(a=>a==='activate').length;
  ok((await byId(6)).state==='ok'&&(await byId(7)).state==='ok'&&(await byId(4)).state==='wait','batch-scope-'+filter);
 }
 for(const select of ['review','row']){
  await reset({select});await page.check('[data-pick="10"]');await click('filter','todo');
  const boxes=await page.locator('[data-pick]').count();
  if(select==='row'){await page.check('#all');await click('batch')}
  else {await click('reviewbatch');await shot('activate')}
  await click('activate');
  await record('select-scope',select,{boxesInTodo:boxes});
  await click('filter','all');
  ok(await page.isChecked('[data-pick="10"]')&&(await byId(6)).state==='ok'&&(await byId(7)).state==='ok','move-selection-independent-'+select);
 }
 for(const diff of ['pair','message']){
  await reset({diff});await actRow('more',5);
  if(diff==='message')await click('difference');
  const txt=await page.locator(diff==='pair'?'.detail':'#modal').innerText();
  ok(txt.includes('http://demo.example.com')&&txt.includes('https://www.suchen.com'),'both-urls-'+diff);
  await record('address',diff);
  if(diff==='pair')await shot('address');
 }
 await reset();await prepare('shiquan.cn');await build();
 await record('new-pending','created');await shot('pending');
 await at('[data-detail="31"] [aria-label="复制网站目录"]').click();
 ok(await page.evaluate(()=>window.copied==='/www/wwwroot/shiquan.cn'),'copy-exact-directory');
 await at('[data-detail="31"] [aria-label="复制数据库"]').click();
 ok(await page.evaluate(()=>window.copied==='shiquan_cn'),'copy-exact-database');
 await record('new-pending','including-copies');
 await click('reopen');assert.equal((await byId(31)).state,'wait');
 await back({31:'partial'});ok((await byId(31)).state==='partial','partial-no-enable');
 await back({31:'scheme'});ok((await byId(31)).state==='diff','scheme-difference');
 await back({31:'www'});ok((await byId(31)).state==='diff','www-difference');
 await back({31:'ready'});ok((await byId(31)).state==='ready','correction-requires-click');
 await click('enable',31);await click('close');ok((await byId(31)).state==='ready','cancel-keeps-inactive');
 await reset({select:'row'});await back({6:'failed'});await click('filter','todo');await page.check('#all');await click('batch');await click('activate');
 ok((await byId(6)).state==='failed'&&(await byId(7)).state==='ok','batch-partial-keep-failure');
 await reset();await prepare('qingfeng.cn\nbeichuan.cn');await page.fill(db(1),'keep_me');
 await page.waitForSelector('[data-act=build]:enabled');
 await page.fill('#source','chunfeng.cn\nbeichuan.cn\nqingfeng.cn');
 await page.waitForSelector('[data-index="2"]');
 ok(await page.inputValue(db(1))==='keep_me','append-preserves-edit');
 await page.fill('#source','beichuan.cn\nchunfeng.cn');await page.waitForFunction(()=>document.querySelector('[data-field=db]').value==='keep_me');
 ok(await page.inputValue(db(0))==='keep_me','reorder-preserves-edit');
 await page.fill('#source','beichuan.cn\nwww.beichuan.cn');await page.waitForSelector('[aria-invalid=true]');
 ok(await at(btn('build')).isDisabled(),'batch-duplicate-blocked');
 await reset();await prepare('qingyu.com.cn');
 ok(await at(btn('build')).isDisabled()&&await page.locator('[aria-invalid=true]').count()===3,'existing-domain-db-directory');
 await reset();await prepare('a-b.cn\na.b.cn');
 ok(await at(btn('build')).isDisabled(),'normalized-collision-both-rows');
 await reset();await prepare('shnaghe.cn');await page.fill(db(0),'personal_db');
 await page.waitForSelector('[data-act=build]:enabled');
 await page.fill('#source','shanghe.');await page.waitForSelector('[data-act=abandon]');
 await page.fill('#source','shanghe.cn');await page.waitForSelector('[data-act=carry]');
 ok(await page.inputValue(db(0))==='shanghe_cn'&&await at(btn('build')).isDisabled(),'rename-blocks-unconfirmed-edits');
 await click('carry');ok(await page.inputValue(db(0))==='personal_db','rename-preserves-edit-after-confirmation');
 await page.fill('#source','chunshan.cn\nbeichuan.cn');await page.waitForSelector('[data-act=abandon]');
 ok(await page.locator('[data-plan]').count()===2&&await at(btn('build')).isDisabled(),'ambiguous-edits-block-submit');
 await reset();await prepare('tianxi.cn\nbeichuan.cn');await page.fill(db(0),'personal_db');
 await page.waitForSelector('[data-act=build]:enabled');
 await page.fill('#source','beichuan.cn\nchunshan.cn');await page.waitForSelector('[data-act=abandon]');
 ok(await page.inputValue(db(1))==='chunshan_cn'&&await at(btn('build')).isDisabled(),'deletion-insertion-does-not-reassign');
 await reset();await prepare('yuehe.cn');await page.fill('#source','xinhu.cn');
 ok(await at(btn('build')).isDisabled(),'stale-preview-disabled');
 await click('close');await page.waitForTimeout(350);
 await reset({mode:'read'});await prepare('yuehe.cn');
 ok(await page.locator('[data-act=build]').count()===0&&await page.locator('[data-act=enable]').count()===0,'no-readonly-write-entry');
 await reset({select:'row'});await page.check('[data-pick="10"]');
 await click('filter','todo');await page.check('#all');
 ok((await at('.dock').innerText()).includes('待启用 2 站'),'no-mixed-enable');
 await click('filter','all');await page.fill('#query','xingye');
 ok((await at('.dock').innerText()).includes('筛选外 1 站'),'outside-filter-count');
 await page.fill('#query','');await page.evaluate(()=>document.querySelector('.rows').scrollTop=190);
 await click('move');await click('sites');
 ok((await inspect()).scroll===190&&await page.isChecked('[data-pick="10"]'),'return-restores-move-context');
 await reset();await page.check('[data-pick="10"]');
 ok(await at('[data-act=move]').evaluate(el=>getComputedStyle(el).color!==getComputedStyle(el).backgroundColor),'dock-button-visible');
 await click('move');await click('pairing');assert(!(await metrics()).job.approved);
 await click('receive');await click('approve');await click('start');
 ok((await at('#modal').innerText()).includes('未执行传输或写库'),'transfer-stops-at-preview');
 await record('migration','through-review');
 await reset();
 await page.evaluate(()=>document.querySelector('.rows').scrollTop=152);
 await at('[data-row="6"] .name').click();const openBefore=await inspect();
 await back({6:'diff'});const openAfter=await inspect();
 ok(openAfter.scroll===openBefore.scroll&&(await byId(6)).state==='diff'&&await at('[data-detail="6"]').isVisible(),'return-does-not-reorder-open-row');
 await reset({refresh:'manual'});await back({6:'diff'});await click('reviewbatch');
 ok(await at(btn('activate')).isDisabled(),'stale-batch-review-stops');
 await click('close');
 ok((await at('[data-row="6"]').innerText()).includes('地址不符'),'stale-review-cancel-renders-difference');
 await reset({refresh:'manual'});await back({6:'diff'});await click('reviewbatch');await page.uncheck('[data-review="6"]');
 await click('activate');ok((await byId(7)).state==='ok'&&(await byId(6)).state==='diff','changed-row-explicit-exclusion');
 await reset({refresh:'manual'});await back({6:'diff'});await click('enable',6);
 ok(await at('[data-detail="6"] .error').isVisible()&&!(await at('#modal').isVisible()),'single-stale-shows-difference');
 await reset();await click('reviewbatch');await page.uncheck('[data-review="7"]');await click('activate');
 ok((await byId(6)).state==='ok'&&(await byId(7)).state==='ready','review-exclude-one');
 await reset();await page.fill('#query','yunwei');ok(await page.locator('[data-act=reviewbatch]').count()===0,'no-hidden-batch-selection');
 await reset();await click('handoff');assert(await at(btn('lock')).isDisabled());
 await page.check('#stop');await click('lock');assert(await at(btn('recheck')).isDisabled());
 await page.check('#dns');await click('recheck');
 ok((await at('#modal').innerText()).includes('源站保留'),'handoff-does-not-remove');
 await record('handoff','receipt');
 for(const [width,height] of [[1200,900],[1024,640],[800,540],[390,740]]){
  await page.setViewportSize({width,height});await reset();
  const before=await inspect();
  await actRow('more',5);
  const short=await page.evaluate(()=>{
   const box=document.querySelector('.rows').getBoundingClientRect();
   const row=document.querySelector('[data-row="5"]').getBoundingClientRect();
   const e=document.querySelector('[data-detail="5"] .error').getBoundingClientRect();
   return {rowVisible:row.top>=box.top-.5&&row.bottom<=box.bottom+.5,firstErrorVisible:e.top>=box.top&&e.top<box.bottom}
  });
  ok(short.rowVisible&&short.firstErrorVisible,'short-window-error-start-'+width);
  await reset();
  await prepare(Array.from({length:20},(_,i)=>'study'+i+'.cn').join('\n'));
  const g=await page.evaluate(()=>{
   const rect=q=>document.querySelector(q).getBoundingClientRect();
   const m=rect('#modal'),s=document.querySelector('.dbody'),a=rect('[data-act=build]');
   const pre=a.top;s.scrollTop=s.scrollHeight;
   return {dx:Math.round(m.left+m.width/2-innerWidth/2),dy:Math.round(m.top+m.height/2-innerHeight/2),bodyScroll:s.scrollTop,footerShift:rect('[data-act=build]').top-pre,actionVisible:a.bottom<=innerHeight&&a.left>=0&&a.right<=innerWidth,overflow:s.scrollWidth-s.clientWidth}
  });
  geometry.push({width,height,fullRows:before.fullRows,...short,...g});
  ok(g.dx===0&&g.dy===0&&g.footerShift===0&&g.bodyScroll>0&&g.actionVisible&&g.overflow===0,'center-fixed-actions-'+width)
 }
 assert.deepEqual(errors,[]);
 fs.writeFileSync(path.join(out,'results.json'),JSON.stringify({browser:browser.version(),baseline,viewport:[1200,900],samples,geometry,guards,errors},null,2)+'\n');
 console.log({samples:samples.length,checks:guards.length,geometry});
 } finally{await browser.close()}
};
test().catch(e=>{console.error(e);process.exitCode=1});
