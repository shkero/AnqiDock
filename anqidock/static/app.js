(() => {
  "use strict";
  const root = document.getElementById("anqidock");
  if (!root || root.dataset.ready) return;
  root.dataset.ready = "1";
  const role = root.dataset.role;
  // The panel measures its popup before the asynchronous site list exists.
  if (!role) root.closest(".layui-layer-page")?.classList.add("anqidock-panel");
  const receiver = role === "target";
  let csrf = root.dataset.session;
  delete root.dataset.session;
  const $ = (sel, scope = root) => scope.querySelector(sel);
  const $$ = (sel, scope = root) => [...scope.querySelectorAll(sel)];
  const esc = value => String(value ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const icon = name => `<svg aria-hidden="true" class="i glyph-${name}" viewBox="0 0 ${name === "logo" ? "34 20" : "24 24"}"><use href="#ad-icon-${name}"/></svg>`;
  const btn = (action, label, style="btn", attrs="") => `<button type="button" class="${style}" data-a="${action}" ${attrs}>${label}</button>`;
  const disabled = yes => yes ? "disabled" : "";
  const t = stamp => stamp ? new Date(stamp * 1000).toLocaleTimeString("zh-CN", {hour:"2-digit",minute:"2-digit",hour12:false}) : "—";
  const date = stamp => stamp ? new Date(stamp * 1000).toLocaleString("zh-CN",{hour12:false}) : "未知";
  const bytes = n => n >= 1048576 ? (n/1048576).toFixed(1)+" MB" : Math.ceil(n/1024)+" KB";
  const notice = (text, warn=false) => `<div class="notice ${warn?"error":""}">${icon(warn?"warn":"lock")}<span>${esc(text)}</span></div>`;
  const input = (id, label, value="", type="text", extra="") =>
    `<label class="field">${esc(label)}<input id="ad-${id}" type="${type}" value="${esc(value)}" autocomplete="off" ${extra}></label>`;
  const check = (id, text) => `<label class="field"><input type="checkbox" id="ad-${id}">${esc(text)}</label>`;
  const field = id => $("#ad-"+id);
  const value = id => field(id)?.value.trim() || "";
  const checked = id => !!field(id)?.checked;
  const phaseText = {PREFLIGHT:"待预检", QUEUED:"已排队", IMPORTING:"迁入中", RESYNCING:"全量重同步", PENDING_CUTOVER:"已验收",
    ENABLING:"接写锁已启用", WRITABLE:"目标已接写", RECHECKED:"待清源", CLEANING:"清源中", DONE:"已清源", ARCHIVED:"保留源站"};
  const stepText = {snapshot:"单事务快照", transfer:"分块传输", import:"导入与解包", mount:"存量库挂载",
    proxy:"建立反代", restart:"合并刷新", verify:"回环验站", approve:"目标核准", start:"源端确认", enable:"开放接写",
    stop:"停用旧反代", detach:"摘除登记", refresh:"刷新并抽检邻站", remove_proxy:"删除反代并保留目录",
    remove_db:"核销子库和独占账号", remove_dir:"删除独立目录", replace:"完整替换", lock:"禁止覆盖", recheck:"新鲜复验"};
  async function rpc(op, data={}) {
    let response;
    if (role) {
      response = await fetch("/rpc/"+role,{method:"POST",headers:{"Content-Type":"application/json","X-AnqiDock":csrf},
        body:JSON.stringify({op,data}),cache:"no-store"});
    } else {
      const headers = {"X-AnqiDock":"1","X-Requested-With":"XMLHttpRequest"};
      if (csrf) headers["X-AnqiDock-CSRF"] = csrf;
      // BaoTa 10 sets its token on jQuery in the plugin frame. fetch does not inherit it.
      const token = window.jQuery?.ajaxSettings?.headers?.["x-http-token"]
        || window.vite_public_request_token || window.bt?.request_token;
      if (typeof token === "string" && token) headers["x-http-token"] = token;
      response = await fetch("/plugin?action=a&s=manage&name=anqidock",{method:"POST",headers,
        body:new URLSearchParams({op,payload:JSON.stringify(data)}),credentials:"same-origin",cache:"no-store"});
    }
    if (!role && response.status >= 500) throw new Error("插件服务出错（HTTP "+response.status+"），请检查面板错误日志和 Python 版本");
    if (!response.ok) throw new Error("请求失败，请核对面板会话与入口权限");
    let result;
    try { result = await response.json(); } catch { throw new Error("管理接口未返回 JSON，请检查插件路由"); }
    if (!role && result?.status === false && typeof result.msg === "string" && result.msg.includes("权限认证失败")) {
      throw new Error("宝塔权限认证失败，请刷新面板后重新打开插件，仍失败时请重新登录");
    }
    if (!result?.ok) throw new Error(result?.message || "请求被拒绝");
    return result.data;
  }

  $(".aq-load").remove();
  root.insertAdjacentHTML("beforeend", '<div class="wrap"></div><dialog aria-labelledby="ad-title"></dialog><div hidden class="toast" role="status"></div>');
  const wrap = $(".wrap"), dialog = $("dialog");
  const contexts = new Map(), lanes = new Map();
  let state, uid, view = receiver ? "receive" : "sites", selectedJob, draft, timer, busy=false, modalAction;
  let manual = null, version = 0, expiryTimer, stale=false, builder=null, returnFocus;
  const scope = () => ({...manual,uid});
  const instance = () => state?.instances.find(x => x.id===uid);
  const job = () => state.jobs.find(x => x.id===selectedJob) || state.jobs.find(x => !x.closed) || state.jobs[0];
  function context() {
    if (!contexts.has(uid)) contexts.set(uid, {filter:"all", query:"", picks:new Map(), open:new Set(), scroll:0, changed:[]});
    return contexts.get(uid);
  }
  function laneState() {
    const key = job()?.id;
    if (!lanes.has(key)) lanes.set(key, {tab:0, scroll:[0,0,0], query:"", open:new Set(),initialized:false});
    return lanes.get(key);
  }
  const filtered = () => (instance()?.sites || []).filter(s => {
    const {filter,query} = context();
    return s.id!==1 && (filter==="all" || s[filter]) && (s.domain+" "+s.db).toLowerCase().includes(query.trim().toLowerCase());
  });
  function remember() {
    if ($(".scroller")) context().scroll = $(".scroller").scrollTop;
    $$(".column").forEach((col,i) => { if (col.clientHeight) laneState().scroll[i] = col.scrollTop; });
  }
  function toast(text) {
    const el = $(".toast");
    el.hidden=false;
    el.textContent=text;
    clearTimeout(timer);
    timer=setTimeout(()=>el.hidden=true,4100);
  }
  function modal(title, body, label="", onConfirm=null, options={}) {
    clearTimeout(expiryTimer);
    $(".toast").hidden=true;
    modalAction = onConfirm;
    if (!dialog.open) returnFocus=document.activeElement;
    dialog.className = options.wide?"wide":"";
    dialog.innerHTML = `<div class="between"><h2 id="ad-title">${esc(title)}</h2>${btn("close",icon("close"),"inline",'aria-label="关闭"')}</div>
      <div class="body stack">${body}<div hidden class="notice error" role="alert"></div></div>
      <div class="actions ad-dialog-actions"><span class="muted" id="ad-action-note"></span>${btn("close",label?"取消":"关闭")}${label?btn("confirm",esc(label),"btn "+(options.danger?"danger":"primary"),disabled(options.disabled)):""}</div>`;
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
    if (options.validFor != null) {
      const lock=()=>{
        modalAction=null;
        const confirm=$('[data-a="confirm"]',dialog);
        if (confirm) confirm.disabled=true;
        fail(new Error("复验回执已到期，请关闭并重新复验"));
      };
      if (options.validFor<=0) lock();
      else expiryTimer=setTimeout(lock,options.validFor*1000);
    }
  }
  function close() {
    clearTimeout(expiryTimer);
    if (builder) {clearTimeout(builder.timer);builder=null;}
    dialog.close();
    if (returnFocus?.isConnected) returnFocus.focus({preventScroll:true});
    dialog.replaceChildren();
    modalAction=null;
  }
  dialog.addEventListener("cancel", e=>{e.preventDefault();if(!busy)close();});
  function fail(err) {
    const message = err instanceof Error ? err.message : "操作未完成";
    if (dialog.open) {
      const area = $('[role="alert"]',dialog);
      area.textContent=message;
      area.hidden=false;
      area.scrollIntoView({block:"nearest"});
    } else toast(message);
  }
  function saveState(next) {
    for (const inst of next.instances) {
      const ctx=contexts.get(inst.id);
      if (!ctx) continue;
      const changes=[];
      for (const [id,was] of ctx.picks) {
        const site=inst.sites.find(s=>s.id===id);
        if (!site || site.signature!==was.signature || !site.eligible) {
          changes.push(was.domain+" · "+(!site?"登记消失":site.issues.join("、")||(site.job?"已进入任务":"归属或配置变化")));
        }
      }
      ctx.changed = changes;
    }
    state=next;
    uid=instance()?.id || state.instances[0]?.id;
  }
  async function refresh(op="state",params={}) {
    const tick=++version;
    let next;
    try { next=await rpc(op==="state" && manual?"discover":op,op==="state" && manual?manual:params); }
    catch(err) {
      if (state && tick===version) { stale=true;remember();render(); }
      throw err;
    }
    if (tick!==version) return;
    remember();
    stale=false;
    saveState(next);
    render();
  }
  function navigate(next) {
    remember();
    view=next;
    render();
  }
  function header() {
    const inst=instance(), j=job();
    let summary="";
    if (view==="sites" && inst) {
      const count=inst.sites.filter(s=>s.id!==1).length;
      const choices=state.instances.map(i=>`<option value="${esc(i.id)}" ${i.id===uid?"selected":""}>${esc(i.name)} (:${i.port})</option>`).join("");
      summary=`${state.instances.length>1?`<select aria-label="切换实例" id="ad-instance">${choices}</select>`:`<span><b>${esc(inst.name)}</b> (:${inst.port})</span>`}
        <i class="dot ${inst.running?"":"off"}"></i>${inst.running?"运行中":"未就绪"}<span>·</span>${count} 站`;
    } else if (j?.paired && ["jobs","receive"].includes(view) && (view==="jobs" || receiver)) {
      const peer=`<b>${esc(j.peer)}</b>`;
      summary = (receiver ? peer+icon("arrow")+"当前本机" : "当前本机"+icon("arrow")+peer) + `<span class="tag">${icon("link")}已配对</span>`;
    }
    const pages=[["sites","sites","本机站点"],["jobs","transfer","迁移任务"],["receive","receive","接收迁移"]];
    return `<header class="top"><div class="brand">${icon("logo")}AnqiDock</div><nav aria-label="插件页面">
      ${pages.map(([id,glyph,text])=>btn(id,icon(glyph)+text,"",id===(view==="pair"?"jobs":view)?'aria-current="page"':"")).join("")}
      </nav>${summary?`<div class="summary">${summary}</div>`:""}</header>`;
  }
  function bottom() {
    if (!role) return "";
    return `<footer class="bottom between"><span>离线演练 · ${receiver?"目标端":"源端"}</span>
      <a href="${receiver?"/":"/target"}" target="_blank" rel="noopener">打开${receiver?"源":"目标"}端 ${icon("out")}</a></footer>`;
  }
  function search(id, text, placeholder) {
    return `<label class="search">${icon("search")}<input type="search" aria-label="${placeholder}" id="ad-${id}" placeholder="${placeholder}" value="${esc(text)}" autocomplete="off"></label>`;
  }
  function empty(title, text, action="") {
    return `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p>${action?`<div class="actions">${action}</div>`:""}</div>`;
  }
  const activatable = s => s.stage==="ready" && !s.unknown && !s.bad && !s.job;
  function local() {
    const inst=instance(), c=context();
    if (!inst) return empty("未找到可核实的实例","请核对项目目录、监听端口和主库权限。",
      btn("refresh","重新探测")+btn("manual","补录实例","btn primary")) + state.evidence.map(x=>notice(x,true)).join("");
    const all=inst.sites.filter(s=>s.id!==1), primary=inst.sites.find(s=>s.id===1);
    const filters=[["all","全部"],["bad","异常"],["unknown","未知"],["todo","待办"],["pending","待切流"]];
    const shown=filtered(), ready=shown.filter(activatable).length;
    const count=shown.filter(s=>c.picks.has(s.id)).length, excluded=shown.filter(s=>!s.eligible).length;
    const scope=filters.map(([id,label])=>{
      const n=id==="all"?all.length:all.filter(s=>s[id]).length;
      return n||id==="all"||id===c.filter?btn("filter",label+` <b>${n}</b>`,"pill "+(id==="bad"?"danger-count":""),`aria-pressed="${id===c.filter}" data-id="${id}"`):"";
    }).join("");
    const create=state.writable?"新建分站":"预览建站";
    return `<div class="toolbar"><div class="filters">${scope}</div>
      <div class="tools">${c.query?`<small>匹配 ${shown.length} 站</small>`:""}${search("query",c.query,"域名或数据库")}
      ${state.writable && ready>1?btn("readyBatch","批量启用 "+ready,"btn blue",'id="ad-ready-batch" '+disabled(stale||!inst.running)):""}
      ${btn("refresh",icon("refresh")+"巡检")}${btn("create",icon("plus")+create,"btn primary",disabled(stale||!inst.running))}</div></div>
      ${stale?notice("巡检失败，仍显示 "+t(state.inspected)+" 的结果。请重新巡检。",true):""}
      ${inst.db_status==="unknown"?notice("无法核对主库登记，请检查数据库连接和权限。",true):""}
      ${c.changed.length?`<div class="notice error between"><span>${esc(c.changed.join(" · "))}</span>${btn("reconfirm","重新确认选择","text")}</div>`:""}
      <div class="listing"><div class="grid heading">
        <label class="check"><input type="checkbox" id="ad-all" aria-label="全选当前可迁出的站点"></label>
        <span>站点域名</span><span class="db">数据库</span><span class="path">网站目录</span><span>状态</span><span class="operate">操作</span></div>
        <div class="scroller" tabindex="0" aria-label="分站列表">
        ${shown.length?shown.map(siteRow).join(""):empty(inst.db_status==="unknown"?"登记待核实":!all.length?"暂无分站":c.filter==="todo"&&!c.query?"当前没有待办":"没有匹配的站点","",all.length?btn("reset","显示全部"):"")}</div></div>
      <div class="foot"><span><span id="ad-range"></span>　·　${t(state.inspected)} 巡检${c.picks.size&&excluded?"　·　当前有 "+excluded+" 站不可选":""}</span>
      ${c.picks.size?`<div class="dock"><b>待迁出 ${c.picks.size} 站</b>${c.picks.size-count?`<span>筛选外 ${c.picks.size-count} 站</span>`:""}
        ${btn("clear","取消选择","clear")}${btn("migrate",(state.writable?"迁出所选":"预览迁出")+" "+icon("out"),"go",disabled(c.changed.length || receiver || stale))}</div>`:""}
      <div class="inline">${state.evidence?.length?btn("evidence","查看探测结果","text"):""}${primary?btn("main","主站详情","text"):""}${btn("history","交接历史","text")}</div></div>`;
  }
  function fault(s) {
    const [reg,db,proxy,dir]=s.checks;
    if (reg==="bad") return "登记异常";
    if (db==="bad") return "数据库异常";
    if (proxy==="bad") {
      if (s.upstream_port && s.upstream_port!==instance().port) return "反代端口错误";
      if (s.issues.includes("Host 不符")) return "Host 不符";
      if (!s.proxy_id && !s.protected) return "缺少反代";
      return "反代异常";
    }
    if (dir==="bad") return "目录异常";
    return "异常";
  }
  function siteRow(s) {
    const ctx=context(), selected=ctx.picks.has(s.id), expanded=ctx.open.has(s.id);
    const unknown=s.unknown??s.checks.includes("unknown"), issues=s.issues||[];
    const domain=s.domain||"未确认域名", labels=["登记","数据库","反代","目录"];
    const stages={waiting:"待导入",mismatch:"地址不符",ready:"待启用",failed:"验站未通过",incomplete:"待核对"};
    const status=s.bad?fault(s):unknown?"未知":stages[s.stage]||(s.pending?"待切流":s.job?"迁移中":"正常");
    const tone=s.bad||["mismatch","failed"].includes(s.stage)?"bad":unknown?"unknown":s.stage||s.job?"blue":"good";
    const repair=!s.protected && !s.proxy_id && s.checks.join()==="ok,ok,bad,ok";
    const reasons=s.protect_reasons||[];
    const lock=reasons[0]||(s.job?"已有迁移任务":s.stage?"启用后可迁出":unknown?"站点信息未核实":"请先核对站点状态");
    const choose=s.eligible?`<label class="check"><input class="pick" type="checkbox" data-id="${s.id}" aria-label="选择迁出 ${esc(domain)}" ${selected?"checked":""}></label>`:
      btn("expand",icon("lock"),"lock",`data-id="${s.id}" aria-label="查看 ${esc(domain)} 的迁出限制" title="${esc(lock)}"`);
    const next=s.job?"showjob":state.writable && activatable(s)?"readySite":"expand";
    const action=s.job?"查看任务":next==="readySite"?"检查并启用":s.bad?"查看问题":unknown?"查看原因":
      ({waiting:"查看目录",mismatch:"核对地址",failed:"查看问题"}[s.stage]||"详情");
    const more=s.checks.filter(x=>x==="bad").length-1;
    let html=`<div class="grid data ${s.bad?"problem":""} ${selected?"selected":""} ${expanded?"expanded":""}" data-a="expand" data-id="${s.id}">
      ${choose}${btn("expand",esc(domain),"domain trunc",`id="ad-row-${s.id}" data-id="${s.id}" aria-expanded="${expanded}" title="${esc(domain)}"`)}
      <span class="db trunc" title="${esc(s.db)}">${esc(s.db)}</span><span class="path trunc" title="${esc(s.root)}">${esc(s.root)}</span>
      <span class="status ${tone}">${icon(tone==="bad"?"warn":tone==="good"?"tick":"clock")}<span class="trunc">${status}</span>${more>0?"+"+more:""}</span>
      ${btn(next,action+(next==="expand"?icon("right"):""),"operate "+(action==="详情"?"muted":"blue"),
        `id="ad-action-${s.id}" aria-expanded="${expanded}" aria-label="${action} ${esc(domain)}" data-id="${s.id}" ${disabled(next==="readySite"&&(stale||!instance().running))}`)}</div>`;
    if (!expanded) return html;
    const copy=(label,key)=>`<div class="inline ad-kv"><small>${label}</small><span>${esc(s[key])}</span>${btn("copy",icon("copy"),"muted",`title="复制${label}" aria-label="复制${label}" data-id="${s.id}" data-key="${key}"`)}</div>`;
    const checks=s.checks.map((x,i)=>labels[i]+" "+({ok:"正常",bad:"异常",unknown:"未知"}[x]||"未知")).join("　");
    const backup=({ok:"成功",success:"成功",failed:"失败",failure:"失败",uncovered:"未覆盖"}[s.backup?.status]||"未知");
    const tips=[...new Set([...issues,...reasons])].filter(x=>x!==s.progress);
    html+=`<div class="inset stack" data-detail="${s.id}">
      ${s.stage==="mismatch"?`<div class="notice error ad-diff"><div>目标地址　${esc(s.target_url)}</div><div>库内地址　${esc(s.actual_url||"无效地址")}</div><div>${esc(s.progress)}</div></div>`:s.progress?`<p class="${tone}">${esc(s.progress)}</p>`:""}
      ${tips.length?`<div class="${s.bad?"bad":"muted"}">${tips.map(esc).join("<br>")}</div>`:""}
      <div class="ad-pair">${copy("网站目录","root")}${copy("数据库","db")}
      <div><small>绑定域名</small> ${esc(s.hosts.join("、")||"未知")}</div><div><small>反代 Host</small> ${esc(s.proxy_host||"未确认")}</div></div>
      ${!s.todo?`<small>登记 #${s.id}　·　反代 ${s.proxy_id?"#"+s.proxy_id:"未确认"}${s.upstream_port?"　·　上游 :"+s.upstream_port:""}　·　模板 ${esc(s.template||"未知")}　·　备份${backup}${s.shared_db_user?" · 共享账号，保留":""}</small>`:""}
      <div class="between"><small>${s.todo?(s.stage==="incomplete"?"资源状态待核实":"反代停用"):checks}</small>
      <div class="actions">${repair?btn("repair",state.writable?"补建反代":"预览补建","btn",`data-id="${s.id}" ${disabled(stale)}`):""}
      ${btn("recheckSite","重新检查","btn",`data-id="${s.id}"`)}</div></div></div>`;
    return html;
  }
  function expandSite(id,force=false) {
    const c=context(), closing=c.open.has(id)&&!force;
    remember();
    if (!c.open.size || c.adjusted==null || Math.abs(c.scroll-c.adjusted)>2) c.anchor=c.scroll;
    c.open.clear();
    if (closing) c.scroll=c.anchor; else c.open.add(id);
    c.adjusted=null;
    render();
    field("row-"+id)?.focus({preventScroll:true});
    const detail=$('[data-detail="'+id+'"]'), list=$(".scroller");
    if (!detail||!list) return;
    const box=list.getBoundingClientRect(), top=detail.previousElementSibling.getBoundingClientRect().top;
    list.scrollTop+=Math.min(top-box.top,Math.max(0,detail.getBoundingClientRect().bottom-box.bottom));
    c.adjusted=c.scroll=list.scrollTop;
  }
  function updateRange() {
    const list=$(".scroller");
    if (!list) return;
    let rect=list.getBoundingClientRect();
    const rows=$$(".grid.data",list);
    const visible=rows.map((el,i)=>[el.getBoundingClientRect(),i+1]).filter(([r])=>r.top>=rect.top-.5 && r.bottom<=rect.bottom+.5);
    field("range").textContent=(visible.length?visible[0][1]+"–"+visible.at(-1)[1]+" / ":"")+rows.length+" 站";
    context().scroll=list.scrollTop;
  }

  const manifest = (heads, rows) => `<div class="manifest"><table><thead><tr>${heads.map(x=>`<th>${x}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(cells=>`<tr>${cells.map(cell=>`<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  function pairing() {
    const sites=draft.ids.map(id=>instance().sites.find(s=>s.id===id)).filter(Boolean);
    const summary=`<div class="toolbar"><h1>迁出所选 <span class="count">${draft.ids.length} 站</span></h1>${btn("sites",icon("back")+"返回选站")}</div>
      <section class="box stack"><h2>核对迁出范围</h2>
      ${manifest(["站点域名","源分站库","源站目录","绑定域名"],sites.map(s=>[esc(s.domain),esc(s.db),esc(s.root),esc(s.hosts.join("、"))]))}
      <p>已固定选中时的站点 ID。预检期间新增的站点不会自动加入。</p></section>
      `;
    if (!state.writable) return summary+notice("仅预览所选站点，未连接目标端。");
    return summary+`<section class="box stack"><h2>验证接收码</h2><p>在目标面板打开「接收迁移」并生成限时代码。配对后仅提交预检清单。</p>
      ${role?'<a href="/target" target="_blank" rel="noopener">打开演练目标端 ↗</a>':notice(state.notice,true)}
      ${authorizationFields()}${check("stopped","已落实停写窗口（含非事务表时必选）")}
      <div class="actions">${btn("pair",icon("link")+"验证并预检","btn primary", disabled(!state.writable))}</div></section>`;
  }
  function authorizationFields() {
    const limit=state.restriction;
    return input("code","一次性接收码","","password",'maxlength="64" placeholder="输入目标端接收码"')+
      (limit?notice("已实测 "+limit.version+" 阻断动态路由。面板签名 API 拥有面板级权限，需手动开启 API 并只放行源机出口 IP。结束后关闭并轮换密钥。",true)
        +check("consent","仅授权当次任务使用临时签名通道")+input("temp","临时面板密钥","","password","disabled"):"");
  }
  function approvalPlan(j) {
    const downloads=j.rows.flatMap(r=>(r.public_archives||[]).map(path=>r.mapping.domain+" · "+path));
    return `<div class="stack"><p>版本 ${j.revision} · 计划 ${esc(j.hash.slice(0,12))} · 预估 ${bytes(j.total)} · 峰值预留 ${bytes(j.peak)}</p>
      ${manifest(["域名与绑定","源库 → 目标库","目标目录","容量","预检"],j.rows.map(r=>[
        `<b>${esc(r.mapping.domain)}</b><br>${esc(r.mapping.hosts.join("、"))}<br>Host ${esc(r.mapping.proxy_host)}`,
        esc(r.source_db)+" → "+esc(r.mapping.db),esc(r.mapping.root),bytes(r.size),
        r.errors.length?`<span class="bad">${esc(r.errors.join("、"))}</span>`:"通过"]))}
      <p>目标实例 :${j.impact.port} · CMS ${esc(j.impact.version)} · 含主站在内已有 ${j.impact.neighbors} 站。本批最多合并重启一次。</p>
      <p>需隔离并检查 ${esc(j.writers.join("、"))}。迁入后保留源站，DNS 由管理员在外部切换。</p>
      ${downloads.length?notice("公开目录中的压缩包将不随站迁移，请另行核对下载业务。"+downloads.join("、"),true):""}
      <p>排除 ${esc([...new Set(j.rows.flatMap(r=>r.excluded))].join("、")||"无")} · 例外 ${esc([...new Set(j.rows.flatMap(r=>r.exceptions))].join("、")||"无")}</p></div>`;
  }
  function taskSelect() {
    const jobs=state.jobs.filter(j=>!j.closed);
    return jobs.length>1?`<select id="ad-job" aria-label="选择批次">${jobs.map(j=>`<option value="${esc(j.id)}" ${j.id===job()?.id?"selected":""}>${esc(j.rows[0].mapping.domain)} · ${j.rows.length} 站</option>`).join("")}</select>`:"";
  }
  function receive() {
    if (!state.writable) return empty("接收已关闭","当前面板仅支持预览迁出范围。",btn("sites","返回选站"));
    const j=job(), ready=receiver && state.writable;
    const instances=state.instances.map(i=>`<option value="${esc(i.id)}">${esc(i.name)} (:${i.port})</option>`).join("");
    const opened=state.windows.length>0;
    return `<div class="toolbar"><div class="inline"><h1>接收迁移</h1><span class="count">${opened?"等待配对":receiver&&j?.paired?"已配对":"接收关闭"}</span></div>${taskSelect()}</div>
      <section class="box stack"><h2>限定本批接收范围</h2><p>接收码 10 分钟内有效，仅能使用一次。验证后须在这里核准清单，再由源端确认启动。</p>
      ${!ready?(role?`<p>当前为源端演练窗口。<a href="/target" target="_blank" rel="noopener">打开独立目标端 ${icon("out")}</a></p>`:notice("目标接收待实机验证。全局 API 保持原设置。",true)):""}
      <div class="tools"><label class="field">目标实例<select id="ad-dest" ${disabled(!ready)}>${instances}</select></label>
      ${input("sites","允许站数",10,"number",'min="1" max="100" '+disabled(!ready))}
      ${input("quota","容量上限（MB）",2048,"number",'min="1" max="1048576" '+disabled(!ready))}
      ${btn("issue",icon("key")+(opened?"重新签发":"生成接收码"),"btn primary",disabled(!ready||!instances))}</div>
      ${opened?`<div class="between"><span>${state.windows.map(w=>w.sites+" 站 · "+bytes(w.quota)+" · "+t(w.expires)+" 到期").join("、")}</span>${btn("closewindow","关闭接收","text")}</div>`:""}</section>
      ${receiver && j && !j.closed?`<section class="box stack"><div class="between"><h2>待接收清单</h2>
      <b class="${j.approved?"good":"blue"}">${!j.paired?"等待重新授权":j.confirmed?"源端已确认":j.approved?"已核准 · 待源端确认":"待目标核准"}</b></div>
      ${approvalPlan(j)}
      <div class="actions">${btn("approve","核准接收清单","btn primary",disabled(!j.paired||j.blocked||j.approved))}
      ${btn("revoke","撤销配对","btn",disabled(!j.paired))}${btn("jobs","查看迁移任务","text")}</div></section>`:""}`;
  }
  const lanesText = ["预检 / 排队","迁入中","已验收 · 待切流"];
  function board() {
    const j=job(), c=laneState();
    if (!j || j.closed) return `<div class="toolbar"><h1>迁移任务</h1>${btn("history","交接历史")}</div>`+
      empty("暂无活动迁移",receiver?"从接收迁移签发一次性接收码。":"在本机列表勾选分站，通过底部操作栏发起迁出。",
        receiver?btn("receive","接收迁移"):btn("sites","返回选站","btn primary"));
    const all=j.rows.filter(r=>r.lane>=0);
    const hits=all.filter(r=>(r.mapping.domain+" "+r.mapping.db).toLowerCase().includes(c.query.trim().toLowerCase()));
    const blocked=r=>!!(r.errors.length||r.error);
    const groups=lanesText.map((_,i)=>hits.filter(r=>r.lane===i).sort((a,b)=>Number(blocked(b))-Number(blocked(a))));
    const conflicts=all.filter(blocked).length;
    if (!c.initialized) {
      c.initialized=true;
      const row=all.find(blocked);
      if (row) c.open.add(row.id);
      if (all.every(r=>r.lane===2)) c.tab=2;
    }
    const running=j.started && all.some(r=>["IMPORTING","QUEUED"].includes(r.phase));
    let control="";
    if (receiver) control=btn("receive","查看核准");
    else if (!j.paired) control=btn("reauth","重新授权","btn primary");
    else if (!j.confirmed) control=btn("reviewPlan",j.approved && state.fixture_transfer?"确认启动":"核对计划","btn "+(j.approved?"primary":""));
    else if (state.fixture_transfer && running) control=j.working?btn("pause",j.paused?"正在暂停":"暂停","btn",disabled(j.paused)):btn("resume","继续迁入","btn primary");
    else control=btn("reviewPlan","查看映射");
    if (state.fixture_transfer && !receiver && j.rows.filter(r=>r.cleanable).length>1) control+=btn("batch","核对批量清源");
    return `<div class="toolbar"><div class="inline"><h1>迁移任务</h1><span class="count">${all.length} 站</span>
      ${conflicts?`<span class="status bad">${icon("warn")}${conflicts} 项阻断</span>`:""}${taskSelect()}</div>
      <div class="tools">${c.query?`<small>命中 ${hits.length} 站</small>`:""}${search("taskquery",c.query,"搜索任务中的站点")}${control}</div></div>
      ${!j.paired?notice("配对已失效。重新授权后须再次核准并确认。",true):j.error?notice(j.error,true):""}
      <div class="tabs">${groups.map((group,i)=>btn("lane",lanesText[i]+` <span class="count">${group.length}</span>`,"",`data-id="${i}" aria-pressed="${c.tab===i}"`)).join("")}</div>
      <section class="board ${all.length>=15?"compact":""}">${groups.map((group,i)=>`<section class="lane ${i===c.tab?"current":""}">
        <div class="lanehead"><span class="${["","blue","good"][i]}">${icon(["stack","run","ok"][i])}</span>
        <b>${lanesText[i]}</b><span class="count">${group.length}</span></div>
        <div class="column" tabindex="0" aria-label="${lanesText[i]}">${group.length?group.map(r=>card(j,r,c.open.has(r.id))).join(""):'<div class="empty">暂无站点</div>'}</div></section>`).join("")}</section>
      <div class="foot"><div class="tools"><span class="good">${icon("lock")} 源站保留</span>
      ${!j.paired?"等待授权":j.confirmed?"人工切换 DNS 后，须重新验站再确认清源。":j.approved?"目标已核准 · 可开始迁入":"已配对 · 等待目标核准"}
      ${!receiver && !j.started?btn("cancel","撤销本批","text"):""}</div>${btn("sites",icon("back")+" 返回选站","inline")}</div>`;
  }
  function card(j,r,open) {
    const m=r.mapping, blocked=r.errors.length||r.error, conflict=r.errors.some(x=>x.includes("库名")||x.includes("账号"));
    const attrs=`data-id="${r.id}"`;
    const label=blocked?(conflict?"库名冲突":"需处理"):r.phase==="PREFLIGHT"?(j.approved?"待确认":"待核准"):
      r.lane===1?`<progress max="100" value="${r.percent}"></progress> ${r.percent}%`:phaseText[r.phase];
    const details=`<p>${esc(r.source_db)} → <b>${esc(m.db)}</b> · ${bytes(r.size)}</p>
      <p>${esc(m.root)} · :${m.port}</p><p>Host ${esc(m.proxy_host)} · ${esc(m.hosts.join("、"))}</p>`;
    let extra="";
    if (r.lane===0 && !receiver && !j.started) {
      extra=`<label class="field">目标库名<input value="${esc(m.db)}" data-db="${r.id}" maxlength="32" aria-label="目标库名" autocomplete="off">
        ${btn("rename","应用并复检","btn primary",attrs+" "+disabled(!j.paired))}</label><p>仅修改目标库名，原核准将失效。</p>`;
    }
    if (r.lane===1) extra=`<p>${esc(stepText[r.step])} · ${r.percent===100?"字节传完，仍需回环验站":"同一快照代次续传"}</p>`;
    if (state.fixture_transfer && r.phase==="RESYNCING" && !receiver) extra+=btn("resync","继续完整同步","btn",attrs);
    if (r.lane===2) {
      extra=`<p class="good">${icon("ok")} 回环验站 ${t(r.accepted)} · 目标 #${r.new_id} · 反代 #${r.proxy_id}</p>
        <p>快照 ${date(r.snapshot_at)} · ${r.written?"目标已接写，禁止覆盖":r.locked?"接写状态待核对":"源站在线，目标隔离"}</p>
        ${r.rechecked?`<p>最近复验 ${t(r.rechecked)} · ${r.cleanable?"回执有效":"需重新复验"}</p>`:""}`;
      if (!receiver) {
        const can=j.paired && j.confirmed;
        extra+=`<div class="actions">${r.phase==="ENABLING"?btn("enable","继续交接","btn",attrs):r.phase==="PENDING_CUTOVER"?
          (state.fixture_transfer?btn("resync","完整重同步","text",attrs+" "+disabled(!can||r.locked)):"")+btn("enable","开放接写","btn",attrs+" "+disabled(!can||!r.accepted)):
          btn("recheck",icon("refresh")+" 切流后复验","text",attrs+" "+disabled(!can||!r.written))}
          ${state.fixture_transfer?btn("cleanup","清理源站","btn",attrs+" "+disabled(!can||!r.cleanable)):""}
          ${r.phase!=="CLEANING"?btn("archive","保留并归档","text",attrs):""}</div>`;
      }
    }
    return `<article class="card ${blocked?"blocked":""}">
      ${btn("card",`<strong class="trunc" title="${esc(m.domain)}">${esc(m.domain)}</strong><span class="inline ${blocked?"bad":r.lane===2?"good":r.lane===1?"blue":"muted"}">${blocked?icon("warn"):""}${label}</span>${icon("down")}`,"cardhead",attrs+` aria-expanded="${open}"`)}
      ${open?`<div class="cardbody">${blocked?`<p class="bad">${esc(r.error||r.errors.join("、"))}</p>`:""}${details}${extra}
        <div class="actions">${btn("log","查看步骤日志","text",attrs)}</div></div>`:
        `<p class="brief trunc">${esc(m.db)} · ${bytes(r.size)} · ${esc(blocked?r.error||r.errors[0]:r.lane===2?"源站保留":stepText[r.step]||"等待双端确认")}</p>`}</article>`;
  }
  function render() {
    const focus = document.activeElement;
    const restore = focus && wrap.contains(focus) && focus.id;
    const pos = restore && focus.selectionStart;
    const body=({sites:local,jobs:board,receive,pair:pairing})[view]();
    wrap.innerHTML=header()+"<main>"+body+"</main>"+bottom();
    const scroller=$(".scroller");
    if (scroller) {
      scroller.scrollTop=context().scroll;
      scroller.addEventListener("scroll",updateRange,{passive:true});
      const eligible=filtered().filter(s=>s.eligible);
      const picked=eligible.filter(s=>context().picks.has(s.id));
      const all=field("all");
      all.disabled=!eligible.length;
      all.checked=eligible.length>0 && eligible.length===picked.length;
      all.indeterminate=picked.length>0 && !all.checked;
      updateRange();
    }
    $$(".column").forEach((el,i)=>{el.scrollTop=laneState().scroll[i];});
    if (restore && $("#"+restore)) {
      const fresh=$("#"+restore);
      fresh.focus({preventScroll:true});
      if (typeof pos==="number") fresh.setSelectionRange(pos,pos);
    }
  }

  function createForm() {
    builder={seq:0, edits:new Map(), plan:null, keys:[], lines:[], orphan:[], added:[]};
    modal(state.writable?"新建分站":"预览建站",`
      <textarea id="ad-domains" rows="3" autofocus aria-label="域名清单" placeholder="每行一个域名，可批量粘贴" autocomplete="off" spellcheck="false"></textarea>
      <div id="ad-preview"></div>
      <small class="ad-plan-meta">目录 /www/wwwroot/　·　反代 127.0.0.1:${instance().port}（停用）</small>`,
      state.writable?"创建分站":"",()=>submitPlan(builder.plan),{wide:true,disabled:true});
    if (!state.writable) field("action-note").textContent="仅预览 · 全机占用未核实";
    field("domains").focus();
  }
  function queuePlan(linesChanged,delay=300) {
    const b=builder, seq=++b.seq;
    clearTimeout(b.timer);
    b.plan=null;
    const confirm=$('[data-a="confirm"]',dialog);
    if (confirm) confirm.disabled=true;
    $('[role="alert"]',dialog).hidden=true;
    const lines=value("domains").split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
    if (linesChanged) field("preview").inert=true;
    field("action-note").textContent=lines.length?"正在核对…":"";
    b.timer=setTimeout(async()=>{
      const current=()=>builder===b && b.seq===seq;
      try {
        // Keep manual fields with their draft across reordering. A replacement URL
        // cannot inherit a removed row's overrides without an explicit decision.
        const prev=new Map();
        b.lines.forEach((line,i)=>{
          if (!prev.has(line)) prev.set(line,[]);
          prev.get(line).push(b.keys[i]);
        });
        const keys=lines.map(line=>prev.get(line)?.shift());
        const items=lines.map((url,i)=>({url,...b.edits.get(keys[i])}));
        let plan=lines.length?await rpc("plan",{...scope(),inventory:b.inventory,items}):{rows:[]};
        if (!current()) return;
        // Distinct rows can normalize to the same domain. Only carry an edit
        // across a spelling change when both sides are unambiguous.
        const next=plan.rows.map(({domain},i)=>{
          if (keys[i]?.domain===domain && keys[i]) return keys[i];
          const prior=[...b.edits.keys()].filter(k=>k.domain===domain);
          if (prior.length===1 && plan.rows.filter(r=>r.domain===domain).length===1) return prior[0];
          return {domain};
        });
        if (next.some((key,i)=>key!==keys[i] && b.edits.has(key))) {
          plan=await rpc("plan",{...scope(),inventory:plan.inventory,items:lines.map((url,i)=>({url,...b.edits.get(next[i])}))});
          if (!current()) return;
        }
        b.inventory=plan.inventory||b.inventory;
        b.orphan=[...b.edits.keys()].filter(k=>!next.includes(k));
        b.added=b.orphan.length?next.filter(k=>k.domain && (!b.keys.includes(k)||b.added.includes(k)) && !b.edits.has(k)):[];
        b.lines=lines;
        b.keys=next;
        const problems=plan.rows.filter(row=>row.errors.length).length;
        if (!problems && !b.orphan.length && plan.id) b.plan=plan;
        if (confirm) {
          confirm.disabled=!b.plan;
          confirm.textContent=lines.length>1?"创建 "+lines.length+" 站":"创建分站";
        }
        field("action-note").textContent=problems?problems+" 行需修改":state.writable?
          (b.plan?"独立空库 · 导入后再启用":""):plan.notice||"仅预览 · 全机占用未核实";
        drawPlan(b,plan.rows);
      } catch (error) {
        if (!current()) return;
        field("action-note").textContent="核对失败";
        field("preview").innerHTML=btn("retryPlan","重新核对");
        field("preview").inert=false;
        fail(error);
      }
    },delay);
  }
  function drawPlan(b,rows) {
    const area=field("preview"), active=document.activeElement, body=$(".body",dialog);
    const pos=body.scrollTop, left=area.scrollLeft, cursorLeft=active.scrollLeft;
    const restore=area.contains(active) && active.id, start=active.selectionStart, end=active.selectionEnd;
    const warning=b.orphan.length?`<div class="notice error"><span>未匹配的手改项　${b.orphan.map(k=>esc(k.domain)).join("、")}</span>
      ${b.orphan.length===1 && b.added.length===1?btn("adopt","沿用到 "+esc(b.added[0].domain),"text"):""}
      ${btn("discard","放弃这些修改","text")}</div>`:"";
    const cols=["站点地址","绑定域名","库名与账号","目录名"];
    area.innerHTML=warning+(rows.length?`<div class="ad-map ad-map-head">${cols.map(x=>"<span>"+x+"</span>").join("")}</div>`:"")+
      rows.map((r,i)=>{
        const remove=btn("removeLine",icon("close"),"muted",`data-id="${i}" aria-label="移除第 ${i+1} 行"`);
        if (!r.domain) return `<div class="ad-map invalid"><span class="bad">第 ${i+1} 行　${esc(r.fields.url)}</span>${remove}</div>`;
        const edits=b.edits.get(b.keys[i])||{};
        const cell=(key,col)=>{
          const v=edits[key]??r[key], issue=r.fields[key];
          const attrs=`id="ad-${key}-${i}" data-index="${i}" data-prop="${key}" aria-label="第 ${i+1} 行${cols[col]}" aria-invalid="${!!issue}"`;
          const control=key==="scheme"?`<div class="inline"><select ${attrs}>${["https","http"].map(p=>`<option ${p===v?"selected":""}>${p}</option>`).join("")}</select><b title="${esc(r.domain)}">${esc(r.domain)}</b></div>`:
            `<input ${attrs} value="${esc(Array.isArray(v)?v.join(","):v)}" autocomplete="off" spellcheck="false">`;
          return `<div>${control}${issue?`<small class="bad">${esc(issue)}</small>`:""}</div>`;
        };
        return `<div class="ad-map">${cell("scheme",0)}${cell("hosts",1)}${cell("db",2)}${cell("dir",3)}${remove}</div>`;
      }).join("");
    area.inert=false;
    if (restore) {
      const fresh=$("#"+restore,area);
      fresh?.focus({preventScroll:true});
      if (fresh && typeof start==="number") {
        fresh.setSelectionRange(start,end);
        fresh.scrollLeft=cursorLeft;
      }
    }
    body.scrollTop=pos;
    area.scrollLeft=left;
  }
  function editDraft(action,id) {
    const b=builder;
    if (action==="removeLine") {
      b.edits.delete(b.keys[id]);
      b.keys.splice(id,1);
      b.lines.splice(id,1);
      field("domains").value=b.lines.join("\n");
    } else if (action==="adopt" || action==="discard") {
      if (action==="adopt") b.edits.set(b.added[0],b.edits.get(b.orphan[0]));
      for (const k of b.orphan) b.edits.delete(k);
    }
    queuePlan(true,0);
  }
  const approval = plan => ({id:plan.id,hash:plan.hash,confirmed:true});
  async function submitPlan(plan) {
    if (!plan) return;
    const area=$(".body",dialog);
    area.inert=true;
    let results;
    try { results=await rpc("apply",approval(plan)); }
    finally { area.inert=false; }
    const failed=results.filter(r=>r.error);
    if (failed.length) {
      builder=null;
      modal("部分站点未建齐",manifest(["域名","状态"],results.map(r=>[esc(r.domain),esc(r.error||"已准备")])),
        "重试未完成项",()=>submitPlan(plan));
      await refresh();
      return;
    }
    close();
    const c=context();
    c.query="";c.filter="todo";c.open.clear();
    await refresh();
    expandSite(results[0].id,true);
    toast("已创建 "+results.length+" 站，等待导入");
  }
  async function repairPreview(site) {
    const plan=await rpc("plan",{...scope(),site}), r=plan.rows[0];
    modal("补建反代",manifest(["绑定域名","上游","Host"],[[esc(r.hosts.join("、")),esc(r.upstream),esc(r.proxy_host)]]),
      state.writable?"确认补建":"",async()=>{
        await rpc("apply",approval(plan));close();await refresh();toast("已补建反代");
      });
    if (!state.writable) field("action-note").textContent=plan.notice;
  }
  async function reviewActivation(ids) {
    const plan=await rpc("review_activation",{uid,ids});
    await refresh();
    if (ids.length>1 && !field("ready-batch")) field("row-"+ids[0])?.focus({preventScroll:true});
    const chosen=()=>$$(".ad-activate:checked",dialog).map(el=>Number(el.value));
    const sync=()=>{
      const ids=chosen(), confirm=$('[data-a="confirm"]',dialog);
      const blocked=plan.rows.some(r=>ids.includes(r.id) && !r.ready);
      confirm.disabled=blocked || !ids.length;
      confirm.textContent="启用 "+ids.length+" 站";
      field("action-note").textContent=blocked?"检查未通过，请取消勾选或返回处理":"";
    };
    const rows=plan.rows.map(r=>`<label class="ad-review"><input type="checkbox" class="ad-activate" checked value="${r.id}">
      <span><b>${esc(r.domain)}</b>　${esc(r.db)}<br><small>${esc(r.root)}</small>
      ${r.ready?`<br>${esc(r.target_url)}`:`<br>目标地址　${esc(r.target_url)}<br>库内地址　${esc(r.actual_url||"未读取")}`}</span>
      <span class="${r.ready?"good":"bad"}">${r.ready?"已核对":esc(r.progress||"检查未通过")}</span></label>`);
    modal("核对启用清单",rows.join("")+notice("将刷新 :"+plan.port+" 的路由，涉及 "+plan.neighbors+" 个在用站点。仅开放验站通过的反代。"),
      "启用",async()=>{
        const ids=chosen();
        let result;
        $$(".ad-activate",dialog).forEach(el=>el.disabled=true);
        $('[data-a="confirm"]',dialog).disabled=true;
        try { result=await rpc("activate",{...approval(plan),ids}); }
        catch (err) {
          modalAction=null;
          await refresh();
          throw err;
        }
        close();await refresh();
        if (result.failed.length) expandSite(result.failed[0],true);
        toast("已启用 "+result.enabled.length+" 站"+(result.failed.length?"，"+result.failed.length+" 站待处理":""));
      },{wide:true,disabled:true});
    $$(".ad-activate",dialog).forEach(el=>el.addEventListener("change",sync));
    sync();
  }

  async function pairData(op) {
    const code=value("code"),key=checked("consent") && state.restriction?.confirmed?value("temp"):undefined;
    field("code").value="";
    if (field("temp")) field("temp").value="";
    if (op==="pair") {
      const j=await rpc(op,{uid:draft.uid,ids:draft.ids,code,key,consent:checked("consent"),stopped:checked("stopped")});
      selectedJob=j.id;
      for (const sid of draft.ids) context().picks.delete(sid);
      draft=null;
    } else {
      await rpc(op,{job:job().id,code,key,consent:checked("consent")});
      close();
    }
    view="jobs";
    await refresh();
  }
  function confirmation(title, body, label, op, data, options={}) {
    modal(title,body,label,async()=>{
      const params={...data,confirmed:true,...(options.extra?.()||{})};
      const result=await rpc(op,params);
      close();
      if (["cancel","archive","cleanup","cleanup_batch"].includes(op)) selectedJob=null;
      await refresh();
      if (op==="recheck") cleanupView(data,result);
      else toast(options.message || "已完成并回读");
    },options);
  }
  function cleanupView(params,review) {
    const info = [
      ["源机",review.host],["源实例",review.instance],["站点",review.domain+" · websites #"+review.id],
      ["反代","项目 #"+review.proxy+" · remove_path=0"],["子库",review.db],
      ["本机账号",review.account+(review.shared?"（共享，保留）":"（独占，核销）")],["独立目录",review.root],
      ["未迁移的公开下载包",review.public_archives?.join("、")||"无"],
      ["排除文件",review.excluded.join("、")||"无"],["例外",review.exceptions.join("、")||"无"],
      ["近期访问与写入",review.traffic+" 次访问 · "+review.writes+" 次写入"],
      ["既有备份",({success:"成功",failure:"失败",uncovered:"未覆盖",unknown:"未知"}[review.backup.status]||"未知")+" · "+date(review.backup.time)],
      ["剩余步骤",review.pending.map(x=>stepText[x]).join(" → ")]];
    confirmation("再次确认清理源站",notice("清理不可逆。目标复验有效至 "+date(review.expires)+"。本次不额外创建离线备份。",true)
      +manifest(["范围","回读结果"],info.map(([key,val])=>[key,esc(val)]))
      +(review.backup.status!=="success"?check("backup","我已知悉备份未确认成功的风险"):""),
      "确认核销剩余资源","cleanup",{...params,token:review.token},{danger:true,validFor:review.expires-review.checked_at,extra:()=>({backup_ack:checked("backup")})});
  }
  function jobAction(action,id) {
    const j=job(), r=j?.rows.find(x=>x.id===id);
    const params={job:j?.id,hash:j?.hash,site:id};
    const name=esc(r?.mapping.domain);
    switch(action) {
      case "batch": return Promise.all(j.rows.filter(x=>x.cleanable)
        .map(x=>rpc("review",{job:j.id,site:x.id}))).then(items=>{
        const summary=manifest(["源站与登记","反代与库号","目录与例外","既有备份","剩余项目"],
          items.map(x=>[esc(x.domain)+" #"+x.id,"#"+x.proxy+" · "+esc(x.db)+"<br>"+esc(x.account)+(x.shared?"（共享保留）":"（独占）"),
            esc(x.root)+"<br>公开下载包 "+esc(x.public_archives?.join("、")||"无")+"<br>排除 "+esc(x.excluded.join("、")||"无")+"<br>例外 "+esc(x.exceptions.join("、")||"无"),
            esc(({success:"成功",failure:"失败",uncovered:"未覆盖"}[x.backup.status]||"未知"))+" "+date(x.backup.time),
            x.pending.map(step=>stepText[step]).join(" → ")]));
        const warn=items.some(x=>x.backup.status!=="success");
        confirmation("二次确认批量清源",notice("本批共 "+items.length+" 站。回读无残余访问与写入，先停反代再摘登记，本批合并刷新一次。清理不可逆。",true)
          +`<p>源机 ${esc(items[0].host)} · 实例 ${esc(items[0].instance)}</p>`+summary
          +(warn?check("backup","我已核对每站备份状态，知悉备份未确认成功的风险"):""),
          "确认核销本批剩余资源","cleanup_batch",{job:j.id},{wide:true,danger:true,
            validFor:Math.min(...items.map(x=>x.expires-x.checked_at)),extra:()=>({reviews:items.map(x=>({site:x.id,token:x.token,backup_ack:checked("backup")}))})});
      });
      case "reviewPlan":
      case "approve": {
        const dest=action==="approve", enabled=j.paired && !j.blocked && (dest?!j.approved:state.fixture_transfer&&j.approved&&!j.confirmed);
        return confirmation(dest?"核准接收清单":"迁移映射与影响",approvalPlan(j)+(!dest && !state.fixture_transfer && j.approved?notice("清单已核准，仅预检，保留两端数据。"):!enabled && !j.confirmed?notice("请先消除阻断项，并在目标端核准当前版本。"):""),
          enabled?(dest?"确认核准":"确认开始迁入"):"",dest?"approve":"start",params,{wide:true});
      }
      case "rename": {
        const db=$('[data-db="'+id+'"]').value.trim();
        return confirmation("变更目标库名",`<p>${name} · ${esc(r.mapping.db)} → ${esc(db)}</p>`+
          notice("仅变更目标库名。当前批次核准将作废，两端须重新确认。",true),"应用并复检","rename",{...params,db});
      }
      case "reauth": return modal("重新授权",`<p>请为原目标实例签发新的接收码，保持站点清单与原快照代次。</p>`+authorizationFields(),
        "验证接收码",()=>pairData("reauthorize"));
      case "resync": return rpc("resync_preview",params).then(p=>confirmation("完整重同步",
        notice("旧验收将失效。仅目标仍隔离且尚未接写时可替换。",true)+`<p>${name} · 完整库与文件 ${bytes(p.size)} · 排除 ${esc(p.excluded.join("、"))}</p>`+
        check("stopWrites","已停用源站写入口和定时写任务"),"确认重同步","resync",{...params,token:p.token},{extra:()=>({stopped:checked("stopWrites")})}));
      case "enable": return confirmation("开放目标接写",`<p>${name} · 请先确认源端已停写且无新增内容。</p>`+
        notice("将先在两端写入禁止覆盖锁，此后不能重做全量同步。请在外部完成 DNS 切换。",true),"确认并锁定","enable",params);
      case "recheck": return confirmation("切流后重新验站",`<p>${name} · 将生成一次性挑战并复验目标站、主站与邻站。</p>`+
        check("dns","我已在外部切换 DNS 并确认旧流量排空"),"发起新鲜复验","recheck",params,{extra:()=>({dns:checked("dns")})});
      case "cleanup": return rpc("review",params).then(data=>cleanupView(params,data));
      case "log": return rpc("log",params).then(log=>modal("迁移步骤 · "+r.mapping.domain,
        manifest(["时间","步骤","状态","证据摘要"],log.sort((a,b)=>a.ts-b.ts).map(e=>[t(e.ts),esc(stepText[e.step]||e.step),
          ({intent:"已记意图",verified:"回读通过",failed:"中断",blocked:"已阻断"}[e.phase]),esc(e.evidence.slice(0,14))]))));
      case "archive": return confirmation("保留源站并归档",`<p>${name} 将移入交接历史。两端资源和接写状态保持不变。</p>`,"确认归档",action,params);
      case "pause": return confirmation("暂停迁入","<p>后台将于下一个安全检查点暂停，已接收的分块保留。</p>","确认暂停",action,params);
      case "resume": return confirmation("继续迁入",approvalPlan(j),"从检查点继续",action,params,{wide:true});
      case "cancel": return confirmation("撤销本批预检","<p>解除当前配对并归档计划。不会更改两端站点。</p>","撤销本批",action,params);
      case "revoke": return confirmation("撤销配对","<p>当前授权将失效。已完成步骤保持不变，后续操作需重新授权。</p>","确认撤销",action,params);
    }
  }
  async function perform(action,id,trigger) {
    const c=context();
    switch(action) {
      case "sites": {
        const fromTasks=view==="jobs" || view==="receive";
        navigate(action);
        if (fromTasks && role) await refresh();
        return;
      }
      case "receive":
      case "jobs": return navigate(action);
      case "close": return close();
      case "confirm": return modalAction?.();
      case "filter": c.filter=id; c.open.clear(); c.scroll=0; return render();
      case "reset": c.filter="all"; c.open.clear(); c.query=""; c.scroll=0; return render();
      case "clear": c.picks.clear(); c.changed=[]; return render();
      case "expand": return expandSite(id);
      case "copy": {
        const b=trigger, text=b.previousElementSibling.textContent;
        try { await navigator.clipboard.writeText(text); toast("已复制"); }
        catch {
          const range=document.createRange();range.selectNodeContents(b.previousElementSibling);
          const selection=window.getSelection();selection.removeAllRanges();selection.addRange(range);
          toast("复制受限，请手动复制");
        }
        return;
      }
      case "recheckSite": {
        const site=instance().sites.find(s=>s.id===id);
        if (state.writable && site?.todo) await refresh("recheck_site",{uid,site:id});
        else await refresh();
        if (filtered().some(s=>s.id===id)) expandSite(id,true);
        return;
      }
      case "showjob":
        selectedJob=instance().sites.find(s=>s.id===id).job;
        laneState().open.add(id);
        laneState().tab=job().rows.find(r=>r.id===id).lane;
        return navigate("jobs");
      case "refresh": await refresh(); return toast("巡检已更新");
      case "reconfirm":
        for (const key of c.picks.keys()) {
          const row=instance().sites.find(s=>s.id===key);
          if (row?.eligible) c.picks.set(key,row); else c.picks.delete(key);
        }
        c.changed=[];
        return render();
      case "migrate":
        if (!c.picks.size || c.changed.length) return;
        draft=Object.freeze({uid,ids:Object.freeze([...c.picks.keys()])});
        return navigate("pair");
      case "pair": return pairData("pair");
      case "create": return createForm();
      case "repair": return repairPreview(id);
      case "removeLine":
      case "adopt":
      case "discard":
      case "retryPlan": return editDraft(action,id);
      case "readySite": return reviewActivation([id]);
      case "readyBatch": return reviewActivation(filtered().filter(activatable).map(s=>s.id));
      case "manual": return modal("补录实例",input("path","Go 项目目录或程序文件","","text",'placeholder="/www/wwwroot/anqicms"')+
        input("port","监听端口",8001,"number",'min="1" max="65535"'),"核验实例",async()=>{
          const config={path:value("path"),port:Number(value("port"))};
          await refresh("discover",config);
          if (state.instances.length) manual=config;
          close();
        });
      case "evidence": return modal("探测结果",state.evidence.map(x=>`<p>${esc(x)}</p>`).join(""));
      case "main": {
        const s=instance().sites.find(x=>x.id===1);
        return modal("主站详情",`<p>${esc(s.domain)} · ${esc(s.db)} · ${esc(s.root)}</p><p>${esc(s.issues.join("、")||"四端核对正常")}</p><p>主站不参与迁出。</p>`);
      }
      case "lane": remember(); laneState().tab=id; return render();
      case "card": {
        remember();
        const opened=laneState().open;
        opened.has(id)?opened.delete(id):opened.add(id);
        return render();
      }
      case "issue": {
        const data={uid:value("dest"),sites:Number(value("sites")),mb:Number(value("quota")),confirmed:true};
        return modal("确认接收范围",`<p>${esc(field("dest").selectedOptions[0].text)} · 最多 ${data.sites} 站 · ${data.mb} MB</p>`+
          notice("重新签发会使此实例尚未使用的接收码失效。"),"确认签发",async()=>{
          const result=await rpc("issue",data);
          modal("一次性接收码",`<p>请交给源端管理员。有效期 10 分钟，关闭后不再显示。</p><div class="secret" tabindex="0">${esc(result.code)}</div>`);
          await refresh();
        });
      }
      case "closewindow": return confirmation("关闭接收","<p>所有未使用的接收码将立即失效。</p>","确认关闭","revoke",{});
      case "history": {
        const items=state.jobs.flatMap(j=>j.rows.filter(r=>r.lane===-1).map(r=>[esc(r.mapping.domain),esc(r.mapping.db),phaseText[r.phase],esc(j.id.slice(0,10))]));
        return modal("交接历史",(items.length?manifest(["站点","数据库","结果","批次"],items):"<p>暂无已归档的交接。</p>")+
          '<div class="actions">'+btn("csv","导出 CSV","text")+btn("json","导出 JSON","text")+'</div>');
      }
      case "csv":
      case "json": {
        const data=await rpc("export",{format:action});
        const a=document.createElement("a");
        a.href=URL.createObjectURL(new Blob([data],{type:action==="csv"?"text/csv;charset=utf-8":"application/json"}));
        a.download="anqidock-audit."+action;
        a.click();
        setTimeout(()=>URL.revokeObjectURL(a.href),1000);
        return;
      }
      default: return jobAction(action,id);
    }
  }
  async function guarded(fn) {
    if (busy) return;
    busy=true;
    root.setAttribute("aria-busy","true");
    try { await fn(); }
    catch (error) {fail(error);}
    finally {busy=false;root.removeAttribute("aria-busy");}
  }
  root.addEventListener("click",e=>{
    if (e.target.closest(".check")) return;
    const el=e.target.closest("[data-a]");
    if (!el || el.disabled) return;
    const raw=el.dataset.id, id=raw!==undefined && /^\d+$/.test(raw)?Number(raw):raw;
    guarded(()=>perform(el.dataset.a,id,el));
  });
  root.addEventListener("input",e=>{
    const el=e.target;
    if (builder && el===field("domains")) return queuePlan(true);
    if (builder && el.dataset.prop) {
      const key=builder.keys[el.dataset.index], prop=el.dataset.prop;
      const edits=builder.edits.get(key)||{};
      edits[prop]=prop==="hosts"?el.value.split(/[,，]/).map(s=>s.trim()):el.value;
      builder.edits.set(key,edits);
      return queuePlan(false);
    }
    if (el===field("query")) {
      context().query=e.target.value;
      context().scroll=0;
      render();
    } else if (e.target===field("taskquery")) {
      laneState().query=e.target.value;
      laneState().scroll=[0,0,0];
      render();
    }
  });
  root.addEventListener("change",e=>{
    const el=e.target;
    if (el===field("consent")) {
      field("temp").disabled=!el.checked||!state.restriction.confirmed;
      if (!el.checked) field("temp").value="";
      return;
    }
    if (el===field("instance")) {remember();uid=el.value;render();return;}
    if (el===field("job")) {remember();selectedJob=el.value;render();return;}
    if (el===field("all") || el.matches(".pick")) {
      const picks=context().picks;
      for (const s of filtered()) {
        if (!s.eligible || (el!==field("all") && s.id!==Number(el.dataset.id))) continue;
        if (el.checked) picks.set(s.id,s); else picks.delete(s.id);
      }
      const rowId=el.dataset.id;
      remember();
      render();
      (rowId?$('.pick[data-id="'+rowId+'"]'):field("all"))?.focus({preventScroll:true});
    }
  });
  async function boot() {
    if (!role) {
      const session=await rpc("bootstrap");
      csrf=session.csrf;
      if (session.version) root.dataset.backendVersion=session.version;
    }
    await refresh();
    let running=false, returnTimer;
    const onReturn=()=>{
      clearTimeout(returnTimer);
      returnTimer=setTimeout(async()=>{
        const idle=()=>root.isConnected && !document.hidden && !busy && !dialog.open &&
          view==="sites" && !context().picks.size && !wrap.contains(document.activeElement?.closest("input,select"));
        if (!idle() || !instance()?.sites.some(s=>s.todo)) return;
        const tick=++version, current=uid;
        try {
          const next=await rpc(manual?"discover":"state",manual||{});
          if (!idle() || current!==uid || tick!==version) return;
          const sites=next.instances.find(i=>i.id===current)?.sites;
          if (sites) {
            const order=new Map(instance().sites.map((s,i)=>[s.id,i]));
            sites.sort((a,b)=>(order.get(a.id)??Infinity)-(order.get(b.id)??Infinity));
          }
          remember();stale=false;saveState(next);render();
        } catch {
          if (idle() && current===uid && tick===version) {remember();stale=true;render();}
        }
      },160);
    };
    document.addEventListener("visibilitychange",onReturn);
    window.addEventListener("focus",onReturn);
    const poll=setInterval(async()=>{
      if (!root.isConnected) {
        clearInterval(poll);clearTimeout(returnTimer);
        document.removeEventListener("visibilitychange",onReturn);
        window.removeEventListener("focus",onReturn);
        return;
      }
      if (busy||running||!role||dialog.open||view==="pair") return;
      running=true;
      const tick=version;
      try {
        const patch=await rpc("poll");
        if (busy||tick!==version||dialog.open||view==="pair") return;
        const changed=JSON.stringify([state.jobs,state.windows])!==JSON.stringify([patch.jobs,patch.windows]);
        if (!changed) return;
        if (view==="sites") {
          if (!wrap.contains(document.activeElement) && !context().picks.size) await refresh();
          return;
        }
        if (document.activeElement?.matches("#anqidock input:not([type=search])")) return;
        remember();
        Object.assign(state,patch);
        render();
      } catch {toast("状态回读失败，请检查连接");}
      finally {running=false;}
    },1500);
  }
  boot().catch(error=>{
    wrap.innerHTML=empty("无法加载站点",error.message,btn("retry","重试"));
    $('[data-a="retry"]').onclick=()=>guarded(boot);
  });
})();
