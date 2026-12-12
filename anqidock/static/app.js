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
  let manual = null, version = 0, expiryTimer;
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
    modalAction = onConfirm;
    dialog.className = options.wide?"wide":"";
    dialog.innerHTML = `<div class="between"><h2 id="ad-title">${esc(title)}</h2>${btn("close",icon("close"),"inline",'aria-label="关闭"')}</div>
      <div class="body stack">${body}<div hidden class="notice error" role="alert"></div></div>
      <div class="actions">${btn("close",label?"取消":"关闭")}${label?btn("confirm",esc(label),"btn "+(options.danger?"danger":"primary"),disabled(options.disabled)):""}</div>`;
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
    dialog.close();
    dialog.replaceChildren();
    modalAction=null;
  }
  dialog.addEventListener("cancel", e=>{e.preventDefault();close();});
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
    const next=await rpc(op==="state" && manual?"discover":op,op==="state" && manual?manual:params);
    if (tick!==version) return;
    remember();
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
    return `<header class="top"><div class="brand">${icon("logo")}AnqiCMS</div><nav aria-label="插件页面">
      ${pages.map(([id,glyph,text])=>btn(id,icon(glyph)+text,"",id===(view==="pair"?"jobs":view)?'aria-current="page"':"")).join("")}
      </nav>${summary?`<div class="summary">${summary}</div>`:""}</header>`;
  }
  function bottom() {
    return `<footer class="bottom between"><div class="inline">${role?`离线演练 · ${receiver?"目标端":"源端"} <a href="${receiver?"/":"/target"}" target="_blank" rel="noopener">打开${receiver?"源":"目标"}端 ${icon("out")}</a>`:
      `${icon("lock")} 只读巡检 · 实机写入待验证`}</div>
      <div class="inline">${btn("history","交接历史","text")} ${btn("json","导出 JSON","text")} ${btn("csv","导出 CSV","text")}</div></footer>`;
  }
  function search(id, text, placeholder) {
    return `<label class="search">${icon("search")}<input type="search" aria-label="${placeholder}" id="ad-${id}" placeholder="${placeholder}" value="${esc(text)}" autocomplete="off"></label>`;
  }
  function empty(title, text, action="") {
    return `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p>${action?`<div class="actions">${action}</div>`:""}</div>`;
  }
  function local() {
    const inst=instance(), c=context();
    if (!inst) return empty("尚未确认 AnqiCMS 实例","请核对项目目录、config.json、Go 监听端口与主库权限。",
      btn("refresh","重新探测")+btn("manual","手工补录","btn primary")) + state.evidence.map(x=>notice(x,true)).join("");
    const all=inst.sites.filter(s=>s.id!==1), primary=inst.sites.find(s=>s.id===1);
    const filters=[["all","全部",""],["bad","异常","warn"],["pending","待切流","clock"]];
    const shown=filtered();
    let count=shown.filter(s=>c.picks.has(s.id)).length;
    const protectedRows=shown.filter(s=>s.protected);
    const normal=shown.filter(s=>!s.protected && !s.bad), problems=shown.filter(s=>!s.protected && s.bad);
    return `<div class="toolbar"><div class="filters">
      ${filters.map(([id,label,glyph])=>btn("filter",(glyph?icon(glyph):"")+label+` <b>${id==="all"?all.length:all.filter(s=>s[id]).length}</b>`,"pill",`aria-pressed="${id===c.filter}" data-id="${id}"`)).join("")}
      </div><div class="tools">${c.query?`<small>命中 ${shown.length} 站</small>`:""}${search("query",c.query,"搜索域名或数据库")}
      ${btn("refresh",icon("refresh")+"重新巡检")}${btn("create",icon("plus")+"新建分站","btn primary")}</div></div>
      ${c.changed.length?`<div class="notice error between"><span>${esc(c.changed.join("；"))}</span>${btn("reconfirm","重新确认选择","text")}</div>`:""}
      <div class="listing"><div class="grid heading">
        <label class="check"><input type="checkbox" id="ad-all" aria-label="全选当前可操作分站"></label>
        <span>站点域名</span><span class="db">分站库</span><span class="bars"><span>登记</span><span>库</span><span>反代</span><span>目录</span></span>
        <span>巡检状态</span><time>最近巡检</time><span class="operate">操作</span></div>
        <div class="scroller" tabindex="0" aria-label="分站列表">
        ${shown.length?problems.map(siteRow).join(""):empty("没有匹配的分站","可调整搜索条件或切换速筛。",btn("reset","显示全部"))}
        ${protectedRows.length?`<div class="group">受保护或归属待核对 · ${protectedRows.length} 站</div>${protectedRows.map(siteRow).join("")}`:""}
        ${protectedRows.length && normal.length?`<div class="group">其他分站 · ${normal.length} 站</div>`:""}${normal.map(siteRow).join("")}</div></div>
      <div class="foot"><span id="ad-range"></span>
      ${c.picks.size?`<div class="dock"><b>已选 ${c.picks.size} 站</b>${c.picks.size-count?`<span>筛选外 ${c.picks.size-count} 站</span>`:""}
        ${btn("clear","取消选择","clear")}${btn("migrate","迁出所选 "+icon("out"),"go",disabled(c.changed.length || receiver))}</div>`:""}
      <div class="inline">${state.evidence?.length?btn("evidence","探测证据","text"):""}${primary?btn("main","主站详情","text"):""}${icon("pin")}异常置顶</div></div>`;
  }
  function siteRow(s) {
    const ctx=context(), selected=ctx.picks.has(s.id), expanded=ctx.open.has(s.id);
    const unknown=s.checks.includes("unknown");
    const status=unknown?"核对失败":s.bad?s.issues[0]||"异常":s.pending?"待切流":s.job?"迁移任务":s.protected?"受保护":"正常";
    const backup=({ok:"成功",success:"成功",failed:"失败",failure:"失败",uncovered:"未覆盖"}[s.backup?.status]||"未知");
    const tone=unknown?"unknown":s.bad?"bad":s.job?"blue":"good";
    const action=s.job?"查看任务":s.bad && !s.protected?"预览修复":"详情";
    const repair=!s.protected && !s.proxy_id && s.checks.join()==="ok,ok,bad,ok";
    const labels=["登记","库","反代","目录"];
    const checks=s.checks.map((x,i)=>labels[i]+({ok:"正常",bad:"异常",unknown:"未知"}[x]||"未知")).join(" · ");
    return `<div class="grid data ${s.bad?"problem":""} ${selected?"selected":""} ${expanded?"expanded":""}" data-a="expand" data-id="${s.id}">
      <label class="check"><input class="pick" type="checkbox" data-id="${s.id}" aria-label="选择 ${esc(s.domain)}" ${selected?"checked":""} ${disabled(!s.eligible)}></label>
      <strong class="domain trunc" title="${esc(s.domain)}">${esc(s.domain||"未确认域名")}</strong><span class="db trunc" title="${esc(s.db)}">${esc(s.db)}</span>
      <span class="bars" role="img" aria-label="${checks}" title="${checks}">${s.checks.map(x=>`<i class="${esc(x)}"></i>`).join("")}</span>
      <span class="status ${tone}" title="${esc(status)}">${icon(unknown?"lock":s.bad?"warn":s.job?"clock":"ok")}<span class="trunc">${esc(status)}</span></span>
      <time>${t(state.inspected)}</time>${btn(s.job?"showjob":"expand",`<span>${action}</span>`+icon("right"),"operate "+(s.job||s.bad?tone:""),`aria-expanded="${expanded}" aria-label="${action} ${esc(s.domain)}" data-id="${s.id}"`)}</div>
      ${expanded?`<div class="inset between"><div><b>${checks}</b>
      <p>${esc(s.db)} · ${esc(s.root)} · 模板 ${esc(s.template||"未知")} · ${t(state.inspected)}</p>
      <p>登记 #${s.id} · 绑定 ${esc(s.hosts.join("、")||"未知")} · 反代 ${s.proxy_id?"#"+s.proxy_id:"未确认"}</p>
      <p>反代 Host ${esc(s.proxy_host||"未知")} · 规范域名 ${esc(s.domain||"未确认")} · 既有备份 ${backup}${s.shared_db_user?" · 共享账号，禁止连删":""}</p>
      ${s.protected?`<p>${esc(s.protect_reasons?.join(" · ")||"请人工核对风险项，已禁止迁出和修复")}</p>`:""}
      ${s.excluded_entries?.length?`<p>根目录排除项 ${esc(s.excluded_entries.join("、"))}</p>`:""}
      ${s.issues.length?`<p class="bad">${esc(s.issues.join(" · "))}</p>`:""}
      ${repair?`<p>补建原生反代指向当前实例 :${instance().port}，固定 Host 为 ${esc(s.domain)}。</p>`:
        s.bad?'<p>请在面板中核对现有规则和归属，插件不会覆盖自定义配置。</p>':""}</div>
      ${repair?btn("repair","核对并补建反代","btn",`data-id="${s.id}"`):""}</div>`:""}`;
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
    return `<div class="toolbar"><h1>迁出所选 <span class="count">${draft.ids.length} 站</span></h1>${btn("sites",icon("back")+"返回选站")}</div>
      <section class="box stack"><h2>核对迁出范围</h2>
      ${manifest(["站点域名","源分站库","源站目录","绑定域名"],sites.map(s=>[esc(s.domain),esc(s.db),esc(s.root),esc(s.hosts.join("、"))]))}
      <p>已固定选中时的站点 ID。预检期间新增的站点不会自动加入。</p></section>
      <section class="box stack"><h2>验证接收码</h2><p>在目标面板打开「接收迁移」并生成限时代码。配对后仅提交预检清单。</p>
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
    else if (!j.confirmed) control=btn("reviewPlan",j.approved?"确认启动":"核对计划","btn "+(j.approved?"primary":""));
    else if (running) control=j.working?btn("pause",j.paused?"正在暂停":"暂停","btn",disabled(j.paused)):btn("resume","继续迁入","btn primary");
    else control=btn("reviewPlan","查看映射");
    if (!receiver && j.rows.filter(r=>r.cleanable).length>1) control+=btn("batch","核对批量清源");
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
    if (r.phase==="RESYNCING" && !receiver) extra+=btn("resync","继续完整同步","btn",attrs);
    if (r.lane===2) {
      extra=`<p class="good">${icon("ok")} 回环验站 ${t(r.accepted)} · 目标 #${r.new_id} · 反代 #${r.proxy_id}</p>
        <p>快照 ${date(r.snapshot_at)} · ${r.written?"目标已接写，禁止覆盖":r.locked?"接写状态待核对":"源站在线，目标隔离"}</p>
        ${r.rechecked?`<p>最近复验 ${t(r.rechecked)} · ${r.cleanable?"回执有效":"需重新复验"}</p>`:""}`;
      if (!receiver) {
        const can=j.paired && j.confirmed;
        extra+=`<div class="actions">${r.phase==="ENABLING"?btn("enable","继续交接","btn",attrs):r.phase==="PENDING_CUTOVER"?
          btn("resync","完整重同步","text",attrs+" "+disabled(!can||r.locked))+btn("enable","开放接写","btn",attrs+" "+disabled(!can||!r.accepted)):
          btn("recheck",icon("refresh")+" 切流后复验","text",attrs+" "+disabled(!can||!r.written))}
          ${btn("cleanup","清理源站","btn",attrs+" "+disabled(!can||!r.cleanable))}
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
    modal("新建空白分站",`<p>每行一个域名或网址。根域默认双绑，子域只绑定自身。每站使用独立本机账号，不初始化演示数据。</p>
      <textarea id="ad-domains" rows="6" aria-label="域名清单" placeholder="example.com.cn&#10;shop.example.com.cn" autocomplete="off"></textarea>
      ${state.writable?"":notice(state.notice,true)}`,"预检并预览",async()=>{
      const items=value("domains").split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
      await createPreview({uid,items});
    });
  }
  async function createPreview(data) {
    const plan=await rpc("plan",{...manual,...data});
    const repair=!!data.site;
    const diff=repair?`<p>仅创建反代并核验 ${esc(plan.rows[0].domain)} 的规范 Host 与实例端口。已有库、登记和目录保持不变。</p>`+
      manifest(["绑定域名","发送 Host","上游"],plan.rows.map(r=>[esc(r.hosts.join("、")),esc(r.proxy_host),esc(r.upstream)])):
      manifest(["规范域名","协议","绑定域名","库名与账号","目录名","冲突"],plan.rows.map((r,i)=>[
        esc(r.domain),`<select id="ad-s${i}" aria-label="协议"><option ${r.scheme==="https"?"selected":""}>https</option><option ${r.scheme==="http"?"selected":""}>http</option></select>`,
        input("h"+i,"",r.hosts.join(",")),input("b"+i,"",r.db),input("d"+i,"",r.dir),r.errors.length?`<span class="bad">${esc(r.errors.join("、"))}</span>`:"通过"]));
    const replan=()=>createPreview({uid,items:plan.rows.map((r,i)=>({url:r.domain,scheme:value("s"+i),hosts:value("h"+i).split(/[,，\s]+/),db:value("b"+i),dir:value("d"+i)}))});
    modal(repair?"反代修复差异":"核对建站清单",diff+
      (repair?"":`<p>目录位于 /www/wwwroot 下。绑定域名用逗号分隔。变更后请重新预检。</p>${btn("replan","重新预检")}`)+
      (plan.notice?notice(plan.notice,true):""),state.writable?(repair?"确认补建":"确认新建"):"",
      async()=>{
        const results=await rpc("apply",{id:plan.id,hash:plan.hash,confirmed:true});
        close();
        await refresh();
        if (repair) toast("已补建反代并通过验站");
        else modal("空白站已创建",notice("初始管理员密码只显示一次，请立即妥善保管。",true)+
          manifest(["站点","管理员","初始密码"],results.map(r=>[esc(r.domain),esc(r.admin),esc(r.initial)])));
      },{wide:!repair,disabled:plan.rows.some(r=>r.errors.length)});
    if (!repair) {
      $('[data-a="replan"]',dialog).onclick = () => guarded(replan);
      for (const el of $$("input,select",dialog)) el.addEventListener("input",()=>{
        const submit=$('[data-a="confirm"]',dialog);
        if (submit) submit.disabled=true;
      });
    }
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
        const dest=action==="approve", enabled=j.paired && !j.blocked && (dest?!j.approved:j.approved&&!j.confirmed);
        return confirmation(dest?"核准接收清单":"迁移映射与影响",approvalPlan(j)+(!enabled && !j.confirmed?notice("请先消除阻断项，并在目标端核准当前版本。"):""),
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
  async function perform(action,id) {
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
      case "filter": c.filter=id; c.scroll=0; return render();
      case "reset": c.filter="all"; c.query=""; c.scroll=0; return render();
      case "clear": c.picks.clear(); c.changed=[]; return render();
      case "expand": c.open.has(id)?c.open.delete(id):c.open.add(id); remember(); return render();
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
      case "repair": return createPreview({uid,site:id});
      case "manual": return modal("补录并核验实例",input("path","Go 项目目录或程序文件","","text",'placeholder="/www/wwwroot/anqicms"')+
        input("port","监听端口",8001,"number",'min="1" max="65535"'),"只读核验",async()=>{
          const config={path:value("path"),port:Number(value("port"))};
          await refresh("discover",config);
          if (state.instances.length) manual=config;
          close();
        });
      case "evidence": return modal("只读探测证据",state.evidence.map(x=>`<p>${esc(x)}</p>`).join(""));
      case "main": {
        const s=instance().sites.find(x=>x.id===1);
        return modal("默认主站 · 受保护",`<p>${esc(s.domain)} · ${esc(s.db)} · ${esc(s.root)}</p><p>${esc(s.issues.join("、")||"四端核对正常")}</p><p>默认主站不能迁出或删除。</p>`);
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
        return modal("交接历史",items.length?manifest(["域名","目标库","结算","批次"],items):"<p>暂无已清源或保留归档的分站。</p>");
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
    if (!el || el.disabled || el.dataset.a==="replan") return;
    const raw=el.dataset.id, id=raw!==undefined && /^\d+$/.test(raw)?Number(raw):raw;
    guarded(()=>perform(el.dataset.a,id));
  });
  root.addEventListener("input",e=>{
    if (e.target===field("query")) {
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
    let running=false;
    const poll=setInterval(async()=>{
      if (!root.isConnected) {clearInterval(poll);return;}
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
