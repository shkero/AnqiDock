(() => {
  "use strict";
  const root = document.getElementById("anqidock");
  if (!root || root.dataset.ready) return;
  root.dataset.ready = "1";
  const role = root.dataset.role;
  if (!role) root.closest(".layui-layer-page")?.classList.add("anqidock-panel");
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
  const notice = (text, warn=false) => `<div class="notice ${warn?"error":""}">${icon(warn?"warn":"lock")}<span>${esc(text)}</span></div>`;
  const input = (id, label, value="", type="text", extra="") =>
    `<label class="field">${esc(label)}<input id="ad-${id}" type="${type}" value="${esc(value)}" autocomplete="off" ${extra}></label>`;
  const field = id => $("#ad-"+id);
  const value = id => field(id)?.value.trim() || "";
  const stepText = {prepare:"准备分站资源", repair:"补建反代", activate:"验站启用"};

  async function rpc(op, data={}) {
    let response;
    if (role) {
      response = await fetch("/rpc/"+role, {
        method:"POST",
        headers:{"Content-Type":"application/json","X-AnqiDock":csrf},
        body:JSON.stringify({op,data}),
        cache:"no-store",
      });
    } else {
      const headers = {"X-AnqiDock":"1","X-Requested-With":"XMLHttpRequest"};
      if (csrf) headers["X-AnqiDock-CSRF"] = csrf;
      const token = window.jQuery?.ajaxSettings?.headers?.["x-http-token"]
        || window.vite_public_request_token || window.bt?.request_token;
      if (typeof token === "string" && token) headers["x-http-token"] = token;
      response = await fetch("/plugin?action=a&s=manage&name=anqidock", {
        method:"POST",
        headers,
        body:new URLSearchParams({op,payload:JSON.stringify(data)}),
        credentials:"same-origin",
        cache:"no-store",
      });
    }
    if (!role && response.status >= 500) throw new Error("插件服务出错（HTTP "+response.status+"），请检查面板日志和 Python 版本");
    if (!response.ok) throw new Error("请求失败，请核对面板会话与入口权限");
    let result;
    try { result = await response.json(); } catch { throw new Error("管理接口未返回 JSON，请检查插件路由"); }
    if (!role && result?.status === false && typeof result.msg === "string" && result.msg.includes("权限认证失败")) {
      throw new Error("宝塔权限认证失败，请刷新面板后重新打开插件");
    }
    if (!result?.ok) throw new Error(result?.message || "请求被拒绝");
    return result.data;
  }

  $(".aq-load").remove();
  root.insertAdjacentHTML("beforeend", '<div class="wrap"></div><dialog aria-labelledby="ad-title"></dialog><div hidden class="toast" role="status"></div>');
  const wrap = $(".wrap"), dialog = $("dialog");
  const contexts = new Map();
  let state, uid, timer, busy=false, modalAction, manual=null, version=0, stale=false, builder=null, returnFocus;

  const scope = () => ({...manual, uid});
  const instance = () => state?.instances.find(x => x.id === uid);
  function context() {
    if (!contexts.has(uid)) contexts.set(uid, {filter:"all", query:"", open:new Set(), scroll:0});
    return contexts.get(uid);
  }
  const filtered = () => (instance()?.sites || []).filter(s => {
    const {filter, query} = context();
    return s.id !== 1 && (filter === "all" || s[filter]) && (s.domain + " " + s.db).toLowerCase().includes(query.trim().toLowerCase());
  });
  function remember() {
    if ($(".scroller")) context().scroll = $(".scroller").scrollTop;
  }
  function toast(text) {
    const el = $(".toast");
    el.hidden = false;
    el.textContent = text;
    clearTimeout(timer);
    timer = setTimeout(() => el.hidden = true, 4100);
  }
  function modal(title, body, label="", onConfirm=null, options={}) {
    $(".toast").hidden = true;
    modalAction = onConfirm;
    if (!dialog.open) returnFocus = document.activeElement;
    dialog.className = options.wide ? "wide" : "";
    dialog.innerHTML = `<div class="between"><h2 id="ad-title">${esc(title)}</h2>${btn("close",icon("close"),"inline",'aria-label="关闭"')}</div>
      <div class="body stack">${body}<div hidden class="notice error" role="alert"></div></div>
      <div class="actions ad-dialog-actions"><span class="muted" id="ad-action-note"></span>${btn("close",label?"取消":"关闭")}${label?btn("confirm",esc(label),"btn primary",disabled(options.disabled)):""}</div>`;
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
  }
  function close() {
    if (builder) { clearTimeout(builder.timer); builder = null; }
    dialog.close();
    if (returnFocus?.isConnected) returnFocus.focus({preventScroll:true});
    dialog.replaceChildren();
    modalAction = null;
  }
  dialog.addEventListener("cancel", e => { e.preventDefault(); if (!busy) close(); });
  function fail(err) {
    const message = err instanceof Error ? err.message : "操作未完成";
    if (dialog.open) {
      const area = $('[role="alert"]', dialog);
      area.textContent = message;
      area.hidden = false;
      area.scrollIntoView({block:"nearest"});
    } else toast(message);
  }
  async function refresh(op="state", params={}) {
    const tick = ++version;
    let next;
    try {
      next = await rpc(op === "state" && manual ? "discover" : op, op === "state" && manual ? manual : params);
    } catch (err) {
      if (state && tick === version) { stale = true; remember(); render(); }
      throw err;
    }
    if (tick !== version) return;
    remember();
    stale = false;
    state = next;
    uid = instance()?.id || state.instances[0]?.id;
    render();
  }

  function header() {
    const inst = instance();
    let summary = "";
    if (inst) {
      const count = inst.sites.filter(s => s.id !== 1).length;
      const choices = state.instances.map(i => `<option value="${esc(i.id)}" ${i.id===uid?"selected":""}>${esc(i.name)} (:${i.port})</option>`).join("");
      summary = `${state.instances.length>1?`<select aria-label="切换实例" id="ad-instance">${choices}</select>`:`<span><b>${esc(inst.name)}</b> (:${inst.port})</span>`}
        <i class="dot ${inst.running?"":"off"}"></i>${inst.running?"运行中":"未就绪"}<span>·</span>${count} 站`;
    }
    return `<header class="top"><div class="brand">${icon("logo")}AnqiDock</div>${summary?`<div class="summary">${summary}</div>`:""}</header>`;
  }
  const bottom = () => role ? `<footer class="bottom between"><span>本机离线演练</span><span>分站数据库只读核验</span></footer>` : "";
  const search = (id, text, placeholder) =>
    `<label class="search">${icon("search")}<input type="search" aria-label="${placeholder}" id="ad-${id}" placeholder="${placeholder}" value="${esc(text)}" autocomplete="off"></label>`;
  const empty = (title, text, action="") =>
    `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p>${action?`<div class="actions">${action}</div>`:""}</div>`;
  const activatable = s => s.stage === "ready" && !s.unknown && !s.bad;

  function local() {
    const inst = instance(), c = context();
    if (!inst) return empty("未找到可核实的实例", "请核对项目目录、监听端口和主库权限。",
      btn("refresh","重新探测") + btn("manual","补录实例","btn primary")) + (state.evidence || []).map(x => notice(x, true)).join("");
    const all = inst.sites.filter(s => s.id !== 1), primary = inst.sites.find(s => s.id === 1);
    const filters = [["all","全部"],["bad","异常"],["unknown","未知"],["todo","待办"]];
    const shown = filtered(), ready = shown.filter(activatable).length;
    const pills = filters.map(([id,label]) => {
      const n = id === "all" ? all.length : all.filter(s => s[id]).length;
      return n || id === "all" || id === c.filter ? btn("filter", label + ` <b>${n}</b>`, "pill " + (id === "bad" ? "danger-count" : ""), `aria-pressed="${id===c.filter}" data-id="${id}"`) : "";
    }).join("");
    const createLabel = state.writable ? "新建分站" : "预览建站";
    return `<div class="toolbar"><div class="filters">${pills}</div>
      <div class="tools">${c.query?`<small>匹配 ${shown.length} 站</small>`:""}${search("query",c.query,"域名或数据库")}
      ${state.writable && ready>1 ? btn("readyBatch","批量启用 "+ready,"btn blue",'id="ad-ready-batch" '+disabled(stale||!inst.running)) : ""}
      ${btn("refresh",icon("refresh")+"巡检")}${btn("create",icon("plus")+createLabel,"btn primary",disabled(stale||!inst.running))}</div></div>
      ${stale ? notice("巡检失败，仍显示 "+t(state.inspected)+" 的结果。请重新巡检。",true) : ""}
      ${inst.db_status==="unknown" ? notice("无法核对主库登记，请检查数据库连接和权限。",true) : ""}
      <div class="listing"><div class="grid heading">
        <span>站点域名</span><span class="db">数据库</span><span class="path">网站目录</span><span>状态</span><span class="operate">操作</span></div>
        <div class="scroller" tabindex="0" aria-label="分站列表">
        ${shown.length ? shown.map(siteRow).join("") : empty(inst.db_status==="unknown"?"登记待核实":!all.length?"暂无分站":c.filter==="todo"&&!c.query?"当前没有待办":"没有匹配的站点","",all.length?btn("reset","显示全部"):"")}</div></div>
      <div class="foot"><span><span id="ad-range"></span>　·　${t(state.inspected)} 巡检</span>
      <div class="inline">${state.evidence?.length?btn("evidence","查看探测结果","text"):""}${primary?btn("main","主站详情","text"):""}${btn("history","操作记录","text")}</div></div>`;
  }

  function fault(s) {
    const [reg, db, proxy, dir] = s.checks;
    if (reg === "bad") return "登记异常";
    if (db === "bad") return "数据库异常";
    if (proxy === "bad") {
      if (s.upstream_port && s.upstream_port !== instance().port) return "反代端口错误";
      if ((s.issues || []).includes("Host 不符")) return "Host 不符";
      if (!s.proxy_id && !s.protected) return "缺少反代";
      return "反代异常";
    }
    if (dir === "bad") return "目录异常";
    return "异常";
  }

  function siteRow(s) {
    const ctx = context(), expanded = ctx.open.has(s.id);
    const unknown = s.unknown ?? s.checks.includes("unknown"), issues = s.issues || [];
    const domain = s.domain || "未确认域名", labels = ["登记","数据库","反代","目录"];
    const stages = {waiting:"待导入", mismatch:"地址不符", ready:"待启用", failed:"验站未通过", incomplete:"待核对"};
    const status = s.bad ? fault(s) : unknown ? "未知" : (stages[s.stage] || "正常");
    const tone = s.bad || ["mismatch","failed"].includes(s.stage) ? "bad" : unknown ? "unknown" : s.stage ? "blue" : "good";
    const repair = !s.protected && !s.proxy_id && s.checks.join() === "ok,ok,bad,ok";
    const reasons = s.protect_reasons || [];
    const next = state.writable && activatable(s) ? "readySite" : "expand";
    const action = next === "readySite" ? "检查并启用" : s.bad ? "查看问题" : unknown ? "查看原因" :
      ({waiting:"查看目录", mismatch:"核对地址", failed:"查看问题"}[s.stage] || "详情");
    const more = s.checks.filter(x => x === "bad").length - 1;
    let html = `<div class="grid data ${s.bad?"problem":""} ${expanded?"expanded":""}" data-a="expand" data-id="${s.id}">
      ${btn("expand",esc(domain),"domain trunc",`id="ad-row-${s.id}" data-id="${s.id}" aria-expanded="${expanded}" title="${esc(domain)}"`)}
      <span class="db trunc" title="${esc(s.db)}">${esc(s.db)}</span><span class="path trunc" title="${esc(s.root)}">${esc(s.root)}</span>
      <span class="status ${tone}">${icon(tone==="bad"?"warn":tone==="good"?"tick":"clock")}<span class="trunc">${status}</span>${more>0?"+"+more:""}</span>
      ${btn(next,action+(next==="expand"?icon("right"):""),"operate "+(action==="详情"?"muted":"blue"),
        `id="ad-action-${s.id}" aria-expanded="${expanded}" aria-label="${action} ${esc(domain)}" data-id="${s.id}" ${disabled(next==="readySite"&&(stale||!instance().running))}`)}</div>`;
    if (!expanded) return html;
    const copy = (label, key) => `<div class="inline ad-kv"><small>${label}</small><span>${esc(s[key])}</span>${btn("copy",icon("copy"),"muted",`title="复制${label}" aria-label="复制${label}" data-id="${s.id}" data-key="${key}"`)}</div>`;
    const checks = s.checks.map((x, i) => labels[i] + " " + ({ok:"正常",bad:"异常",unknown:"未知"}[x] || "未知")).join("　");
    const backup = ({ok:"成功",success:"成功",failed:"失败",failure:"失败",uncovered:"未覆盖"}[s.backup?.status] || "未知");
    const tips = [...new Set([...issues, ...reasons])].filter(x => x !== s.progress);
    html += `<div class="inset stack" data-detail="${s.id}">
      ${s.stage==="mismatch"?`<div class="notice error ad-diff"><div>目标地址　${esc(s.target_url)}</div><div>库内地址　${esc(s.actual_url||"无效地址")}</div><div>${esc(s.progress)}</div></div>`:s.progress?`<p class="${tone}">${esc(s.progress)}</p>`:""}
      ${tips.length?`<div class="${s.bad?"bad":"muted"}">${tips.map(esc).join("<br>")}</div>`:""}
      <div class="ad-pair">${copy("网站目录","root")}${copy("数据库","db")}
      <div><small>绑定域名</small> ${esc((s.hosts||[]).join("、")||"未知")}</div><div><small>反代 Host</small> ${esc(s.proxy_host||"未确认")}</div></div>
      ${!s.todo?`<small>登记 #${s.id}　·　反代 ${s.proxy_id?"#"+s.proxy_id:"未确认"}${s.upstream_port?"　·　上游 :"+s.upstream_port:""}　·　模板 ${esc(s.template||"未知")}　·　备份${backup}${s.shared_db_user?" · 共享账号":""}</small>`:""}
      <div class="between"><small>${s.todo?(s.stage==="incomplete"?"资源状态待核实":"反代停用 · 待验站后入表"):checks}</small>
      <div class="actions">${repair?btn("repair",state.writable?"补建反代":"预览补建","btn",`data-id="${s.id}" ${disabled(stale)}`):""}
      ${btn("recheckSite","重新检查","btn",`data-id="${s.id}"`)}</div></div></div>`;
    return html;
  }

  function expandSite(id, force=false) {
    const c = context(), closing = c.open.has(id) && !force;
    remember();
    if (!c.open.size || c.adjusted == null || Math.abs(c.scroll - c.adjusted) > 2) c.anchor = c.scroll;
    c.open.clear();
    if (closing) c.scroll = c.anchor; else c.open.add(id);
    c.adjusted = null;
    render();
    field("row-"+id)?.focus({preventScroll:true});
    const detail = $('[data-detail="'+id+'"]'), list = $(".scroller");
    if (!detail || !list) return;
    const box = list.getBoundingClientRect(), top = detail.previousElementSibling.getBoundingClientRect().top;
    list.scrollTop += Math.min(top - box.top, Math.max(0, detail.getBoundingClientRect().bottom - box.bottom));
    c.adjusted = c.scroll = list.scrollTop;
  }

  function updateRange() {
    const list = $(".scroller");
    if (!list) return;
    const rect = list.getBoundingClientRect();
    const rows = $$(".grid.data", list);
    const visible = rows.map((el, i) => [el.getBoundingClientRect(), i + 1]).filter(([r]) => r.top >= rect.top - .5 && r.bottom <= rect.bottom + .5);
    field("range").textContent = (visible.length ? visible[0][1] + "–" + visible.at(-1)[1] + " / " : "") + rows.length + " 站";
    context().scroll = list.scrollTop;
  }

  const manifest = (heads, rows) => `<div class="manifest"><table><thead><tr>${heads.map(x=>`<th>${x}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(cells=>`<tr>${cells.map(cell=>`<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;

  function render() {
    const focus = document.activeElement;
    const restore = focus && wrap.contains(focus) && focus.id;
    const pos = restore && focus.selectionStart;
    wrap.innerHTML = header() + "<main>" + local() + "</main>" + bottom();
    const scroller = $(".scroller");
    if (scroller) {
      scroller.scrollTop = context().scroll;
      scroller.addEventListener("scroll", updateRange, {passive:true});
      updateRange();
    }
    if (restore && $("#"+restore)) {
      const fresh = $("#"+restore);
      fresh.focus({preventScroll:true});
      if (typeof pos === "number") fresh.setSelectionRange(pos, pos);
    }
  }

  function createForm() {
    builder = {seq:0, edits:new Map(), plan:null, keys:[], lines:[], orphan:[], added:[]};
    modal(state.writable ? "新建分站" : "预览建站", `
      <textarea id="ad-domains" rows="3" autofocus aria-label="域名清单" placeholder="每行一个域名，可批量粘贴" autocomplete="off" spellcheck="false"></textarea>
      <div id="ad-preview"></div>
      <small class="ad-plan-meta">目录 /www/wwwroot/　·　反代 127.0.0.1:${instance().port}（停用）</small>`,
      state.writable ? "创建分站" : "", () => submitPlan(builder.plan), {wide:true, disabled:true});
    if (!state.writable) field("action-note").textContent = "仅预览 · 全机占用未核实";
    field("domains").focus();
  }

  function queuePlan(linesChanged, delay=300) {
    const b = builder, seq = ++b.seq;
    clearTimeout(b.timer);
    b.plan = null;
    const confirm = $('[data-a="confirm"]', dialog);
    if (confirm) confirm.disabled = true;
    $('[role="alert"]', dialog).hidden = true;
    const lines = value("domains").split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    if (linesChanged) field("preview").inert = true;
    field("action-note").textContent = lines.length ? "正在核对…" : "";
    b.timer = setTimeout(async () => {
      const current = () => builder === b && b.seq === seq;
      try {
        const prev = new Map();
        b.lines.forEach((line, i) => {
          if (!prev.has(line)) prev.set(line, []);
          prev.get(line).push(b.keys[i]);
        });
        const keys = lines.map(line => prev.get(line)?.shift());
        const items = lines.map((url, i) => ({url, ...b.edits.get(keys[i])}));
        let plan = lines.length ? await rpc("plan", {...scope(), inventory:b.inventory, items}) : {rows:[]};
        if (!current()) return;
        const next = plan.rows.map(({domain}, i) => {
          if (keys[i]?.domain === domain && keys[i]) return keys[i];
          const prior = [...b.edits.keys()].filter(k => k.domain === domain);
          if (prior.length === 1 && plan.rows.filter(r => r.domain === domain).length === 1) return prior[0];
          return {domain};
        });
        if (next.some((key, i) => key !== keys[i] && b.edits.has(key))) {
          plan = await rpc("plan", {...scope(), inventory:plan.inventory, items:lines.map((url, i) => ({url, ...b.edits.get(next[i])}))});
          if (!current()) return;
        }
        b.inventory = plan.inventory || b.inventory;
        b.orphan = [...b.edits.keys()].filter(k => !next.includes(k));
        b.added = b.orphan.length ? next.filter(k => k.domain && (!b.keys.includes(k) || b.added.includes(k)) && !b.edits.has(k)) : [];
        b.lines = lines;
        b.keys = next;
        const problems = plan.rows.filter(row => row.errors.length).length;
        if (!problems && !b.orphan.length && plan.hash) b.plan = plan;
        if (confirm) {
          confirm.disabled = !b.plan;
          confirm.textContent = lines.length > 1 ? "创建 " + lines.length + " 站" : "创建分站";
        }
        field("action-note").textContent = problems ? problems + " 行需修改" : state.writable ?
          (b.plan ? "独立空库 · 导入后再启用" : "") : (plan.notice || "仅预览 · 全机占用未核实");
        drawPlan(b, plan.rows);
      } catch (error) {
        if (!current()) return;
        field("action-note").textContent = "核对失败";
        field("preview").innerHTML = btn("retryPlan", "重新核对");
        field("preview").inert = false;
        fail(error);
      }
    }, delay);
  }

  function drawPlan(b, rows) {
    const area = field("preview"), active = document.activeElement, body = $(".body", dialog);
    const pos = body.scrollTop, left = area.scrollLeft, cursorLeft = active.scrollLeft;
    const restore = area.contains(active) && active.id, start = active.selectionStart, end = active.selectionEnd;
    const warning = b.orphan.length ? `<div class="notice error"><span>未匹配的手改项　${b.orphan.map(k=>esc(k.domain)).join("、")}</span>
      ${b.orphan.length===1 && b.added.length===1 ? btn("adopt","沿用到 "+esc(b.added[0].domain),"text") : ""}
      ${btn("discard","放弃这些修改","text")}</div>` : "";
    const cols = ["站点地址","绑定域名","库名与账号","目录名"];
    area.innerHTML = warning + (rows.length ? `<div class="ad-map ad-map-head">${cols.map(x=>"<span>"+x+"</span>").join("")}</div>` : "") +
      rows.map((r, i) => {
        const remove = btn("removeLine", icon("close"), "muted", `data-id="${i}" aria-label="移除第 ${i+1} 行"`);
        if (!r.domain) return `<div class="ad-map invalid"><span class="bad">第 ${i+1} 行　${esc(r.fields.url)}</span>${remove}</div>`;
        const edits = b.edits.get(b.keys[i]) || {};
        const cell = (key, col) => {
          const v = edits[key] ?? r[key], issue = r.fields[key];
          const attrs = `id="ad-${key}-${i}" data-index="${i}" data-prop="${key}" aria-label="第 ${i+1} 行${cols[col]}" aria-invalid="${!!issue}"`;
          const control = key === "scheme" ? `<div class="inline"><select ${attrs}>${["https","http"].map(p=>`<option ${p===v?"selected":""}>${p}</option>`).join("")}</select><b title="${esc(r.domain)}">${esc(r.domain)}</b></div>` :
            `<input ${attrs} value="${esc(Array.isArray(v)?v.join(","):v)}" autocomplete="off" spellcheck="false">`;
          return `<div>${control}${issue?`<small class="bad">${esc(issue)}</small>`:""}</div>`;
        };
        return `<div class="ad-map">${cell("scheme",0)}${cell("hosts",1)}${cell("db",2)}${cell("dir",3)}${remove}</div>`;
      }).join("");
    area.inert = false;
    if (restore) {
      const fresh = $("#"+restore, area);
      fresh?.focus({preventScroll:true});
      if (fresh && typeof start === "number") {
        fresh.setSelectionRange(start, end);
        fresh.scrollLeft = cursorLeft;
      }
    }
    body.scrollTop = pos;
    area.scrollLeft = left;
  }

  function editDraft(action, id) {
    const b = builder;
    if (action === "removeLine") {
      b.edits.delete(b.keys[id]);
      b.keys.splice(id, 1);
      b.lines.splice(id, 1);
      field("domains").value = b.lines.join("\n");
    } else if (action === "adopt" || action === "discard") {
      if (action === "adopt") b.edits.set(b.added[0], b.edits.get(b.orphan[0]));
      for (const k of b.orphan) b.edits.delete(k);
    }
    queuePlan(true, 0);
  }

  const applyPayload = plan => ({
    id: plan.id, uid: plan.uid, kind: plan.kind, rows: plan.rows,
    site: plan.site, hash: plan.hash, confirmed: true,
  });

  async function submitPlan(plan) {
    if (!plan) return;
    const area = $(".body", dialog);
    area.inert = true;
    let results;
    try { results = await rpc("apply", applyPayload(plan)); }
    finally { area.inert = false; }
    const failed = results.filter(r => r.error);
    if (failed.length) {
      builder = null;
      modal("部分站点未建齐", manifest(["域名","状态"], results.map(r => [esc(r.domain), esc(r.error || "已准备")])),
        "重试未完成项", () => submitPlan(plan));
      await refresh();
      return;
    }
    close();
    const c = context();
    c.query = ""; c.filter = "todo"; c.open.clear();
    await refresh();
    expandSite(results[0].id, true);
    toast("已创建 " + results.length + " 站，等待导入");
  }

  async function repairPreview(site) {
    const plan = await rpc("plan", {...scope(), site}), r = plan.rows[0];
    modal("补建反代", manifest(["绑定域名","上游","Host"], [[esc(r.hosts.join("、")), esc(r.upstream), esc(r.proxy_host)]]),
      state.writable ? "确认补建" : "", async () => {
        await rpc("apply", applyPayload(plan));
        close();
        await refresh();
        toast("已补建反代");
      });
    if (!state.writable) field("action-note").textContent = plan.notice;
  }

  async function reviewActivation(ids) {
    const plan = await rpc("review_activation", {uid, ids});
    await refresh();
    if (ids.length > 1 && !field("ready-batch")) field("row-"+ids[0])?.focus({preventScroll:true});
    const chosen = () => $$(".ad-activate:checked", dialog).map(el => Number(el.value));
    const sync = () => {
      const sel = chosen(), confirm = $('[data-a="confirm"]', dialog);
      const blocked = plan.rows.some(r => sel.includes(r.id) && !r.ready);
      confirm.disabled = blocked || !sel.length;
      confirm.textContent = "启用 " + sel.length + " 站";
      field("action-note").textContent = blocked ? "检查未通过，请取消勾选或返回处理" : "";
    };
    const rows = plan.rows.map(r => `<label class="ad-review"><input type="checkbox" class="ad-activate" checked value="${r.id}">
      <span><b>${esc(r.domain)}</b>　${esc(r.db)}<br><small>${esc(r.root)}</small>
      ${r.ready ? `<br>${esc(r.target_url)}` : `<br>目标地址　${esc(r.target_url)}<br>库内地址　${esc(r.actual_url || "未读取")}`}</span>
      <span class="${r.ready?"good":"bad"}">${r.ready?"已核对":esc(r.progress||"检查未通过")}</span></label>`);
    modal("核对启用清单", rows.join("") + notice("将刷新 :"+plan.port+" 的路由，涉及 "+plan.neighbors+" 个在用站点。仅开放验站通过的反代。"),
      "启用", async () => {
        const sel = chosen();
        let result;
        $$(".ad-activate", dialog).forEach(el => el.disabled = true);
        $('[data-a="confirm"]', dialog).disabled = true;
        try {
          result = await rpc("activate", {
            id: plan.id, uid: plan.uid, review_rows: plan.rows,
            neighbors: plan.neighbors, impact: plan.impact,
            hash: plan.hash, ids: sel, confirmed: true,
          });
        } catch (err) {
          modalAction = null;
          await refresh();
          throw err;
        }
        close();
        await refresh();
        if (result.failed.length) expandSite(result.failed[0], true);
        toast("已启用 " + result.enabled.length + " 站" + (result.failed.length ? "，" + result.failed.length + " 站待处理" : ""));
      }, {wide:true, disabled:true});
    $$(".ad-activate", dialog).forEach(el => el.addEventListener("change", sync));
    sync();
  }

  async function perform(action, id, trigger) {
    const c = context();
    switch (action) {
      case "close": return close();
      case "confirm": return modalAction?.();
      case "filter": c.filter = id; c.open.clear(); c.scroll = 0; return render();
      case "reset": c.filter = "all"; c.open.clear(); c.query = ""; c.scroll = 0; return render();
      case "expand": return expandSite(id);
      case "copy": {
        const text = trigger.previousElementSibling.textContent;
        try { await navigator.clipboard.writeText(text); toast("已复制"); }
        catch {
          const range = document.createRange(); range.selectNodeContents(trigger.previousElementSibling);
          const selection = window.getSelection(); selection.removeAllRanges(); selection.addRange(range);
          toast("复制受限，请手动复制");
        }
        return;
      }
      case "recheckSite": {
        const site = instance().sites.find(s => s.id === id);
        if (state.writable && site?.todo) await refresh("recheck_site", {uid, site:id});
        else await refresh();
        if (filtered().some(s => s.id === id)) expandSite(id, true);
        return;
      }
      case "refresh": await refresh(); return toast("巡检已更新");
      case "create": return createForm();
      case "repair": return repairPreview(id);
      case "removeLine":
      case "adopt":
      case "discard":
      case "retryPlan": return editDraft(action, id);
      case "readySite": return reviewActivation([id]);
      case "readyBatch": return reviewActivation(filtered().filter(activatable).map(s => s.id));
      case "manual": return modal("补录实例", input("path","Go 项目目录或程序文件","","text",'placeholder="/www/wwwroot/anqicms"') +
        input("port","监听端口",8001,"number",'min="1" max="65535"'), "核验实例", async () => {
          const config = {path:value("path"), port:Number(value("port"))};
          await refresh("discover", config);
          if (state.instances.length) manual = config;
          close();
        });
      case "evidence": return modal("探测结果", (state.evidence || []).map(x => `<p>${esc(x)}</p>`).join(""));
      case "main": {
        const s = instance().sites.find(x => x.id === 1);
        return modal("主站详情", `<p>${esc(s.domain)} · ${esc(s.db)} · ${esc(s.root)}</p><p>${esc((s.issues||[]).join("、")||"四端核对正常")}</p>`);
      }
      case "history": {
        const rows = JSON.parse(await rpc("export", {format:"json"}));
        const items = rows.slice(-20).reverse().map(r => [t(r.ts), esc(stepText[r.step] || r.step), "#" + r.site, esc(r.phase), esc(r.evidence)]);
        return modal("操作记录", (items.length ? manifest(["时间","动作","站点","结果","摘要"], items) : "<p>暂无操作记录。</p>") +
          '<div class="actions">' + btn("csv","导出 CSV","text") + btn("json","导出 JSON","text") + "</div>");
      }
      case "csv":
      case "json": {
        const data = await rpc("export", {format:action});
        const a = document.createElement("a");
        a.href = URL.createObjectURL(new Blob([data], {type:action==="csv"?"text/csv;charset=utf-8":"application/json"}));
        a.download = "anqidock-audit." + action;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        return;
      }
    }
  }

  async function guarded(fn) {
    if (busy) return;
    busy = true;
    root.setAttribute("aria-busy", "true");
    try { await fn(); }
    catch (error) { fail(error); }
    finally { busy = false; root.removeAttribute("aria-busy"); }
  }

  root.addEventListener("click", e => {
    const el = e.target.closest("[data-a]");
    if (!el || el.disabled) return;
    const raw = el.dataset.id, id = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : raw;
    guarded(() => perform(el.dataset.a, id, el));
  });

  root.addEventListener("input", e => {
    const el = e.target;
    if (builder && el === field("domains")) return queuePlan(true);
    if (builder && el.dataset.prop) {
      const key = builder.keys[el.dataset.index], prop = el.dataset.prop;
      const edits = builder.edits.get(key) || {};
      edits[prop] = prop === "hosts" ? el.value.split(/[,，]/).map(s => s.trim()) : el.value;
      builder.edits.set(key, edits);
      return queuePlan(false);
    }
    if (el === field("query")) {
      context().query = el.value;
      context().scroll = 0;
      render();
    }
  });

  root.addEventListener("change", e => {
    if (e.target === field("instance")) { remember(); uid = e.target.value; render(); }
  });

  async function boot() {
    if (!role) {
      const session = await rpc("bootstrap");
      csrf = session.csrf;
      if (session.version) root.dataset.backendVersion = session.version;
    }
    await refresh();
    let returnTimer;
    const onReturn = () => {
      clearTimeout(returnTimer);
      returnTimer = setTimeout(async () => {
        const idle = () => root.isConnected && !document.hidden && !busy && !dialog.open &&
          !wrap.contains(document.activeElement?.closest("input,select"));
        if (!idle() || !instance()?.sites.some(s => s.todo)) return;
        const tick = ++version, current = uid;
        try {
          const next = await rpc(manual ? "discover" : "state", manual || {});
          if (!idle() || current !== uid || tick !== version) return;
          const sites = next.instances.find(i => i.id === current)?.sites;
          if (sites) {
            const order = new Map(instance().sites.map((s, i) => [s.id, i]));
            sites.sort((a, b) => (order.get(a.id) ?? Infinity) - (order.get(b.id) ?? Infinity));
          }
          remember(); stale = false; state = next; render();
        } catch {
          if (idle() && current === uid && tick === version) { remember(); stale = true; render(); }
        }
      }, 160);
    };
    document.addEventListener("visibilitychange", onReturn);
    window.addEventListener("focus", onReturn);
  }

  boot().catch(error => {
    wrap.innerHTML = empty("无法加载站点", error.message, btn("retry","重试"));
    $('[data-a="retry"]').onclick = () => guarded(boot);
  });
})();
