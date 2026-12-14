(() => {
  "use strict";
  const root = document.getElementById("anqidock");
  if (!root || root.dataset.ready) return;
  root.dataset.ready = "1";
  root.closest(".layui-layer-page")?.classList.add("anqidock-panel");
  let csrf = "";

  const $ = (sel, scope = root) => scope.querySelector(sel);
  const $$ = (sel, scope = root) => [...scope.querySelectorAll(sel)];
  const esc = v => String(v ?? "").replace(/[&<>"']/g, c =>
    ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const icon = name => `<svg aria-hidden="true" class="i glyph-${name}" viewBox="0 0 24 24" stroke="currentColor" stroke-width="1.75" fill="none" stroke-linecap="round" stroke-linejoin="round"><use href="#ad-icon-${name}"/></svg>`;
  const btn = (action, label, style="btn", attrs="") => `<button type="button" class="${style}" data-a="${action}" ${attrs}>${label}</button>`;
  const disabled = yes => yes ? "disabled" : "";
  const t = stamp => stamp ? new Date(stamp * 1000).toLocaleTimeString("zh-CN", {hour:"2-digit",minute:"2-digit",hour12:false}) : "—";
  const notice = (text, warn=false) => `<div class="notice ${warn?"error":""}">${icon(warn?"warn":"lock")}<span>${esc(text)}</span></div>`;
  const callout = (title, items, opts={}) => {
    const cls = opts.tone === "blast" ? "blast" : "error";
    const badge = opts.badge ? `<span class="notice-badge ${opts.alertBadge ? "is-alert" : "is-calm"}">${opts.badge}</span>` : "";
    return `<div class="notice ${cls} callout">${icon("warn")}<div class="notice-body"><div class="notice-head"><strong class="notice-title">${title}</strong>${badge}</div><ul class="notice-list">${items.filter(Boolean).map(x => `<li>${x}</li>`).join("")}</ul></div></div>`;
  };
  const blastNotice = (port, neighbors) => callout(
    "写入主库登记并应用分站配置",
    [
      neighbors
        ? `共享 Go 实例将短暂重启，影响同实例 <b>${neighbors}</b> 个在线站`
        : "共享 Go 实例将短暂重启，当前无其他在线分站受影响",
      "若重启后启动探针未就绪，将自动回退本次主库登记",
    ],
    {tone: "blast", badge: `实例 :${esc(port)} 将重启`, alertBadge: true}
  );
  const input = (id, label, value="", type="text", extra="") =>
    `<label class="field">${esc(label)}<input id="ad-${id}" type="${type}" value="${esc(value)}" autocomplete="off" ${extra}></label>`;
  const field = id => $("#ad-" + id);
  const value = id => field(id)?.value.trim() || "";
  const reducedMotion = () => Boolean(window.matchMedia?.("(prefers-reduced-motion: reduce)").matches);
  let supportsDisplayTransition;
  function canTransitionDisplay() {
    if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
    if (!window.CSS?.supports?.("transition-behavior", "allow-discrete") || !document.body) {
      return false;
    }
    const probe = document.createElement("div");
    probe.style.cssText = "transition: display 1s allow-discrete !important; display: block;";
    document.body.appendChild(probe);
    getComputedStyle(probe).display;
    probe.style.display = "none";
    supportsDisplayTransition = getComputedStyle(probe).display === "block";
    probe.remove();
    return supportsDisplayTransition;
  }
  const supportsTopLayerExit = () => Boolean(window.CSS?.supports?.("overlay", "auto") && canTransitionDisplay());
  const supportsFieldSizing = Boolean(window.CSS?.supports?.("field-sizing", "content"));
  const stepText = {prepare:"准备分站", import:"导入站点", repair:"补建反代", activate:"启用分站", rollback:"回退保护", cleanup:"清理残留", delete:"删除分站"};
  const siteTitle = s => s.domain || (s.stale ? ([s.name, s.remark].find(x => x && x.includes(".")) || s.name || s.remark) : "") || "地址未确认";
  const fmtBytes = b => b >= 1048576 ? (b / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(b / 1024)) + " KB";

  async function rpc(op, data={}, extra={}) {
    const headers = {"X-AnqiDock":"1","X-Requested-With":"XMLHttpRequest"};
    if (csrf) headers["X-AnqiDock-CSRF"] = csrf;
    const token = window.jQuery?.ajaxSettings?.headers?.["x-http-token"]
      || window.vite_public_request_token || window.bt?.request_token;
    if (typeof token === "string" && token) headers["x-http-token"] = token;
    let body;
    if (extra.chunk) {
      body = new FormData();
      body.append("op", op);
      body.append("payload", JSON.stringify(data));
      body.append("chunk", extra.chunk, extra.filename || "chunk.bin");
    } else {
      body = new URLSearchParams({op, payload:JSON.stringify(data)});
    }
    const response = await fetch("/plugin?action=a&s=manage&name=anqidock", {
      method:"POST",
      headers,
      body,
      signal: extra.signal,
      credentials:"same-origin",
      cache:"no-store",
    });
    if (response.status >= 500) throw new Error("插件服务出错（HTTP " + response.status + "），请检查面板日志和 Python 版本");
    if (!response.ok) throw new Error("请求失败，请核对面板会话与入口权限");
    let result;
    try { result = await response.json(); } catch { throw new Error("管理接口未返回 JSON，请检查插件路由"); }
    if (result?.status === false && typeof result.msg === "string" && result.msg.includes("权限认证失败")) {
      throw new Error("宝塔权限认证失败，请刷新面板后重新打开插件");
    }
    if (!result?.ok) throw new Error(result?.message || "请求被拒绝");
    return result.data;
  }

  $(".aq-load").remove();
  root.insertAdjacentHTML("beforeend", '<div class="wrap"></div><dialog closedby="any" aria-labelledby="ad-title"></dialog><div hidden class="toast" role="status"></div><div id="ad-tip" class="ad-tip" role="tooltip"></div>');
  const wrap = $(".wrap"), dialog = $("dialog"), tipEl = $("#ad-tip");
  const supportsPopover = Boolean(tipEl && Object.hasOwn(HTMLElement.prototype, "popover"));
  const supportsAnchorPos = Boolean(supportsPopover && window.CSS?.supports?.("position-area: block-start") && window.CSS?.supports?.("anchor-name: --a"));
  if (supportsPopover) {
    tipEl.setAttribute("popover", "manual");
    root.dataset.tipPopover = "1";
  }
  const contexts = new Map();
  const copyTimers = new WeakMap();
  let state, uid, timer, busy=false, modalAction, manual=null, version=0, stale=false, builder=null, importer=null, returnFocus, drawerTrigger, booted=false, dialogSeq=0, tipTimer, tipAnchor=null, lastCopyAnnounce="";

  const scope = () => ({...manual, uid});
  const instance = () => state?.instances.find(x => x.id === uid);
  function context() {
    if (!contexts.has(uid)) contexts.set(uid, {filter:"all", query:"", open:new Set(), scroll:0});
    return contexts.get(uid);
  }
  const filtered = () => (instance()?.sites || []).filter(s => {
    const {filter, query} = context();
    return s.id !== 1 && (filter === "all" || s[filter]) && (siteTitle(s) + " " + (s.name || "") + " " + s.db).toLowerCase().includes(query.trim().toLowerCase());
  });
  const scrollBox = () => $(".workspace") || $(".scroller");
  const remember = () => { const box = scrollBox(); if (box) context().scroll = box.scrollTop; };
  const dialogOpen = () => dialog.open && !dialog.hasAttribute("data-closing");
  const vtTarget = () =>
    typeof root.startViewTransition === "function" ? root :
    typeof document.startViewTransition === "function" ? document : null;
  const canTransition = () =>
    booted && !document.hidden && Boolean(vtTarget()) && !reducedMotion();
  async function transition(mutate) {
    const target = canTransition() ? vtTarget() : null;
    if (!target) { mutate(); return; }
    try {
      await target.startViewTransition(() => { mutate(); }).updateCallbackDone;
    } catch {
      mutate();
    }
  }
  function placeTipFallback(target) {
    const tr = target.getBoundingClientRect();
    const br = tipEl.getBoundingClientRect();
    const boxTop = scrollBox()?.getBoundingClientRect().top ?? 0;
    const minTop = Math.max(8, boxTop);
    let top = tr.top - br.height - 7;
    if (top < minTop) top = Math.min(window.innerHeight - br.height - 8, tr.bottom + 7);
    const left = Math.max(8, Math.min(window.innerWidth - br.width - 8, tr.left + tr.width / 2 - br.width / 2));
    tipEl.style.left = Math.round(left) + "px";
    tipEl.style.top = Math.round(Math.max(8, top)) + "px";
  }
  function hideTip(immediate=false) {
    clearTimeout(tipTimer);
    if (!supportsPopover) return;
    const run = () => {
      if (tipAnchor) {
        tipAnchor.classList.remove("is-tip-anchor");
        tipAnchor = null;
      }
      if (tipEl.matches(":popover-open")) {
        try { tipEl.hidePopover(); } catch {}
      }
    };
    if (immediate) run();
    else tipTimer = setTimeout(run, 100);
  }
  function showTip(target) {
    if (!supportsPopover || !target?.dataset.tip) return;
    clearTimeout(tipTimer);
    if (tipAnchor && tipAnchor !== target) tipAnchor.classList.remove("is-tip-anchor");
    tipAnchor = target;
    tipEl.textContent = target.dataset.tip;
    if (supportsAnchorPos) {
      tipEl.style.left = "";
      tipEl.style.top = "";
      target.classList.add("is-tip-anchor");
    }
    try {
      if (!tipEl.matches(":popover-open")) tipEl.showPopover();
    } catch {}
    if (!supportsAnchorPos) placeTipFallback(target);
  }
  function toast(text, warn=false) {
    const el = $(".toast");
    el.classList.toggle("is-error", !!warn);
    el.hidden = false;
    el.textContent = text;
    clearTimeout(timer);
    timer = setTimeout(() => el.hidden = true, 4100);
  }
  function modal(title, body, label="", onConfirm=null, options={}) {
    ++dialogSeq;
    dialog.removeAttribute("data-closing");
    hideTip(true);
    $(".toast").hidden = true;
    modalAction = onConfirm;
    if (!dialog.open) returnFocus = document.activeElement;
    dialog.className = options.wide ? "wide" : "";
    dialog.innerHTML = `<div class="between"><h2 id="ad-title">${esc(title)}</h2>${btn("close",icon("close"),"inline",'aria-label="关闭"')}</div>
      <div class="body stack">${body}<div hidden class="notice error" role="alert"></div></div>
      <div class="actions ad-dialog-actions"><span class="muted" id="ad-dialog-note"></span>${btn("close",label?"取消":"关闭")}${label?btn("confirm",esc(label),options.danger?"btn danger":"btn primary",disabled(options.disabled)):""}</div>`;
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop = 0;
    const focusEl = options.danger
      ? $('.ad-dialog-actions [data-a="close"]', dialog)
      : $('.body :is(input,select,textarea):not(:disabled)', dialog)
        || $('.ad-dialog-actions [data-a="confirm"]:not(:disabled)', dialog)
        || $('.ad-dialog-actions [data-a="close"]', dialog);
    focusEl?.focus({preventScroll:true});
  }
  async function close() {
    if (!dialogOpen()) return;
    const seq = ++dialogSeq;
    modalAction = null;
    const focusBack = () => {
      if (returnFocus?.isConnected) returnFocus.focus({preventScroll:true});
    };
    if (reducedMotion()) {
      dialog.removeAttribute("data-closing");
      dialog.close();
      focusBack();
      dialog.replaceChildren();
      return;
    }
    const waitExit = () => {
      const anims = dialog.getAnimations?.({subtree:true}) || [];
      if (!anims.length) return Promise.resolve();
      return Promise.race([
        Promise.allSettled(anims.map(a => a.finished)),
        new Promise(r => setTimeout(r, 240)),
      ]);
    };
    if (supportsTopLayerExit()) {
      dialog.close();
      focusBack();
      await waitExit();
      if (seq === dialogSeq && !dialog.open) dialog.replaceChildren();
      return;
    }
    dialog.setAttribute("data-closing", "");
    await waitExit();
    if (seq !== dialogSeq) return;
    dialog.removeAttribute("data-closing");
    if (dialog.open) dialog.close();
    focusBack();
    dialog.replaceChildren();
  }
  dialog.addEventListener("cancel", e => { e.preventDefault(); if (!busy) close(); });
  if (!("closedBy" in HTMLDialogElement.prototype)) {
    let backdropDown = false;
    const inBox = e => {
      const r = dialog.getBoundingClientRect();
      return r.top <= e.clientY && e.clientY <= r.bottom && r.left <= e.clientX && e.clientX <= r.right;
    };
    dialog.addEventListener("pointerdown", e => {
      backdropDown = e.target === dialog && !inBox(e);
    });
    dialog.addEventListener("click", e => {
      const hit = backdropDown;
      backdropDown = false;
      if (!busy && dialogOpen() && hit && e.target === dialog && !inBox(e)) close();
    });
  }
  function fail(err) {
    const message = err instanceof Error ? err.message : "操作未完成";
    if (dialogOpen()) {
      const area = $('[role="alert"]', dialog);
      area.textContent = message;
      area.hidden = false;
      area.scrollIntoView({block:"nearest"});
    } else toast(message, true);
  }
  async function refresh(op="state", params={}) {
    const tick = ++version;
    let next;
    try {
      next = await rpc(op === "state" && manual ? "discover" : op, op === "state" && manual ? manual : params);
    } catch (err) {
      if (state && tick === version) {
        await transition(() => { stale = true; remember(); render(); });
      }
      throw err;
    }
    if (tick !== version) return;
    await transition(() => {
      if (builder && !next.instances.some(i => i.id === uid)) cancelCreate(true);
      remember();
      stale = false;
      state = next;
      uid = instance()?.id || state.instances[0]?.id;
      if (importer && importer.phase !== "uploading" && importer.phase !== "preflight") {
        const stillWaiting = next.instances.some(i => i.id === importer.uid &&
          i.sites.some(s => s.id === importer.siteId && s.stage === "waiting" && !s.stale));
        if (!stillWaiting) importer = null;
      }
      render();
    });
  }

  const empty = (title, text, action="") => `<div class="empty"><h2>${esc(title)}</h2><p>${esc(text)}</p><div class="actions">${action}</div></div>`;
  const activatable = s => s.stage === "ready" && !s.unknown && !s.bad;
  const status = i => `<i class="dot ${i.running?"":"off"}"></i>${i.running?"运行中":"未就绪"}`;
  const copyBtn = (val, label) => `<span class="copy-wrap">${btn("copy", `${icon("copy")}${icon("tick")}`, "copy-btn", `data-copy="${esc(val)}" aria-label="复制${esc(label)}"`)}<span class="copied-tip" role="status"></span></span>`;
  const copy = (val, label) => `<span class="copyable"><span>${esc(val)}</span>${copyBtn(val, label)}</span>`;
  const copyPath = (val, label) => `<span class="copyable"><span>${esc(val).replace(/\//g, "/<wbr>")}</span>${copyBtn(val, label)}</span>`;
  const dbCell = raw => raw ? `<span class="db" title="${esc(raw)}"><span class="db-name">${esc(raw)}</span>${copyBtn(raw, "数据库")}</span>` : `<span class="db">—</span>`;
  const recheck = (s, primary=false) => btn("recheckSite", icon("refresh") + (primary ? "核验状态" : "重新检查"), primary ? "btn text" : "btn", `id="ad-check-${s.id}" data-id="${s.id}"`);
  const fmtAuditDetail = text => {
    const s = String(text || "");
    return s.startsWith("空库 ") ? "已创建数据库 " + s.slice(3).replace(" · ", "、") : s;
  };

  function pathCell(raw) {
    const text = String(raw || "");
    if (!text) return `<span class="path">—</span>`;
    const sep = Math.max(text.lastIndexOf("/"), text.lastIndexOf("\\"));
    const prefix = sep > 0 ? text.slice(0, sep + 1) : "";
    const leaf = sep >= 0 ? text.slice(sep + 1) : text;
    return `<span class="path" title="${esc(text)}"><span class="path-box">${prefix ? `<span class="path-prefix">${esc(prefix)}</span>` : ""}<span class="path-leaf">${esc(leaf || text)}</span></span>${copyBtn(text, "站点目录")}</span>`;
  }

  function splitUrl(raw) {
    const s = String(raw || "").trim();
    const m = s.match(/^([a-z][a-z0-9+.-]*)(:\/\/)([^/?#]+)(.*)$/i);
    return m ? {ok:true, scheme:m[1], sep:m[2], host:m[3], tail:m[4]} : {ok:false, raw:s};
  }

  function driftDiff(targetUrl, actualUrl) {
    const tStr = String(targetUrl || "").trim();
    const aStr = String(actualUrl || "").trim();
    let expHtml, actHtml;
    if (!aStr) {
      expHtml = esc(tStr || "—");
      actHtml = `<span class="diff-missing">未读取</span>`;
    } else {
      const tp = splitUrl(tStr), ap = splitUrl(aStr);
      if (tp.ok && ap.ok) {
        const seg = (a, b, cls) => a === b ? esc(a) : (a ? `<mark class="${cls}">${esc(a)}</mark>` : "");
        expHtml = seg(tp.scheme, ap.scheme, "diff-exp") + esc(tp.sep) +
          seg(tp.host, ap.host, "diff-exp") + seg(tp.tail, ap.tail, "diff-exp");
        actHtml = seg(ap.scheme, tp.scheme, "diff-act") + esc(ap.sep) +
          seg(ap.host, tp.host, "diff-act") + seg(ap.tail, tp.tail, "diff-act");
      } else if (tStr === aStr) {
        expHtml = esc(tStr);
        actHtml = esc(aStr);
      } else {
        expHtml = `<mark class="diff-exp">${esc(tStr)}</mark>`;
        actHtml = `<mark class="diff-act">${esc(aStr)}</mark>`;
      }
    }
    return `<div class="drift-diff"><div class="drift-row"><span class="drift-k">期望地址</span><code class="drift-v">${expHtml}</code></div><div class="drift-row"><span class="drift-k">库内地址</span><code class="drift-v">${actHtml}</code></div></div>`;
  }

  function local() {
    const inst = instance(), c = context();
    if (!inst) return `<div class="workspace">${empty("未找到可核实的实例", "请核对项目目录、监听端口和主库权限。",
      btn("refresh","重新探测") + btn("manual","补录实例","btn primary"))}${(state.evidence || []).map(x => notice(x, true)).join("")}</div>`;
    const all = inst.sites.filter(s => s.id !== 1);
    const shown = filtered(), ready = shown.filter(activatable).length;
    const pending = shown.filter(s => s.todo), active = shown.filter(s => !s.todo);
    const pills = [["all","全部"],["todo","待办"],["bad","异常"],["unknown","未知"]].map(([id, label]) => {
      const n = id === "all" ? all.length : all.filter(s => s[id]).length;
      if (!n && id === "unknown" && c.filter !== id) return "";
      const cls = id === "all" ? "" : n ? id : "zero";
      return btn("filter", label + ` <b>${n}</b>`, "pill " + cls, `aria-pressed="${id===c.filter}" data-id="${id}"`);
    }).join("");
    const multi = state.instances.length > 1;
    const select = multi ? `<select aria-label="切换实例" id="ad-instance" ${disabled(builder)}>${state.instances.map(i =>
      `<option value="${esc(i.id)}" ${i.id===uid?"selected":""}>${esc(i.name)} :${i.port}</option>`).join("")}</select>` : "";
    const host = btn("drawer", `${multi ? "" : `<span class="host-name">${esc(inst.name)}<code class="mono">:${inst.port}</code></span>`}<span class="host-status">${status(inst)}</span>${icon(multi ? "server" : "down")}`, "inline", 'aria-label="宿主实例信息"');
    const create = builder ? "收起新建" + icon("up") : icon("plus") + (state.writable ? "新建分站" : "预览建站");
    return `<div class="toolbar"><div class="filters"><div class="host">${select}${host}</div>${pills}</div>
      <div class="tools"><label class="search">${icon("search")}<input type="search" aria-label="搜索域名或数据库" id="ad-query" placeholder="搜索域名或数据库" value="${esc(c.query)}"><kbd class="kbd-hint" aria-hidden="true">/</kbd></label>
      ${state.writable && ready > 1 ? btn("readyBatch","批量启用 "+ready,"btn text",'id="ad-ready-batch" '+disabled(stale||!inst.running)) : ""}
      ${btn("drawer",icon("clock")+"最近操作","quiet")}${btn("refresh",icon("refresh")+"刷新","quiet")}
      ${btn("create",create,builder?"btn":"btn primary",disabled(!builder&&(stale||!inst.running)))}</div></div>
      ${stale ? notice("刷新失败，仍显示 "+t(state.inspected)+" 的数据，请重试。",true) : ""}
      ${inst.db_status && inst.db_status !== "ok" ? notice("无法核对主库登记，请检查数据库连接和权限。",true) : ""}
      <div class="workspace">
      ${pending.length && !builder ? `<section class="staging" aria-label="待上线准备区">${pending.map(s=>stageRow(s,pending.length>1)).join("")}</section>` : ""}
      ${active.length ? `<div class="listing"><div class="heading-sticky"><div class="grid heading"><span>站点域名</span><span class="db">数据库</span><span class="path">站点目录</span><span>运行检查</span><span>操作</span></div></div>
        <div class="scroller" aria-label="分站列表">${active.map(siteRow).join("")}</div></div>` :
        pending.length ? "" : empty(c.filter==="todo"?"当前没有待办":!all.length?"暂无分站":"没有匹配的站点","",all.length?btn("reset","显示全部"):"")}
      </div>`;
  }

  function stageRow(s, foldable=false) {
    const labels = {waiting:"待导入", ready:"待启用", mismatch:"地址不符", failed:"验站未通过", incomplete:"待核对"};
    const folded = foldable && context().folded?.has(s.id);
    const waiting = s.stage === "waiting", ready = activatable(s);
    const canImport = waiting && !s.stale && state.writable;
    const bayOpen = canImport && importer?.siteId === s.id;
    let body = s.stale ? `<p class="bad">${esc(s.progress)}</p>` :
      `${driftDiff(s.target_url, s.actual_url)}<p class="bad">${esc(s.progress)}</p>`;
    if (waiting) body = `<div class="guide"><span><i>1</i> 数据库 ${copy(s.db,"数据库")}</span><span><i>2</i> 站点目录 ${copyPath(s.root,"站点目录")}</span><span><i>3</i> ${canImport?"拖入或点击上传成品包与 SQL，自动预检并对齐域名":"上传程序并导入 SQL 后点击核验"}</span></div>
      ${s.progress && s.progress !== "文件和 SQL 待导入。" ? `<p>${esc(s.progress)}</p>` : ""}`;
    if (ready) body = `<span class="stage-ok-line">${icon("tick")} 地址核对一致（<code>${esc(s.actual_url)}</code>） · 模板 <code>${esc(s.template)}</code></span>`;
    const tagCls = s.stale ? "stale" : waiting ? "todo" : ready ? "good" : s.stage === "failed" ? "bad" : "warn";
    const title = `<b>${esc(s.domain)}</b><span class="tag ${tagCls}">${s.stale?"残留待办":labels[s.stage]}</span>`;
    const bare = String(s.domain || "").replace(/^www\./i, "");
    const showRemark = waiting && !folded && s.remark && s.remark !== s.domain && s.remark !== bare;
    const delPending = !s.stale && state.writable ? btn("deleteSite", icon("trash") + "删除", "btn danger-ghost", `data-id="${s.id}" aria-label="删除待办分站 ${esc(s.domain)}" ${disabled(stale)}`) : "";
    return `<article class="stage ${s.stage} ${s.stale?"stale":""}" data-stage-id="${s.id}"><div>${foldable?btn("fold",icon(folded?"right":"down")+title,"inline",`data-id="${s.id}" aria-expanded="${!folded}"`):`<div class="inline">${title}</div>`}
      ${showRemark ? `<small>备注 ${esc(s.remark)}</small>` : ""}</div>
      <div class="progress" ${folded?"hidden":""}>${body}</div><div class="actions">${canImport?btn("importToggle",icon(bayOpen?"up":"upload")+(bayOpen?"收起导入":"导入站点包"),bayOpen?"btn":"btn primary",`data-id="${s.id}" ${disabled(stale||!instance().running)}`):""}${recheck(s, waiting && !canImport)}${delPending}
      ${s.stale && state.writable ? btn("removeStale","移除记录","btn danger-outline",`data-id="${s.id}" ${disabled(stale)}`) : ""}
      ${ready && state.writable ? btn("readySite","核验并启用","btn primary",`data-id="${s.id}" ${disabled(stale||!instance().running)}`) : ""}</div></article>`;
  }

  function telemetry(s) {
    const [reg, db, proxy, dir] = s.checks;
    const dbState = [reg, db].includes("bad") ? "bad" : [reg, db].includes("unknown") ? "unknown" : "ok";
    let proxyTip = "反代：正常", dbTip, dirTip;
    if (s.stale) {
      proxyTip = "反代：宝塔已无站点登记";
      dbTip = s.db_readable ? "数据库：宝塔已无数据库登记（底层库仍可读取）" : "数据库：宝塔已无数据库登记（主库残留登记）";
      dirTip = dir === "ok" ? "目录：磁盘目录仍在（移除记录不删文件）" : "目录：站点目录已删除";
    } else {
      if (proxy === "unknown") proxyTip = "反代：" + (s.issues?.some(x => x.includes("透传")) ? "透传 Host 待核验" : "状态待核实");
      else if (proxy === "bad") {
        proxyTip = !s.proxy_id && !s.protected ? "反代：缺少宝塔反代" :
          (s.upstream_port && s.upstream_port !== instance().port) ? "反代：上游端口不符" :
          s.issues?.includes("Host 不符") ? "反代：Host 不符" : "反代：配置异常";
      }
      dbTip = dbState === "ok" ? "数据库：正常" : dbState === "unknown" ? "数据库：连接或权限待核实" :
        reg === "bad" ? "主库登记：异常" : "数据库：异常";
      dirTip = dir === "ok" ? "目录：正常" : dir === "unknown" ? "目录：权限待核实" : "目录：缺少模板或路径异常";
    }
    const parts = [["globe",proxy,proxyTip],["database",dbState,dbTip],["folder",dir,dirTip]];
    const label = parts.filter(x => x[1] !== "ok").map(x => x[2]).join("；") || "运行检查正常：反代、数据库、目录已就绪";
    return `<div class="telemetry" aria-label="${esc(label)}" role="group"><i class="dot ${s.bad?"fault":s.unknown?"unverified":""}"></i>
      ${parts.map(([name,result,tip])=>`<span class="t-icon ${result}" data-tip="${esc(tip)}" aria-label="${esc(tip)}" tabindex="0">${icon(name)}</span>`).join("")}</div>`;
  }

  function siteRow(s) {
    const open = context().open.has(s.id), title = siteTitle(s);
    const repair = !s.protected && !s.stale && !s.proxy_id && s.checks.join() === "ok,ok,bad,ok";
    const cleanup = s.stale && state.writable;
    const expand = btn("expand", (repair || cleanup ? "" : open ? "收起" : "详情") + icon(open ? "up" : "down"), "inline",
      `id="ad-row-${s.id}" data-id="${s.id}" aria-label="${open?"收起":"详情"} ${esc(title||s.db)}" aria-expanded="${open}"`);
    return `<div class="grid data ${s.bad?"problem":""} ${s.stale?"stale":""} ${!s.bad&&s.unknown?"unverified":""} ${open?"expanded":""}" data-a="expand" data-id="${s.id}">
      <b class="domain">${esc(title)}${s.stale?'<span class="tag stale">残留记录</span>':""}</b>${dbCell(s.db)}${pathCell(s.root)}
      ${telemetry(s)}<div class="operate">${repair?btn("repair",state.writable?"补建反代":"预览补建","text",`data-id="${s.id}" ${disabled(stale)}`):cleanup?btn("removeStale","移除记录","text danger",`data-id="${s.id}" ${disabled(stale)}`):""}${expand}</div>
      </div>${open?detail(s):""}`;
  }

  function detail(s) {
    const [reg, db, proxy, dir] = s.checks;
    const heading = (title, result, ok="正常", extra="") => `<h3>${title}<span class="${result==="ok"?"good":result}">${result==="ok"?icon("tick")+ok:result==="bad"?"异常":"待核实"}</span>${extra}</h3>`;
    const upstream = s.stale ? "宝塔已无站点登记" : s.upstream_port && s.upstream_port !== instance().port ?
      `<span class="bad">127.0.0.1:${esc(s.upstream_port)}（端口不符）</span>` :
      `${s.scheme==="http"?"HTTP":"HTTPS"} → 127.0.0.1:${esc(s.upstream_port||instance().port)}`;
    const removeBtn = s.stale && state.writable ? btn("removeStale","移除记录","recheck-link danger",`data-id="${s.id}" ${disabled(stale)}`) : "";
    const delBlock = s.checks.includes("unknown") ? "站点存在未核实状态，暂不可删除" :
      s.shared_db_user ? "与其他站点共用数据库账号，暂不可删除" :
      s.protected ? "命中共享资源或路径保护，暂不可删除" :
      !instance().running ? "Go 实例未运行，暂不可删除" : "";
    const fullDelBtn = !s.stale && state.writable && s.id > 1
      ? btn("deleteSite", icon("trash") + "删除分站", "recheck-link danger",
          `data-id="${s.id}" aria-label="删除分站 ${esc(siteTitle(s)||s.db)}"${delBlock ? ` title="${esc(delBlock)}"` : ""} ${disabled(stale || Boolean(delBlock))}`)
      : "";
    const recheckBtn = btn("recheckSite",icon("refresh")+"重检","recheck-link",`id="ad-check-${s.id}" data-id="${s.id}" aria-label="重新检查 ${esc(siteTitle(s)||s.db)}"`);
    const row = (k, v, cls="") => `<dt>${k}</dt><dd${cls?` class="${cls}"`:""}>${v}</dd>`;
    const notes = [...new Set(s.issues || [])];
    const staleUrl = s.actual_url || (s.scheme && s.domain ? s.scheme + "://" + s.domain : "");
    const dbUrlText = s.stale
      ? (s.db_readable && staleUrl ? staleUrl + "（库仍可读）" : "宝塔已无数据库登记")
      : (s.actual_url || (s.scheme && s.domain ? s.scheme + "://" + s.domain : "未读取"));
    const dbUrlCls = (!s.stale || (s.db_readable && staleUrl)) ? "mono" : "";
    const tplText = s.stale
      ? (dir === "ok" ? (s.db_readable && s.template ? s.template + "（目录仍在）" : "磁盘目录仍在") : "目录已删除")
      : (s.template || "未读取");
    const tplCls = (!s.stale || (dir === "ok" && s.db_readable && s.template)) ? "mono" : "";
    return `<div class="inset" data-detail="${s.id}">
      <section>${heading("反代入口",proxy,"已启用")}<dl>${row("绑定域名",esc(s.stale?"宝塔已无站点登记":(s.hosts?.join("、")||"未确认")))}${row("回源 Host",esc(s.stale?"—":(s.proxy_host||"未确认")),"mono")}${row("转发目标",upstream,s.stale?"":"mono")}</dl></section>
      <section>${heading("分站数据库",db)}<dl>${row("数据库名",copy(s.db,"数据库"),"mono")}${row("站点地址",esc(dbUrlText),dbUrlCls)}${s.shared_db_user?row("账号权限","多站共用账号"):""}</dl></section>
      <section>${heading("站点目录",dir)}<dl>${row("目录路径",copyPath(s.root,"站点目录"),"mono")}${row("当前模板",esc(tplText),tplCls)}${row("面板备注",esc(s.remark||"—"))}</dl></section>
      <section>${heading("主库登记",reg,"已接入",`<span class="head-tools">${recheckBtn}${removeBtn}${fullDelBtn}</span>`)}<dl>${row("实例登记",reg==="ok"?"已写入主库":s.stale?'<span class="bad">主库残留未清理</span>':reg==="bad"?'<span class="bad">主库登记异常</span>':"登记待核实")}${row("站点编号","#"+esc(s.id),"mono")}</dl></section>
      ${notes.length?`<p class="diagnostics">${notes.map(esc).join(" · ")}</p>`:""}</div>`;
  }

  async function expandSite(id, force=false) {
    await transition(() => {
      const c = context(), closing = c.open.has(id) && !force;
      remember();
      if (!c.open.size || c.adjusted == null || Math.abs(c.scroll - c.adjusted) > 2) c.anchor = c.scroll;
      c.open.clear();
      if (closing) c.scroll = c.anchor; else c.open.add(id);
      c.adjusted = null;
      render();
      field("row-" + id)?.focus({preventScroll:true});
      const d = $('[data-detail="'+id+'"]'), list = scrollBox();
      if (!d || !list) return;
      const box = list.getBoundingClientRect();
      const headH = $(".grid.heading", list)?.offsetHeight || 0;
      const top = d.previousElementSibling.getBoundingClientRect().top;
      list.scrollTop += Math.min(top - (box.top + headH), Math.max(0, d.getBoundingClientRect().bottom - box.bottom));
      c.adjusted = c.scroll = list.scrollTop;
    });
  }

  const manifest = (heads, rows) => `<div class="manifest"><table><thead><tr>${heads.map(x=>`<th>${x}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(cells=>`<tr>${cells.map(cell=>`<td>${cell}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;

  function render() {
    const focus = document.activeElement, restore = focus && wrap.contains(focus) && focus.id, pos = restore && focus.selectionStart;
    wrap.innerHTML = local();
    if (tipAnchor && !tipAnchor.isConnected) hideTip(true);
    if (builder && $(".workspace")) {
      $(".workspace").prepend(builder.panel);
      fitDomains();
    }
    if (importer && !builder && $(".workspace")) {
      const card = $(`.stage[data-stage-id="${importer.siteId}"]`);
      if (card) card.appendChild(importer.panel);
    }
    const box = scrollBox();
    if (box) box.scrollTop = context().scroll;
    if (restore && $("#" + restore)) {
      const fresh = $("#" + restore);
      fresh.focus({preventScroll:true});
      if (typeof pos === "number") fresh.setSelectionRange(pos, pos);
    }
  }

  function openDrawer(trigger) {
    hideTip(true);
    drawerTrigger = trigger;
    const i = instance(), count = i.sites.filter(s => s.id !== 1 && !s.todo && s.proxy_id).length;
    const phases = {pending:"待导入", imported:"已导入", enabled:"已启用", repaired:"已修复", rolled_back:"已回退", rollback_failed:"回退待核对", cleaned:"已清理", deleted:"已删除", delete_partial:"清理待核对", failed:"未完成"};
    const entries = (state.audit || []).map(r => `<li><time>${t(r.ts)}</time><div><div class="audit-head"><b>${esc(stepText[r.step])}</b><code class="mono">${esc(r.domain||"#"+r.site)}</code></div>
      <p>${esc(fmtAuditDetail(r.detail))}</p></div><span class="tag ${r.phase==="pending"?"todo":r.phase==="rolled_back"?"warn":(r.phase==="failed"||r.phase==="rollback_failed"||r.phase==="delete_partial")?"bad":"good"}">${esc(phases[r.phase]||"待核实")}</span></li>`).join("");
    const primary = i.sites.find(s => s.id === 1);
    const hostMode = i.host_only || !i.default_domain;
    root.insertAdjacentHTML("beforeend", `<div class="scrim" data-a="dismiss"></div>
      <aside class="ad-drawer" tabindex="-1" role="dialog" aria-modal="true" aria-labelledby="ad-host-title">
      <div class="between"><h2 id="ad-host-title">宿主实例信息</h2>${btn("dismiss",icon("close"),"muted",'aria-label="关闭"')}</div>
      <div class="topology">
        <div class="topo-node">${icon("globe")}<small>宝塔反代</small><b>${count} 个分站</b></div>
        ${icon("arrow")}
        <div class="topo-node is-core">${icon("server")}<small>Go 实例</small><b>127.0.0.1:${i.port}</b><span>${status(i)}</span></div>
        ${icon("arrow")}
        <div class="topo-node">${icon("database")}<small>主数据库</small><b class="mono">${esc(i.main_db)}</b></div>
      </div>
      <dl class="host-meta"><dt>项目名称</dt><dd><b class="mono">${esc(i.name)}</b></dd>
      <dt>程序目录</dt><dd>${i.path?copyPath(i.path,"程序目录"):'<span class="muted">未确认</span>'}</dd>
      <dt>注册状态</dt><dd>${i.db_status==="ok"?'<span class="meta-ok"><i class="dot"></i>websites 表读写就绪</span>':'<span class="unknown">主库连接或权限待核实</span>'}</dd>
      ${hostMode
        ? `<dt>主站域名</dt><dd><span class="meta-pill">未绑定</span><span class="muted">仅作为多站共享宿主运行</span></dd>`
        : `<dt>主站域名</dt><dd><span class="mono">${esc(i.default_domain)}</span>${primary?.issues?.length?notice(primary.issues.join("、"),true):""}</dd>`}</dl>
      ${state.evidence?.length?`<section class="evidence"><h3>探测说明</h3>${state.evidence.map(x=>`<p>${esc(x)}</p>`).join("")}</section>`:""}
      <div class="drawer-aux"><span>需要管理其他目录的 Go 实例？</span>${btn("manual","手动指定实例","recheck-link",disabled(builder))}</div>
      <h2 class="recent">最近操作记录</h2><ol>${entries}</ol>${entries?"":"暂无操作记录"}</aside>`);
    wrap.inert = true;
    $(".ad-drawer").focus({preventScroll:true});
  }
  function dismiss() {
    $(".ad-drawer")?.remove();
    $(".scrim")?.remove();
    wrap.inert = false;
    drawerTrigger?.focus({preventScroll:true});
  }
  if (supportsPopover) {
    root.addEventListener("pointerover", e => {
      const tip = e.target.closest(".t-icon[data-tip]");
      if (tip && !tip.contains(e.relatedTarget)) showTip(tip);
    });
    root.addEventListener("pointerout", e => {
      const tip = e.target.closest(".t-icon[data-tip]");
      if (!tip || tip.contains(e.relatedTarget)) return;
      if (e.relatedTarget === tipEl || tipEl.contains(e.relatedTarget)) return;
      hideTip();
    });
    tipEl.addEventListener("pointerenter", () => clearTimeout(tipTimer));
    tipEl.addEventListener("pointerleave", e => {
      const next = e.relatedTarget?.closest?.(".t-icon[data-tip]");
      if (next) showTip(next);
      else hideTip();
    });
    root.addEventListener("focusin", e => {
      const tip = e.target.closest(".t-icon[data-tip]");
      if (tip) showTip(tip);
    });
    root.addEventListener("focusout", e => {
      const tip = e.target.closest(".t-icon[data-tip]");
      if (tip && !tip.contains(e.relatedTarget)) hideTip(true);
    });
    root.addEventListener("scroll", () => {
      if (tipAnchor && !supportsAnchorPos) hideTip(true);
    }, true);
  }

  root.addEventListener("keydown", e => {
    if (dialogOpen() || busy) return;
    if (e.key === "Escape" && supportsPopover && tipEl.matches(":popover-open")) {
      e.preventDefault();
      e.stopPropagation();
      hideTip(true);
      return;
    }
    const drawer = $(".ad-drawer");
    if (drawer && e.key === "Tab") {
      const controls = $$("button:enabled", drawer);
      if (controls.length) {
        if (document.activeElement === drawer) {
          e.preventDefault();
          (e.shiftKey ? controls.at(-1) : controls[0]).focus();
        } else {
          const edge = e.shiftKey ? controls[0] : controls.at(-1);
          if (document.activeElement === edge) {
            e.preventDefault();
            (e.shiftKey ? controls.at(-1) : controls[0]).focus();
          }
        }
      }
    }
    if (e.key === "Escape" && document.activeElement === field("query") && context().query) {
      e.preventDefault();
      e.stopPropagation();
      context().query = "";
      context().scroll = 0;
      render();
      field("query")?.focus();
      return;
    }
    if (e.key === "Escape" && (drawer || builder)) {
      e.preventDefault();
      e.stopPropagation();
      if (drawer) dismiss(); else cancelCreate();
    }
  });

  document.addEventListener("keydown", e => {
    if (!root.isConnected || dialogOpen() || busy || $(".ad-drawer")) return;
    if (e.key === "/" && !e.ctrlKey && !e.metaKey && !e.altKey) {
      const ae = document.activeElement;
      if (ae && ae.closest("input,textarea,select,[contenteditable]")) return;
      const q = field("query");
      if (!q) return;
      e.preventDefault();
      q.focus();
      q.select();
    }
  });

  const createNote = () => state.writable ? "创建空库、目录与反代，上传文件并导入 SQL 后启用" :
    "仅预览 · 全机占用未核实　" + (state.notice || "当前为只读模式");

  function fitDomains() {
    if (supportsFieldSizing) return;
    const el = field("domains");
    if (!el) return;
    el.style.height = "auto";
    el.style.height = Math.min(Math.max(el.scrollHeight + 2, 46), 118) + "px";
  }

  async function cancelCreate(silent=false) {
    clearTimeout(builder?.timer);
    builder = null;
    if (silent) return;
    await transition(() => {
      render();
      $('[data-a="create"]')?.focus({preventScroll:true});
    });
  }

  async function createForm() {
    if (builder) return cancelCreate();
    remember();
    const panel = document.createElement("section");
    panel.className = "workbench";
    panel.innerHTML = `<div class="between"><h2>批量新建分站</h2><small>一行一个域名，根域自动绑定 www</small></div>
      <textarea id="ad-domains" rows="2" aria-label="域名清单" placeholder="例如 abc.com 或 sub.abc.com，支持多行粘贴" autocomplete="off" spellcheck="false"></textarea>
      <div id="ad-preview"></div><div class="actions-sticky"><div class="actions"><span id="ad-action-note" role="status">${esc(createNote())}</span>
      ${btn("cancelCreate","取消")}${state.writable?btn("submitCreate","创建 0 个分站","btn primary","disabled"):""}</div></div>`;
    builder = {panel, seq:0, edits:new Map(), domains:[], lines:[], rows:[], ready:false};
    await transition(() => {
      render();
      fitDomains();
      field("domains").focus();
    });
  }

  function queuePlan(linesChanged, delay=300) {
    const b = builder, seq = ++b.seq;
    clearTimeout(b.timer);
    b.ready = false;
    const confirm = $('[data-a="submitCreate"]');
    if (confirm) confirm.disabled = true;

    const lines = value("domains").split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    if (linesChanged) field("preview").inert = true;
    field("action-note").textContent = lines.length ? "正在核对…" : "";
    b.timer = setTimeout(async () => {
      const current = () => builder === b && b.seq === seq;
      try {
        const prev = new Map();
        b.lines.forEach((line, i) => {
          if (!prev.has(line)) prev.set(line, []);
          prev.get(line).push(b.domains[i] || "");
        });
        const items = lines.map((url, i) => {
          const dom = linesChanged ? prev.get(url)?.shift() : b.domains[i];
          return dom && b.edits.has(dom) ? {url, ...b.edits.get(dom)} : url;
        });
        const plan = lines.length ? await rpc("plan", {...scope(), items}) : {rows:[]};
        if (!current()) return;
        b.lines = lines;
        b.domains = plan.rows.map(r => r.domain || "");
        b.rows = plan.rows;
        const problems = plan.rows.filter(r => r.errors.length).length;
        b.ready = Boolean(state.writable && !problems && plan.rows.length);
        if (confirm) {
          confirm.disabled = !b.ready;
          confirm.textContent = "创建 " + lines.length + " 个分站";
        }
        field("action-note").textContent = problems ? problems + " 行需修改" : createNote();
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
    const area = field("preview"), active = document.activeElement;
    const pos = area.scrollTop, left = area.scrollLeft, cursorLeft = active.scrollLeft;
    const restore = area.contains(active) && active.id, start = active.selectionStart, end = active.selectionEnd;
    const cols = ["主站点地址","绑定域名","库名与账号","网站目录","宝塔备注"];
    area.innerHTML = (rows.length ? `<div class="ad-map ad-map-head">${cols.map(x=>"<span>"+x+"</span>").join("")}</div>` : "") +
      rows.map((r, i) => {
        const remove = btn("removeLine", icon("close"), "muted", `data-id="${i}" aria-label="移除第 ${i+1} 行"`);
        if (!r.domain) return `<div class="ad-map invalid"><span class="bad">第 ${i+1} 行　${esc(r.fields.url)}</span>${remove}</div>`;
        const edits = b.edits.get(r.domain) || {};
        const cell = (key, col) => {
          const edited = Object.prototype.hasOwnProperty.call(edits, key);
          const v = edits[key] ?? r[key], issue = r.fields[key];
          const attrs = `id="ad-${key}-${i}" data-index="${i}" data-prop="${key}" aria-label="第 ${i+1} 行${cols[col]}" aria-invalid="${!!issue}"${edited && key !== "scheme" && key !== "dir" ? ' data-edited="1"' : ""}`;
          const control = key === "scheme" ? `<div class="url-cell"><select ${attrs}>${["https","http"].map(p=>`<option ${p===v?"selected":""}>${p}</option>`).join("")}</select><span class="url-sep">://</span><b title="${esc(r.domain)}">${esc(r.domain)}</b></div>` :
            `<input ${attrs} value="${esc(Array.isArray(v)?v.join(", "):v)}" autocomplete="off" spellcheck="false">`;
          const content = key === "dir" ? `<div class="compound"${edited?' data-edited="1"':""}><span>/www/wwwroot/</span>${control}</div>` : control;
          return `<div>${content}${issue?`<small class="bad">${esc(issue)}</small>`:""}</div>`;
        };
        return `<div class="ad-map">${cell("scheme",0)}${cell("hosts",1)}${cell("db",2)}${cell("dir",3)}<span class="remark">${esc(r.remark||r.dir)}</span>${remove}</div>`;
      }).join("");
    area.inert = false;
    if (restore) {
      const fresh = $("#" + restore, area);
      fresh?.focus({preventScroll:true});
      if (fresh && typeof start === "number") { fresh.setSelectionRange(start, end); fresh.scrollLeft = cursorLeft; }
    }
    area.scrollTop = pos;
    area.scrollLeft = left;
  }

  async function submitPlan(rows) {
    if (!rows?.length) return;
    if (stale) return toast("请先刷新后再创建", true);
    const area = builder?.panel || $(".body", dialog);
    area.inert = true;
    let results;
    try { results = await rpc("apply", {uid, kind:"prepare", rows, confirmed:true}); }
    finally { area.inert = false; }
    if (results.some(r => r.error)) {
      builder = null;
      modal("部分站点未建齐", manifest(["域名","状态"], results.map(r => [esc(r.domain), esc(r.error || "已准备")])),
        "重试未完成项", () => submitPlan(rows));
      await refresh();
      return;
    }
    builder = null;
    if (dialogOpen()) close();
    const c = context();
    c.query = ""; c.filter = "all"; c.open.clear(); c.scroll = 0;
    await refresh();
    field("check-" + results[0].id)?.focus();
    toast("已创建 " + results.length + " 站，等待导入");
  }

  function confirmRemoveStale(id) {
    const s = instance()?.sites.find(x => x.id === id);
    if (!s) return;
    const title = siteTitle(s), label = s.name && s.name !== title ? `${title}（${s.name}）` : title;
    const summary = callout(
      s.todo ? "仅清理失效待办记录" : "仅清理主库残留登记",
      [
        s.db_readable ? "<b>检测到分站数据库仍可连接读取，请先确认该站点已停用</b>" : "",
        "宝塔中已无关联反代与数据库，不删磁盘文件，不影响在线站点",
      ],
      {badge: "不重启实例"}
    );
    modal(
      s.todo ? "移除失效待办" : "移除主库残留记录",
      manifest([s.domain ? "分站域名" : "站点标识","数据库","站点目录"], [[`<b class="nowrap">${esc(label)}</b>`, `<span class="nowrap mono">${esc(s.db||"—")}</span>`, `<span class="mono">${esc(s.root||"—")}</span>`]]) + summary,
      "确认移除",
      async () => {
        await rpc("remove_stale", {uid, site:id, confirmed:true});
        context().open.delete(id);
        context().folded?.delete(id);
        close();
        await refresh();
        toast(s.todo ? "已移除失效待办" : "已移除残留记录");
      },
      {danger: true}
    );
  }

  function confirmDeleteSite(id) {
    const inst = instance(), s = inst?.sites.find(x => x.id === id);
    if (!s) return;
    if (s.todo) {
      if (importer?.siteId === id && importer.phase === "committing") {
        return toast("正在执行导入写入，请稍候再操作", true);
      }
      const waiting = s.stage === "waiting";
      const summary = callout(
        "同步删除宝塔反代、数据库与站点目录",
        [
          waiting
            ? "面板中预建的反代、空库与站点目录将一并清理" + (importer?.siteId === id ? "（含已上传的暂存文件）" : "")
            : "面板中的反代、数据库及目录内已导入文件将一并清理",
          "分站尚未接入主库，不重启 Go 实例，不影响在线站点",
        ],
        {badge: "不重启实例"}
      );
      modal(
        "删除待办分站",
        manifest(["分站域名","数据库","站点目录"], [[`<b class="nowrap">${esc(s.domain)}</b>`, `<span class="nowrap mono">${esc(s.db||"—")}</span>`, `<span class="mono">${esc(s.root||"—")}</span>`]]) + summary,
        "确认删除",
        async () => {
          if (importer?.siteId === id) {
            importer.cancelled = true;
            importer.ctrl?.abort();
            importer = null;
          }
          await rpc("delete_site", {uid, site:id, confirmed:true});
          context().folded?.delete(id);
          close();
          await refresh();
          toast("已删除 " + s.domain);
        },
        {danger: true}
      );
      return;
    }
    const token = s.domain || s.name || s.db || "";
    const title = siteTitle(s), label = s.name && s.name !== title ? `${title}（${s.name}）` : title;
    const neighbors = (inst?.sites || []).filter(x => x.id !== s.id && !x.todo && x.checks?.[0] === "ok").length;
    const summary = callout(
      "同步删除宝塔反代、主库登记、数据库与站点目录",
      [
        "站点目录删除后不可恢复；数据库遵循宝塔回收站设置",
        neighbors
          ? `共享 Go 实例将短暂重启，影响同实例 <b>${neighbors}</b> 个在线站`
          : "共享 Go 实例将短暂重启，当前无其他在线分站受影响",
      ],
      {badge: `实例 :${esc(inst.port)} 将重启`, alertBadge: true}
    );
    const body = manifest(
        [s.domain ? "分站域名" : "站点标识","数据库","站点目录","主库 ID"],
        [[`<b class="nowrap">${esc(label)}</b>`, `<span class="nowrap mono">${esc(s.db||"—")}</span>`, `<span class="mono">${esc(s.root||"—")}</span>`, `<span class="mono">#${esc(s.id)}</span>`]]
      )
      + summary
      + `<label class="confirm-gate"><span>输入 <code class="mono">${esc(token)}</code> 确认删除</span><input id="ad-confirm-delete" type="text" class="mono" autocomplete="off" spellcheck="false" placeholder="${s.domain ? "输入上方域名" : "输入上方标识"}"></label>`;
    modal("删除分站", body, "删除分站", async () => {
      await rpc("delete_site", {uid, site:id, confirmed:true, confirm_text:value("confirm-delete")});
      context().open.delete(id);
      context().folded?.delete(id);
      close();
      await refresh();
      toast("已删除分站 " + token);
    }, {danger: true, disabled: true});
    const gate = field("confirm-delete"), confirmBtn = $('[data-a="confirm"]', dialog);
    if (gate && confirmBtn) {
      const syncGate = () => {
        const matched = gate.value.trim().toLowerCase() === token.toLowerCase();
        confirmBtn.disabled = !matched;
        gate.toggleAttribute("data-matched", matched);
      };
      gate.addEventListener("input", syncGate);
      gate.addEventListener("keydown", e => {
        if (e.key === "Enter" && !confirmBtn.disabled && !busy) {
          e.preventDefault();
          confirmBtn.click();
        }
      });
      gate.focus({preventScroll:true});
    }
  }

  async function repairPreview(site) {
    const plan = await rpc("plan", {...scope(), site}), r = plan.rows[0];
    modal("补建反代", manifest(["绑定域名","上游","Host"], [[esc(r.hosts.join("、")), esc(r.upstream), esc(r.proxy_host)]]),
      state.writable ? "确认补建" : "", async () => {
        await rpc("apply", {uid, kind:"repair", site, confirmed:true});
        close();
        await refresh();
        toast("已补建反代");
      });
    if (!state.writable) field("dialog-note").textContent = plan.notice || "";
  }

  async function reviewActivation(ids) {
    await refresh();
    const inst = instance();
    const rows = (inst?.sites || []).filter(s => ids.includes(s.id) && s.todo);
    if (!rows.length) return toast("待启用清单已变化，请核对最新列表", true);
    const neighbors = (inst?.sites || []).filter(s => !s.todo && s.checks?.[0] === "ok").length;
    const chosen = () => $$(".ad-activate:checked", dialog).map(el => Number(el.value));
    const sync = () => {
      const sel = chosen(), confirm = $('[data-a="confirm"]', dialog);
      const blocked = rows.some(r => sel.includes(r.id) && !activatable(r));
      confirm.disabled = blocked || !sel.length;
      confirm.textContent = "启用 " + sel.length + " 站";
      field("dialog-note").textContent = blocked ? "检查未通过，请取消勾选或返回处理" : "";
    };
    const items = rows.map(r => {
      const ok = activatable(r);
      return `<label class="ad-review"><input type="checkbox" class="ad-activate" checked value="${r.id}">
        <span><b>${esc(r.domain)}</b>　<span class="mono">${esc(r.db)}</span><br><small class="mono">${esc(r.root)}</small>
        ${ok ? `<br><code class="mono">${esc(r.target_url)}</code>` : driftDiff(r.target_url, r.actual_url)}</span>
        <span class="${ok?"good":"bad"}">${ok?"已核对":esc(r.progress||"检查未通过")}</span></label>`;
    });
    modal("核对启用清单", items.join("") + blastNotice(inst.port, neighbors),
      "启用", async () => {
        const sel = chosen();
        let result;
        $$(".ad-activate", dialog).forEach(el => el.disabled = true);
        $('[data-a="confirm"]', dialog).disabled = true;
        try {
          result = await rpc("activate", {uid, ids:sel, confirmed:true});
        } catch (err) {
          modalAction = null;
          await refresh();
          throw err;
        }
        close();
        await refresh();
        toast("已启用 " + result.enabled.length + " 站");
      }, {wide:true, disabled:true});
    $$(".ad-activate", dialog).forEach(el => el.addEventListener("change", sync));
    sync();
  }

  function closeImport(silent=false) {
    if (!importer) return;
    if (importer.phase === "uploading" || importer.phase === "preflight" || importer.phase === "committing") return;
    const sid = importer.siteId;
    const upId = importer.uploadId;
    const targetUid = importer.uid;
    importer = null;
    if (upId) rpc("import_cancel", {uid:targetUid, site:sid, upload_id:upId}).catch(() => {});
    if (!silent) {
      render();
      $(`.stage[data-stage-id="${sid}"] [data-a="importToggle"]`)?.focus({preventScroll:true});
    }
  }

  function classifyImportFiles(fileList) {
    if (!importer) return;
    const cur = importer;
    cur.error = "";
    cur.report = null;
    if (cur.uploadId) {
      const staleId = cur.uploadId;
      cur.uploadId = "";
      rpc("import_cancel", {uid:cur.uid, site:cur.siteId, upload_id:staleId}).catch(() => {});
    }
    for (const f of [...(fileList || [])]) {
      const low = String(f.name || "").toLowerCase();
      if (low.endsWith(".tar.gz") || low.endsWith(".tgz") || low.endsWith(".tar") || low.endsWith(".zip")) {
        cur.archive = f;
      } else if (low.endsWith(".sql.gz") || low.endsWith(".sql")) {
        cur.sql = f;
      } else {
        cur.error = `不支持的文件类型：${f.name}（仅支持 .zip / .tar.gz / .tgz / .tar 与 .sql / .sql.gz）`;
      }
    }
    cur.phase = "pick";
    drawImportBay();
  }

  function drawImportBay() {
    const cur = importer;
    if (!cur?.panel) return;
    const slotHtml = (key, label, file) => file
      ? `<div class="import-slot">${icon("file")}<div class="slot-body"><div class="slot-label">${esc(label)}</div><div class="slot-file" title="${esc(file.name)}">${esc(file.name)}</div><div class="slot-meta">${fmtBytes(file.size)}</div></div>${btn("importClearSlot", icon("close"), "muted", `data-id="${key}" aria-label="移除${esc(label)}"`)}</div>`
      : `<div class="import-slot empty">${icon("file")}<div class="slot-body"><div class="slot-label">${esc(label)}</div><div class="slot-meta">${key==="archive"?"必填（可与 SQL 合体单包）":"合体单包可留空"}</div></div></div>`;

    if (cur.phase === "pick") {
      cur.panel.inert = false;
      cur.panel.innerHTML = `<div class="import-head"><span><strong>上传本地成品包与数据库</strong> · 自动剥壳、脱敏净化并对齐目标域名</span>${btn("importClose", icon("close"), "muted", 'aria-label="收起导入"')}</div>
        <div class="dropzone" tabindex="0" role="button" aria-label="点击选择或拖拽程序包和 SQL 文件到此处">${icon("upload")}<strong>拖入站点压缩包与 SQL，或点击此处选择文件</strong><small>支持双文件（.zip/.tar.gz + .sql/.sql.gz）或合体单包 · 单次总上限 512 MB</small><input class="import-input" type="file" multiple accept=".zip,.tar,.gz,.tgz,.sql"></div>
        <div class="import-slots">${slotHtml("archive", "程序压缩包", cur.archive)}${slotHtml("sql", "数据库 SQL", cur.sql)}</div>
        ${cur.error ? notice(cur.error, true) : ""}
        <div class="import-foot"><span class="muted">${cur.archive && !cur.sql ? "单包模式：将从压缩包自动拆出唯一的 .sql/.sql.gz 预检" : "预检阶段不写入站点目录与空库"}</span><div class="actions">${btn("importClose", "取消")}${btn("importStart", "上传并预检", "btn primary", disabled(!cur.archive))}</div></div>`;
      return;
    }

    if (cur.phase === "uploading" || cur.phase === "preflight") {
      cur.panel.inert = false;
      const uploading = cur.phase === "uploading";
      const pct = cur.total ? Math.min(100, Math.round(cur.sent * 100 / cur.total)) : 0;
      const label = uploading ? "正在分片上传至面板私有暂存区…" : "上传完成，正在体检归档结构与 SQL 安全规则…";
      const meta = uploading ? `${pct}% · ${fmtBytes(cur.sent)} / ${fmtBytes(cur.total)}` : `预检中 · ${fmtBytes(cur.total)}`;
      const meter = $("progress.import-meter", cur.panel);
      if (meter) {
        $("#ad-import-progress-label", cur.panel).textContent = label;
        $("#ad-import-progress-meta", cur.panel).textContent = meta;
        if (uploading) {
          meter.max = 100;
          meter.value = pct;
        } else {
          meter.removeAttribute("value");
          meter.removeAttribute("max");
        }
        return;
      }
      cur.panel.innerHTML = `<div class="import-progress"><div class="import-progress-row"><span id="ad-import-progress-label">${label}</span><b id="ad-import-progress-meta">${meta}</b></div>
        <progress class="import-meter" aria-labelledby="ad-import-progress-label"${uploading ? ` max="100" value="${pct}"` : ""}></progress></div>
        <div class="import-foot"><span class="muted">尚无任何文件或表写入分站</span><div class="actions">${btn("importCancel", "取消上传")}</div></div>`;
      return;
    }

    if (cur.phase === "verified" || cur.phase === "committing") {
      const r = cur.report;
      cur.panel.inert = cur.phase === "committing";
      const stripNote = r.strip_prefix ? ` · 自动剥壳 <code>${esc(r.strip_prefix)}/</code>` : "";
      const filterRow = r.filtered?.length ? `<div class="preflight-tags">${r.filtered.slice(0, 12).map(x => `<span class="preflight-pill">${esc(x)}</span>`).join("")}${r.filtered.length > 12 ? `<span class="preflight-pill">+${r.filtered.length - 12} 项</span>` : ""}</div>` : '<span class="muted">无需清理冗余杂项</span>';
      cur.panel.innerHTML = `<div class="import-head"><span><strong>预检通过</strong> · 确认后将解压落盘、导库并对齐目标地址</span>${btn("importClose", icon("close"), "muted", 'aria-label="收起导入"')}</div>
        <div class="preflight-card">
          <div class="preflight-row"><span>程序结构</span><div>${r.mode === "single_bundle" ? "合体单包" : "双文件"} · <b>${r.file_count}</b> 个可部署文件（${fmtBytes(r.extracted_bytes)}） · 模板 ${r.templates.map(t => `<code>${esc(t)}</code>`).join(" ")}${stripNote}</div></div>
          <div class="preflight-row"><span>脱敏过滤</span><div>${filterRow}</div></div>
          <div class="preflight-row"><span>数据库检验</span><div>已确认 <b>${r.table_count}</b> 张表（含 <code>admins</code> / <code>settings</code>，无跨库高危语句）${r.embedded_sql ? ` · 包内拆出 <code>${esc(r.embedded_sql)}</code>` : ""}</div></div>
          <div class="preflight-row"><span>域名对齐</span><div>${driftDiff(r.target_url, r.source_url)}<small class="muted">导入后将自动把新库 settings.system.base_url 对齐为 ${esc(r.target_url)}</small></div></div>
        </div>
        ${cur.error ? notice(cur.error, true) : ""}
        <div class="import-foot"><span class="muted">导入失败时将尝试回退，请核对操作结果</span><div class="actions">${btn("importReset", "重新选包")}${btn("importCommit", cur.phase === "committing" ? "正在导入…" : "确认导入", "btn primary", disabled(cur.phase === "committing"))}</div></div>`;
    }
  }

  async function openImportBay(siteId, initialFiles=null) {
    if (importer?.siteId === siteId && !initialFiles) {
      return closeImport();
    }
    if (importer) closeImport(true);
    const panel = document.createElement("section");
    panel.className = "import-bay";
    panel.setAttribute("aria-label", "分站成品包导入区");
    importer = {uid, siteId, panel, archive:null, sql:null, phase:"pick", uploadId:"", report:null, error:"", sent:0, total:0, ctrl:null, cancelled:false};
    const c = context();
    c.folded?.delete(siteId);
    await transition(() => {
      render();
      if (initialFiles) classifyImportFiles(initialFiles); else drawImportBay();
    });
    const card = $(`.stage[data-stage-id="${siteId}"]`);
    card?.scrollIntoView({block:"nearest"});
  }

  async function startImportUpload() {
    const cur = importer;
    if (!cur?.archive) return;
    const queue = [{slot:"archive", file:cur.archive}];
    if (cur.sql) queue.push({slot:"sql", file:cur.sql});
    const total = queue.reduce((sum, q) => sum + q.file.size, 0);
    if (total <= 0 || total > 512 * 1024 * 1024) {
      cur.error = "上传文件总大小须在 1 B 至 512 MB 之间";
      return drawImportBay();
    }
    cur.ctrl = new AbortController();
    cur.cancelled = false;
    cur.phase = "uploading";
    cur.sent = 0;
    cur.total = total;
    cur.error = "";
    drawImportBay();
    try {
      const init = await rpc("import_init", {
        uid: cur.uid,
        site: cur.siteId,
        files: queue.map(q => ({slot:q.slot, name:q.file.name, size:q.file.size})),
      }, {signal: cur.ctrl.signal});
      cur.uploadId = init.upload_id;
      const chunkSize = init.chunk_size || 2097152;
      for (const item of queue) {
        let offset = 0;
        while (offset < item.file.size) {
          if (cur.cancelled || importer !== cur) return;
          const slice = item.file.slice(offset, offset + chunkSize);
          await rpc("import_chunk", {
            uid: cur.uid,
            site: cur.siteId,
            upload_id: cur.uploadId,
            slot: item.slot,
            offset,
          }, {chunk: slice, filename: item.file.name, signal: cur.ctrl.signal});
          offset += slice.size;
          cur.sent += slice.size;
          drawImportBay();
        }
      }
      if (cur.cancelled || importer !== cur) return;
      cur.phase = "preflight";
      drawImportBay();
      const report = await rpc("import_preflight", {
        uid: cur.uid,
        site: cur.siteId,
        upload_id: cur.uploadId,
      }, {signal: cur.ctrl.signal});
      if (cur.cancelled || importer !== cur) return;
      cur.phase = "verified";
      cur.report = report;
      drawImportBay();
    } catch (err) {
      if (cur.cancelled || err?.name === "AbortError") return;
      if (cur.uploadId) {
        const upId = cur.uploadId;
        cur.uploadId = "";
        rpc("import_cancel", {uid:cur.uid, site:cur.siteId, upload_id:upId}).catch(() => {});
      }
      cur.phase = "pick";
      cur.sent = 0;
      cur.error = err instanceof Error ? err.message : "上传或预检失败";
      drawImportBay();
    }
  }

  function cancelImportUpload() {
    const cur = importer;
    if (!cur) return;
    cur.cancelled = true;
    cur.ctrl?.abort();
    const upId = cur.uploadId;
    const targetUid = cur.uid;
    const sid = cur.siteId;
    cur.uploadId = "";
    cur.phase = "pick";
    cur.sent = 0;
    cur.error = "";
    drawImportBay();
    if (upId) rpc("import_cancel", {uid:targetUid, site:sid, upload_id:upId}).catch(() => {});
    toast("已取消上传");
  }

  async function commitImport() {
    const cur = importer;
    if (!cur?.report?.upload_id) return;
    cur.phase = "committing";
    cur.error = "";
    drawImportBay();
    try {
      const payload = {uid:cur.uid, site:cur.siteId, upload_id:cur.report.upload_id, confirmed:true};
      const tick = ++version;
      const next = await rpc("import_commit", payload);
      if (tick === version) {
        importer = null;
        await transition(() => {
          remember();
          stale = false;
          state = next;
          uid = instance()?.id || state.instances[0]?.id;
          render();
        });
      }
      toast("已导入站点包并对齐域名，可核验启用");
    } catch (err) {
      const failedUpId = cur.report?.upload_id || cur.uploadId;
      cur.phase = "pick";
      cur.uploadId = "";
      cur.report = null;
      cur.error = err instanceof Error ? err.message : "导入结果未确认，请重新检查分站状态";
      drawImportBay();
      if (failedUpId) rpc("import_cancel", {uid:cur.uid, site:cur.siteId, upload_id:failedUpId}).catch(() => {});
    }
  }

  function reportCopy(trigger, ok) {
    const tip = trigger.nextElementSibling;
    clearTimeout(copyTimers.get(trigger));
    delete trigger.dataset.copied;
    delete trigger.dataset.failed;
    if (tip) tip.textContent = "";
    void trigger.offsetWidth;
    trigger.dataset[ok ? "copied" : "failed"] = "1";
    let msg = ok ? "已复制" : "复制受限";
    if (msg === lastCopyAnnounce) msg += "\u00A0";
    lastCopyAnnounce = msg;
    if (tip) requestAnimationFrame(() => { if (tip.isConnected) tip.textContent = msg; });
    copyTimers.set(trigger, setTimeout(() => {
      if (trigger.isConnected) {
        delete trigger.dataset.copied;
        delete trigger.dataset.failed;
      }
      if (tip?.isConnected) tip.textContent = "";
    }, 1600));
  }

  async function perform(action, id, trigger) {
    const c = context();
    switch (action) {
      case "close": close(); return;
      case "confirm": return modalAction?.();
      case "filter": return transition(() => { c.filter = id; c.open.clear(); c.scroll = 0; render(); });
      case "reset": return transition(() => { c.filter = "all"; c.open.clear(); c.query = ""; c.scroll = 0; render(); });
      case "expand": return expandSite(id);
      case "copy": {
        const valueNode = trigger.closest(".copy-wrap")?.previousElementSibling || trigger.previousElementSibling;
        const text = trigger.dataset.copy ?? valueNode?.textContent ?? "";
        let copied = false;
        try {
          if (navigator.clipboard?.writeText) {
            await navigator.clipboard.writeText(text);
            copied = true;
          }
        } catch {}
        if (!copied) {
          const prevFocus = document.activeElement;
          const ta = document.createElement("textarea");
          ta.value = text;
          ta.setAttribute("readonly", "");
          ta.style.cssText = "position:fixed;top:-9999px;left:-9999px;opacity:0;";
          (dialogOpen() ? dialog : root).appendChild(ta);
          ta.select();
          try { copied = document.execCommand("copy"); }
          catch {}
          finally {
            ta.remove();
            prevFocus?.focus?.({preventScroll:true});
          }
        }
        reportCopy(trigger, copied);
        if (!copied) {
          if (valueNode) {
            const range = document.createRange(); range.selectNodeContents(valueNode);
            const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
          }
          toast("复制受限，请手动复制", true);
        }
        return;
      }
      case "recheckSite": {
        const site = instance().sites.find(s => s.id === id);
        if (state.writable && site?.todo) await refresh("recheck_site", {uid, site:id});
        else await refresh();
        if (!site?.todo && filtered().some(s => s.id === id)) await expandSite(id, true);
        return;
      }
      case "refresh": await refresh(); return toast("已刷新");
      case "drawer": return openDrawer(trigger);
      case "dismiss": return dismiss();
      case "cancelCreate": return cancelCreate();
      case "submitCreate": return submitPlan(builder.ready ? builder.rows : null);
      case "fold":
        return transition(() => {
          remember();
          if (!c.folded) c.folded = new Set();
          if (c.folded.has(id)) c.folded.delete(id); else c.folded.add(id);
          render();
        });
      case "create": return createForm();
      case "importToggle": return openImportBay(id);
      case "importClose": return closeImport();
      case "importClearSlot":
        if (importer) {
          importer[id] = null;
          importer.error = "";
          drawImportBay();
        }
        return;
      case "importReset":
        if (importer) {
          const oldId = importer.uploadId;
          importer.uploadId = "";
          importer.report = null;
          importer.error = "";
          importer.phase = "pick";
          if (oldId) rpc("import_cancel", {uid:importer.uid, site:importer.siteId, upload_id:oldId}).catch(() => {});
          drawImportBay();
        }
        return;
      case "importStart": return startImportUpload();
      case "importCommit": return commitImport();
      case "repair": return repairPreview(id);
      case "removeStale": return confirmRemoveStale(id);
      case "deleteSite": return confirmDeleteSite(id);
      case "removeLine":
        builder.edits.delete(builder.domains[id]);
        builder.domains.splice(id, 1);
        builder.lines.splice(id, 1);
        field("domains").value = builder.lines.join("\n");
        fitDomains();
        field("domains").focus({preventScroll:true});
        return queuePlan(true, 0);
      case "retryPlan": return queuePlan(true, 0);
      case "readySite": return reviewActivation([id]);
      case "readyBatch": return reviewActivation(filtered().filter(activatable).map(s => s.id));
      case "manual": if ($(".ad-drawer")) dismiss(); return modal("补录实例", input("path","Go 项目目录或程序文件","","text",'placeholder="/www/wwwroot/anqicms"') +
        input("port","监听端口",8001,"number",'min="1" max="65535"'), "核验实例", async () => {
          const config = {path:value("path"), port:Number(value("port"))};
          await refresh("discover", config);
          if (state.instances.length) manual = config;
          close();
        });
    }
  }

  async function guarded(fn, trigger=null) {
    if (busy) return;
    busy = true;
    root.setAttribute("aria-busy", "true");
    if (trigger?.isConnected) trigger.dataset.busy = "1";
    try { await fn(); }
    catch (error) { fail(error); }
    finally {
      busy = false;
      root.removeAttribute("aria-busy");
      if (trigger?.isConnected) delete trigger.dataset.busy;
    }
  }

  root.addEventListener("click", e => {
    const tip = e.target.closest(".t-icon");
    if (tip) {
      e.stopPropagation();
      tip.focus({preventScroll:true});
      showTip(tip);
      return;
    }
    const el = e.target.closest("[data-a]");
    if (el?.dataset.a === "importCancel") {
      return cancelImportUpload();
    }
    if (e.target.closest(".dropzone") && !el && e.target.tagName !== "INPUT") {
      $(".import-input", e.target.closest(".dropzone"))?.click();
      return;
    }
    if (!el || el.disabled) return;
    if (el.classList.contains("data") && window.getSelection()?.toString().trim()) return;
    const raw = el.dataset.id, id = raw !== undefined && /^\d+$/.test(raw) ? Number(raw) : raw;
    guarded(() => perform(el.dataset.a, id, el), el);
  });

  root.addEventListener("keydown", e => {
    const dz = e.target.closest(".dropzone");
    if (dz && (e.key === "Enter" || e.key === " ")) {
      e.preventDefault();
      $(".import-input", dz)?.click();
    }
  });

  root.addEventListener("dragover", e => {
    const stageEl = e.target.closest(".stage.waiting[data-stage-id]");
    if (!stageEl || !state?.writable || busy) return;
    e.preventDefault();
    stageEl.dataset.drag = "1";
    const dz = e.target.closest(".dropzone");
    if (dz) dz.dataset.drag = "1";
  });

  root.addEventListener("dragleave", e => {
    const dz = e.target.closest(".dropzone");
    if (dz && !dz.contains(e.relatedTarget)) delete dz.dataset.drag;
    const stageEl = e.target.closest(".stage.waiting[data-stage-id]");
    if (stageEl && !stageEl.contains(e.relatedTarget)) delete stageEl.dataset.drag;
  });

  root.addEventListener("drop", e => {
    const stageEl = e.target.closest(".stage.waiting[data-stage-id]");
    if (!stageEl) return;
    e.preventDefault();
    delete stageEl.dataset.drag;
    const dz = e.target.closest(".dropzone");
    if (dz) delete dz.dataset.drag;
    if (!state?.writable || busy) return;
    const sid = Number(stageEl.dataset.stageId);
    const files = e.dataTransfer?.files;
    if (!sid || !files?.length) return;
    if (importer?.siteId === sid && importer.phase === "pick") {
      classifyImportFiles(files);
    } else if (!busy) {
      guarded(() => openImportBay(sid, files), stageEl);
    }
  });

  root.addEventListener("input", e => {
    const el = e.target;
    if (builder && el === field("domains")) { fitDomains(); return queuePlan(true); }
    if (builder && el.dataset.prop) {
      const dom = builder.domains[el.dataset.index], prop = el.dataset.prop;
      if (!dom) return;
      const edits = builder.edits.get(dom) || {};
      edits[prop] = prop === "hosts" ? el.value.split(/[,，]/).map(s => s.trim()) : el.value;
      builder.edits.set(dom, edits);
      if (prop !== "scheme") (el.closest(".compound") || el).dataset.edited = "1";
      return queuePlan(false);
    }
    if (el === field("query") && !e.isComposing) {
      context().query = el.value;
      context().scroll = 0;
      render();
    }
  });

  root.addEventListener("compositionend", e => {
    if (e.target === field("query")) {
      context().query = e.target.value;
      context().scroll = 0;
      render();
    }
  });

  root.addEventListener("change", e => {
    if (e.target.classList?.contains("import-input")) {
      if (e.target.files?.length) classifyImportFiles(e.target.files);
      e.target.value = "";
      return;
    }
    if (e.target === field("instance")) {
      if (busy || builder || importer) { e.target.value = uid; return; }
      transition(() => { remember(); uid = e.target.value; render(); });
    }
  });

  async function boot() {
    const session = await rpc("bootstrap");
    csrf = session.csrf;
    if (session.version) root.dataset.backendVersion = session.version;
    await refresh();
    booted = true;
    let returnTimer;
    const onReturn = () => {
      clearTimeout(returnTimer);
      returnTimer = setTimeout(async () => {
        const idle = () => root.isConnected && !document.hidden && !busy && !dialogOpen() && !builder && !importer && !$(".ad-drawer") &&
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
          await transition(() => {
            if (!idle() || current !== uid || tick !== version) return;
            remember(); stale = false; state = next; render();
          });
        } catch {
          if (idle() && current === uid && tick === version) {
            await transition(() => { remember(); stale = true; render(); });
          }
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
