const assert = require("node:assert/strict");
const fs = require("node:fs");
const {chromium} = require("playwright");

const url = process.env.LAB_URL;
const errors = [];
const act = (page, id) => page.locator('[data-a="' + id + '"]').first();
const click = async (p, id) => act(p, id).click();
const ready = p => p.locator('#anqidock[aria-busy="true"]').waitFor({state:"hidden"});
const apply = async page => { await click(page, "confirm"); await ready(page); };
const saved = async p => p.evaluate(() => [localStorage.length, sessionStorage.length]);
const shot = (p, name) => p.screenshot({path:"dist/qa/" + name + ".png", fullPage:true});
const visible = (p, selector) => p.locator(selector).first().waitFor({state:"visible"});
const waitText = (p, text) => p.getByText(text, {exact:false}).first().waitFor({state:"visible"});

const start = async browser => {
  const p = await browser.newPage({viewport:{width:1280, height:820}});
  p.setDefaultTimeout(7500);
  p.on("pageerror", e => errors.push(e.message));
  await p.goto(url + "/");
  await visible(p, ".grid.data");
  return p;
};

async function localOperations(browser) {
  const p = await start(browser);
  assert.equal(await p.locator(".grid.data").count(), 26);
  assert.equal(await p.locator(".telemetry .i").count(), 78);
  assert.equal(await p.locator(".telemetry .t-icon.bad").count(), 1);
  assert.equal(await p.locator(".grid.data").first().locator(".telemetry").innerText(), "");
  assert.equal(await p.locator(".grid.data").nth(2).locator(".telemetry").innerText(), "");
  assert.equal(await p.locator(".staging,header.top,#ad-range").count(),0);
  for (const glyph of [".glyph-globe", ".glyph-database", ".glyph-folder"]) {
    assert.equal(await p.locator(".telemetry " + glyph).evaluateAll(els=>new Set(els.map(el=>Math.round(el.getBoundingClientRect().x))).size),1);
  }
  const faultIcon = p.locator(".grid.data").first().locator(".t-icon.bad");
  assert.equal(await faultIcon.getAttribute("data-tip"), "反代：缺少宝塔反代");
  await faultIcon.hover();
  assert((await faultIcon.evaluate(el => getComputedStyle(el, "::after").content)).includes("缺少宝塔反代"));
  await shot(p, "01-default-hover");
  await p.mouse.move(0, 0);
  assert.equal(await p.locator(".grid.data.problem").count(), 1);
  assert((await p.locator(".grid.data").first().locator(".operate").innerText()).includes("补建反代"));

  await p.locator("#ad-query").fill("yunting");
  assert.equal(await p.locator(".grid.data").count(), 1);
  await p.fill("#ad-query", "");

  await p.locator('[data-a="filter"][data-id=bad]').click();
  assert.equal(await p.locator(".grid.data").count(), 1);
  await p.locator('[data-a="filter"][data-id=all]').click();

  const scroller = p.locator(".scroller");
  await scroller.evaluate(el => el.scrollTop = 150);
  const first = await p.locator("#ad-instance").inputValue();
  await p.selectOption("#ad-instance", {index:1});
  await p.selectOption("#ad-instance", first);
  assert.equal(await scroller.evaluate(el => el.scrollTop), 150);
  await scroller.evaluate(el => el.scrollTop = 0);

  await click(p,"create");
  await p.fill("#ad-domains","asdf.cc");
  await visible(p,"#ad-db-0");
  await click(p,"submitCreate"); await ready(p);
  await visible(p,".stage.waiting");
  await p.locator(".toast").waitFor({state:"hidden"});
  await shot(p,"01-default");
  await p.locator(".grid.data").nth(2).click();
  assert.equal(await p.locator(".inset section").count(),4);
  await shot(p,"03-detail");
  await p.locator(".grid.data").nth(3).click();
  assert.equal(await p.locator(".inset").count(),1);
  await p.locator(".grid.data").nth(3).click();
  await click(p,"create");
  await p.fill("#ad-domains","abc.com\nts.abc.com");
  await visible(p,"#ad-db-1");
  assert.deepEqual(await p.locator(".remark").allTextContents(),["abc.com","ts.abc.com"]);
  assert.equal(await p.locator(".compound span").first().innerText(),"/www/wwwroot/");
  assert.equal(await p.locator("dialog[open]").count(),0);
  assert(await p.locator(".compound span").first().evaluate(el=>el.offsetHeight<24));
  await shot(p,"02-create");
  await click(p,"cancelCreate");
  assert.equal(await p.evaluate(()=>document.activeElement.dataset.a),"create");

  await click(p, "repair");
  await apply(p);
  assert.equal(await p.locator(".grid.data.problem").count(), 0);

  await click(p, "create");
  await p.fill("#ad-domains", "新站.cn\nshop.demo.com.cn");
  await visible(p, "#ad-db-1");
  assert.equal(await p.inputValue("#ad-db-1"), "shop_demo_com_cn");
  await p.fill("#ad-db-0", "shop_demo_com_cn");
  await waitText(p, "2 行需修改");
  assert(await act(p, "submitCreate").isDisabled());

  await p.fill("#ad-db-0", "custom_abc");
  await p.fill("#ad-domains", "shop.demo.com.cn\n新站.cn");
  await p.waitForFunction(() => document.querySelector("#ad-db-1")?.value === "custom_abc");
  await p.fill("#ad-domains", "shop.demo.com.cn\nnew.demo.cn");
  await waitText(p, "未匹配的手改项");
  assert(await act(p, "submitCreate").isDisabled());
  await click(p, "adopt");
  await p.waitForFunction(() => document.querySelector("#ad-db-1")?.value === "custom_abc");
  await click(p,"submitCreate"); await ready(p);
  await waitText(p,"等待导入");
  assert.equal(await p.locator(".stage").count(),3);
  await click(p,"fold");
  assert(await p.locator(".progress").first().isHidden());
  await click(p,"fold");
  await p.locator(".tools [data-a=drawer]").click();
  await visible(p,"aside.ad-drawer");
  assert.equal(await p.locator(".topology>div").count(),3);
  await waitText(p,"空库 custom_abc");
  await waitText(p,"恢复 :8001");
  assert.equal(await p.locator(".ad-drawer [data-a=csv],.ad-drawer [data-a=json]").count(),0);
  await p.keyboard.press("Escape");
  assert.equal(await p.evaluate(()=>document.activeElement.dataset.a),"drawer");
  await p.locator(".toast").waitFor({state:"hidden"});
  await click(p,"drawer");
  await p.locator(".ad-drawer").evaluate(el=>Promise.all(el.getAnimations().map(a=>a.finished)));
  await shot(p,"04-drawer");
  await p.locator(".scrim").click({position:{x:10,y:10}});
  assert.equal(await p.locator(".ad-drawer").count(),0);

  await p.reload();
  await visible(p, ".grid.data");
  assert.equal(await p.locator(".stage.waiting").count(), 3);
  assert.equal(await p.locator(".grid.data").count(), 26);
  assert.deepEqual(await saved(p), [0, 0]);
  await p.close();
}

async function panelReadOnly(browser) {
  const p = await browser.newPage({viewport:{width:1220, height:800}});
  p.setDefaultTimeout(7500);
  p.on("pageerror", e => errors.push(e.message));
  const calls = [];
  const csrf = "local-panel-fixture", notice = "实机写入待解锁";
  const sites = [{
    id:3, domain:"locked.example.cn", db:"tenant", root:"/www/wwwroot/tenant",
    template:"default", hosts:["locked.example.cn"], checks:["ok","unknown","unknown","ok"],
    protected:true, bad:false, unknown:true, issues:["子库读取无权限"], protect_reasons:["核对失败"],
  }];

  await p.route("**/fixture-panel", route => route.fulfill({
    contentType:"text/html; charset=utf-8",
    body:'<!doctype html><meta charset="utf-8"><script>window.jQuery={ajaxSettings:{headers:{"x-http-token":"fixture-panel-token"}}}</script>' +
      '<style>*{margin:0;padding:0}.layui-layer-page{position:fixed}</style><div class="layui-layer-page"><div class="layui-layer-content">' +
      fs.readFileSync("anqidock/index.html", "utf8") + "</div></div>",
  }));
  await p.route("**/plugin?*", async route => {
    const req = route.request(), form = new URLSearchParams(req.postData());
    const op = form.get("op"), data = JSON.parse(form.get("payload"));
    calls.push([op, data]);
    assert.equal(req.method(), "POST");
    assert.equal(req.headers()["x-anqidock"], "1");
    assert.equal(req.headers()["x-http-token"], "fixture-panel-token");
    if (op !== "bootstrap") assert.equal(req.headers()["x-anqidock-csrf"], csrf);
    const instance = {id:"verified", name:"anqi", port:8001, running:true, sites};
    const content = {
      mode:"panel", writable:false, notice, inspected:123, jobs:[], windows:[],
      evidence:["未验证的面板记录 <b>原样文本</b>"], instances:op === "discover" ? [instance] : [],
    };
    if (op === "plan") {
      assert.equal(data.path, "/www/wwwroot/demo");
      assert.equal(data.port, 8001);
      content.rows = [{domain:"www.test.cn", scheme:"https", hosts:["test.cn","www.test.cn"], db:"test_cn", dir:"test.cn", errors:[], fields:{}}];
      content.notice = "仅预览 · 全机占用未核实";
    }
    await route.fulfill({json:{ok:true, data:op === "bootstrap" ? {csrf} : content}});
  });

  await p.goto(url + "/fixture-panel");
  await waitText(p, "未找到可核实的实例");
  await click(p, "manual");
  await p.fill("#ad-path", "/www/wwwroot/demo");
  await apply(p);
  assert.equal(await p.locator(".grid.data.problem").count(), 0);
  await click(p, "expand");
  await waitText(p, "子库读取无权限");
  assert.equal(await p.locator("[data-a=repair]").count(), 0);
  await click(p, "drawer");
  await waitText(p, "<b>原样文本</b>");
  assert.equal(await p.locator(".evidence b").count(),0);
  await p.locator(".ad-drawer button").first().click();

  await click(p, "create");
  await p.fill("#ad-domains", "test.cn");
  await waitText(p, "全机占用未核实");
  await visible(p, "#ad-db-0");
  assert.equal(await p.locator("dialog[open],[data-a=submitCreate]").count(),0);
  await shot(p, "panel-preview");
  assert.equal(await p.locator("[data-a=confirm]").count(), 0);
  await p.keyboard.press("Escape");
  assert.equal(await p.evaluate(() => document.activeElement.dataset.a), "create");
  assert.deepEqual(calls.map(entry => entry[0]), ["bootstrap", "state", "discover", "plan"]);
  assert.deepEqual(await saved(p), [0, 0]);
  await p.close();
}

async function prepareAndEnable(browser) {
  const p = await start(browser);
  const samples = JSON.parse(process.env.OPERATOR_SAMPLES);
  const actions = [];
  p.on("request", req => {
    if (req.url().endsWith("/rpc/local")) actions.push(req.postDataJSON().op);
  });
  await p.selectOption("#ad-instance", {index:1});
  await p.locator("[data-a=filter][data-id=todo]").click();
  assert.equal(await p.locator(".stage.waiting").count(), 3);
  await p.locator(".stage [data-a=recheckSite]").first().focus();
  const first = await p.evaluate(() => document.activeElement.id);

  const stageDb = (row, srcKey) => fs.copyFileSync(row[srcKey], row.db_file);
  for (const row of samples) {
    fs.mkdirSync(row.root + "/template/default", {recursive:true});
    fs.mkdirSync(row.root + "/public/static", {recursive:true});
    fs.writeFileSync(row.root + "/template/default/index.html", "<main>template</main>");
    fs.writeFileSync(row.root + "/public/static/site.css", "/* demo */");
    stageDb(row, "good_db");
  }

  await p.evaluate(() => window.dispatchEvent(new Event("focus")));
  await waitText(p, "批量启用 3");
  assert.equal(await p.evaluate(() => document.activeElement.id), first);
  assert.equal(actions.filter(x => x === "activate").length, 0);

  stageDb(samples[1], "wrong_db");
  await click(p, "readyBatch"); await ready(p);
  await waitText(p, "库内地址");
  assert(await act(p, "confirm").isDisabled());
  await p.keyboard.press("Escape");
  await waitText(p, "地址不符");
  assert.equal(await p.locator(".stage.mismatch [data-a=readySite]").count(),0);
  await waitText(p, "https://local.example.cn");
  await shot(p, "mismatch");

  stageDb(samples[1], "good_db");
  await click(p, "recheckSite"); await ready(p);
  await waitText(p, "批量启用 3");

  stageDb(samples[1], "wrong_db");
  await click(p, "readyBatch"); await ready(p);
  await waitText(p, "库内地址");
  await p.locator('.ad-activate[value="' + samples[1].id + '"]').uncheck();
  assert.equal(await act(p, "confirm").innerText(), "启用 2 站");
  await shot(p, "activation");
  await apply(p);
  await waitText(p, "已启用 2 站");
  assert.equal(await p.locator(".stage.mismatch").count(), 1);
  assert.deepEqual(fs.readFileSync(samples[1].wrong_db), fs.readFileSync(samples[1].db_file));

  stageDb(samples[1], "good_db");
  await click(p, "recheckSite"); await ready(p);
  await click(p, "readySite"); await ready(p);
  await apply(p);
  await waitText(p, "当前没有待办");
  assert.equal(actions.filter(x => x === "activate").length, 2);
  assert.equal(await p.locator(".staging").count(),0);
  await click(p,"drawer");
  await waitText(p,"写入主库并刷新实例");
  assert.equal(await p.locator(".ad-drawer li").first().locator(".tag").innerText(),"已启用");
  for (const row of samples) assert.deepEqual(fs.readFileSync(row.good_db), fs.readFileSync(row.db_file));
  await p.keyboard.press("Escape");

  // Verify deleted-in-Baota residual main-DB record detection & 1-click confirmed cleanup
  await p.locator("[data-a=filter][data-id=bad]").click();
  assert.equal(await p.locator(".grid.data").count(), 1);
  const staleRow = p.locator(".grid.data").first();
  assert((await staleRow.locator(".domain").innerText()).includes("site126.example.com"));
  assert((await staleRow.locator(".domain .tag.bad").innerText()).includes("残留记录"));
  assert.equal(await staleRow.locator(".t-icon.bad").first().getAttribute("data-tip"), "反代：宝塔站点已删除");
  assert((await staleRow.locator(".operate").innerText()).includes("移除记录"));
  await p.locator(".toast").waitFor({state:"hidden"});
  await staleRow.click();
  await waitText(p, "主库残留未清理");
  assert.equal(await p.locator(".inset [data-a=removeStale]").count(), 1);
  await shot(p, "05-stale-detail");
  await staleRow.locator("[data-a=removeStale]").click();
  await waitText(p, "移除主库残留记录");
  await waitText(p, "site126_example_com");
  await shot(p, "06-stale-modal");
  await apply(p);
  await waitText(p, "已移除残留记录");
  assert.equal(await p.locator(".grid.data").count(), 0);
  await click(p, "drawer");
  await waitText(p, "清理残留");
  await waitText(p, "已从主库移除残留登记");
  assert.equal(await p.locator(".ad-drawer li").first().locator(".tag").innerText(), "已清理");
  await p.close();
}

async function compactAndLatency(browser) {
  const p = await start(browser);
  assert(!/web-01|127\.0|主机|设备/.test(await p.locator("body").innerText()));
  await p.setViewportSize({width:800, height:540});
  await p.addStyleTag({content:"*{margin:0;padding:0}"});
  await click(p, "create");
  const many = Array.from({length:20}, (_, i) => "bulk" + i + ".example.cn").join("\n");
  await p.fill("#ad-domains", many);
  await visible(p, "#ad-db-19");
  await p.locator("#ad-db-19").focus();
  await p.keyboard.press("End");
  await p.keyboard.type("_ok");
  await p.waitForFunction(() => !document.querySelector("[data-a=submitCreate]").disabled);
  assert.equal(await p.evaluate(() => document.activeElement.id), "ad-db-19");
  const geometry = await p.evaluate(() => {
    const bounds = s => document.querySelector(s).getBoundingClientRect();
    const body = document.querySelector("#ad-preview");
    return [bounds(".workbench").top, bounds(".workbench").bottom, bounds("#ad-preview").bottom,
      bounds("[data-a=submitCreate]").top, body.scrollTop, body.clientWidth - body.scrollWidth];
  });
  assert(geometry[0] >= 0 && geometry[1] <= 540 && geometry[2] < geometry[3] && geometry[4] > 0 && geometry[5] === 0, geometry);
  await shot(p, "short-workbench");
  await p.keyboard.press("Escape");

  const list = p.locator(".scroller");
  await list.evaluate(el => el.scrollTop = el.scrollHeight);
  const original = await list.evaluate(el => el.scrollTop);
  await p.locator(".grid.data .domain").last().click();
  assert(await p.evaluate(() => {
    const box = document.querySelector(".scroller").getBoundingClientRect();
    const top = document.querySelector(".expanded").getBoundingClientRect().top;
    return top >= box.top - 1 && top < box.bottom;
  }));
  await p.locator(".inset [data-a=recheckSite]").click(); await ready(p);
  await p.locator(".grid.data .domain").nth(25).click();
  assert.equal(await list.evaluate(el => el.scrollTop), original);

  await click(p, "create");
  let release, started, finish;
  const delayed = new Promise(r => release = r), pending = new Promise(r => started = r), sent = new Promise(r => finish = r);
  await p.route("**/rpc/local", async route => {
    const {op, data} = route.request().postDataJSON();
    if (op !== "plan" || data.items[0].url !== "old.demo.cn") return route.continue();
    const response = await route.fetch();
    started();
    await delayed;
    await route.fulfill({response});
    finish();
  });
  await p.fill("#ad-domains", "old.demo.cn");
  await pending;
  await p.fill("#ad-domains", "new.demo.cn");
  await visible(p, "#ad-db-0");
  release(); await sent;
  await p.waitForLoadState("networkidle");
  assert.equal(await p.inputValue("#ad-db-0"), "new_demo_cn");

  await p.fill("#ad-domains", "dup.cn\nwww.dup.cn");
  await waitText(p, "2 行需修改");
  await p.fill("#ad-db-1", "override_2");
  await p.waitForFunction(() => document.querySelector("#ad-action-note").textContent === "2 行需修改");
  await click(p, "removeLine");
  await p.waitForFunction(() => !document.querySelector("[data-a=submitCreate]").disabled);
  assert.equal(await p.inputValue("#ad-db-0"), "override_2");
  await p.keyboard.press("Escape");

  await p.setViewportSize({width:390, height:844});
  assert.equal(await p.locator(".workbench").count(),0);
  await list.evaluate(el=>el.scrollTop=0);
  await shot(p, "mobile-sites");
  const fits = () => p.evaluate(() => document.body.scrollWidth <= innerWidth &&
    [...document.querySelectorAll(".wrap,.staging,.scroller,.workbench,#ad-preview,.ad-drawer")].every(el=>el.scrollWidth<=el.clientWidth+1));
  assert(await fits());
  await click(p,"drawer");
  await p.locator(".ad-drawer").evaluate(el=>Promise.all(el.getAnimations().map(a=>a.finished)));
  assert(await fits());
  await p.keyboard.press("Escape");
  await click(p,"create");
  await p.fill("#ad-domains","abc.com");
  await visible(p,"#ad-dir-0");
  assert(await fits());
  await p.close();
}

(async () => {
  fs.mkdirSync("dist/qa", {recursive:true});
  const browser = await chromium.launch();
  try {
    await localOperations(browser);
    console.log("Single-host list, instance switch, proxy repair, creation, audit drawer and reload passed");
    await panelReadOnly(browser);
    console.log("Read-only panel bridge, CSRF, manual discovery, unknown DB and inline preview passed");
    await prepareAndEnable(browser);
    console.log("External import, focus return, address drift pause and batch/single activation passed");
    await compactAndLatency(browser);
    console.log("Short workbench geometry, scroll recovery, out-of-order plan guard and mobile layout passed");
    assert.deepEqual(errors, []);
  } catch (err) {
    for (const [i, page] of browser.contexts().flatMap(c => c.pages()).entries()) {
      console.error("Page", i, "alerts:", await page.locator("[role=alert]:visible,.toast:visible").allTextContents());
      await shot(page, "error" + i);
    }
    console.error(errors);
    throw err;
  } finally {
    await browser.close();
  }
})().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
