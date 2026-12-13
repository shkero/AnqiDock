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
  assert.equal(await p.locator(".grid.data").first().evaluate(el => el.offsetHeight), 38);
  assert.equal(await p.locator(".grid.data.problem").count(), 1);
  assert((await p.locator(".grid.data").first().innerText()).includes("缺少反代"));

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

  await p.locator(".grid.data").first().click();
  await click(p, "repair");
  await apply(p);
  assert.equal(await p.locator(".grid.data.problem").count(), 0);

  await click(p, "create");
  await p.fill("#ad-domains", "新站.cn\nshop.demo.com.cn");
  await visible(p, "#ad-db-1");
  assert.equal(await p.inputValue("#ad-db-1"), "shop_demo_com_cn");
  await p.fill("#ad-db-0", "shop_demo_com_cn");
  await waitText(p, "2 行需修改");
  assert(await act(p, "confirm").isDisabled());

  await p.fill("#ad-db-0", "custom_abc");
  await p.fill("#ad-domains", "shop.demo.com.cn\n新站.cn");
  await p.waitForFunction(() => document.querySelector("#ad-db-1")?.value === "custom_abc");
  await p.fill("#ad-domains", "shop.demo.com.cn\nnew.demo.cn");
  await waitText(p, "未匹配的手改项");
  assert(await act(p, "confirm").isDisabled());
  await click(p, "adopt");
  await p.waitForFunction(() => document.querySelector("#ad-db-1")?.value === "custom_abc");
  await shot(p, "create");
  await apply(p);
  await waitText(p, "等待导入");
  await visible(p, ".ad-kv");
  assert.equal(await p.locator(".grid.data").count(), 2);
  await shot(p, "prepared");

  await click(p, "history");
  for (const fmt of ["json", "csv"]) {
    const [file] = await Promise.all([p.waitForEvent("download"), click(p, fmt)]);
    assert.equal(file.suggestedFilename(), "anqidock-audit." + fmt);
    const text = fs.readFileSync(await file.path(), "utf8");
    if (fmt === "csv") assert(text.startsWith("\ufeffseq,ts,instance,"));
    else assert(JSON.parse(text).some(r => r.step === "prepare" && r.phase === "verified"));
    assert(!["/www/wwwroot/", "password", "token_secret", "SELECT "].some(s => text.includes(s)));
    await file.delete();
  }
  await click(p, "close");

  await p.reload();
  await visible(p, ".grid.data");
  assert.equal(await p.locator(".grid.data:has-text('待导入')").count(), 2);
  assert.equal(await p.locator(".grid.data").count(), 28);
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
  await click(p, "evidence");
  await waitText(p, "<b>原样文本</b>");
  await click(p, "close");

  await click(p, "create");
  await p.fill("#ad-domains", "test.cn");
  await waitText(p, "全机占用未核实");
  await visible(p, "#ad-db-0");
  const rect = await p.locator("dialog").boundingBox();
  assert(Math.abs(rect.x + rect.width / 2 - 610) < 1 && Math.abs(rect.y + rect.height / 2 - 400) < 1);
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
  assert.equal(await p.locator(".data:has-text('待导入')").count(), 3);
  await p.locator(".grid.data .domain").first().click();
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
  await p.locator('.data:has-text("地址不符") .operate').click();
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
  assert.equal(await p.locator(".grid.data").count(), 1);
  assert.deepEqual(fs.readFileSync(samples[1].wrong_db), fs.readFileSync(samples[1].db_file));

  stageDb(samples[1], "good_db");
  await click(p, "recheckSite"); await ready(p);
  await click(p, "readySite"); await ready(p);
  await apply(p);
  await waitText(p, "当前没有待办");
  assert.equal(actions.filter(x => x === "activate").length, 2);
  for (const row of samples) assert.deepEqual(fs.readFileSync(row.good_db), fs.readFileSync(row.db_file));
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
  await p.waitForFunction(() => !document.querySelector("dialog [data-a=confirm]").disabled);
  assert.equal(await p.evaluate(() => document.activeElement.id), "ad-db-19");
  const geometry = await p.evaluate(() => {
    const bounds = s => document.querySelector(s).getBoundingClientRect();
    const body = document.querySelector("dialog .body");
    return [bounds("dialog").top, bounds("dialog").bottom, bounds("dialog .body").bottom,
      bounds("dialog [data-a=confirm]").top, body.scrollTop, body.clientWidth - body.scrollWidth];
  });
  assert(geometry[0] >= 18 && geometry[1] <= 522 && geometry[2] < geometry[3] && geometry[4] > 0 && geometry[5] === 0, geometry);
  await shot(p, "short-dialog");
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
  await click(p, "recheckSite"); await ready(p);
  await p.locator(".grid.data .domain").nth(25).click();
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
  await p.waitForFunction(() => !document.querySelector("dialog [data-a=confirm]").disabled);
  assert.equal(await p.inputValue("#ad-db-0"), "override_2");
  await p.keyboard.press("Escape");

  await p.setViewportSize({width:390, height:844});
  await shot(p, "mobile-sites");
  assert(await p.evaluate(() => document.body.scrollWidth <= innerWidth));
  await p.close();
}

(async () => {
  fs.mkdirSync("dist/qa", {recursive:true});
  const browser = await chromium.launch();
  try {
    await localOperations(browser);
    console.log("Single-host list, instance switch, proxy repair, creation, audit export and reload passed");
    await panelReadOnly(browser);
    console.log("Read-only panel bridge, CSRF, manual discovery, unknown DB and preview dialog passed");
    await prepareAndEnable(browser);
    console.log("External import, focus return, address drift pause and batch/single activation passed");
    await compactAndLatency(browser);
    console.log("Short dialog geometry, scroll recovery, out-of-order plan guard and mobile layout passed");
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
