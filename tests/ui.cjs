const assert = require("node:assert/strict");
const fs = require("node:fs");
const {chromium} = require("playwright");

const url=process.env.LAB_URL;
const errors=[];
const act=(page,id)=>page.locator('[data-a="'+id+'"]').first();
const click=async(p,id)=>act(p,id).click();
const ready=p=>p.locator('#anqidock[aria-busy="true"]').waitFor({state:"hidden"});
const apply=async(page)=>{await click(page,"confirm");await ready(page);};
const saved=async(p)=>p.evaluate(()=>[localStorage.length,sessionStorage.length]);
const shot=(p,name)=>p.screenshot({path:"dist/qa/"+name+".png",fullPage:true});
const visible=(p,selector)=>p.locator(selector).first().waitFor({state:"visible"});
const waitText=(p,text)=>p.getByText(text,{exact:false}).first().waitFor({state:"visible"});
const start=async(browser,receiver=false)=>{
  const p=await browser.newPage({viewport:{width:1280,height:820}});
  p.setDefaultTimeout(7500);
  p.on("pageerror",e=>errors.push(e.message));
  await p.goto(url+(receiver?"/target":"/"));
  await visible(p,receiver?"#ad-quota":".grid.data");
  return p;
};
async function ticket(p) {
  await click(p,"issue");await apply(p);
  const code=await p.locator(".secret").innerText();
  assert.equal(code.length,43);
  await click(p,"close");
  assert(!((await p.locator("body").innerText()).includes(code)));
  assert.deepEqual(await saved(p),[0,0]);
  return code;
}
async function selectSites(p) {
  assert.equal(await p.locator(".grid.data").count(),26);
  assert.equal(await p.locator(".grid.data").first().evaluate(el=>el.offsetHeight),38);
  assert.equal(await p.locator(".grid.data.problem").count(),2);
  const top=await p.locator(".grid.data").first().innerText();
  assert(top.includes("缺少反代"));
  await p.locator(".grid.data").first().click();
  assert.equal(await p.locator(".pick:checked").count(),0);
  await click(p,"expand");
  await p.locator(".pick").nth(2).check();
  await p.locator(".pick").nth(5).check();
  await waitText(p,"已选 2 站");
  await shot(p,"sites");
  await p.locator("#ad-query").fill("yunting");
  await waitText(p,"筛选外 2 站");
  await p.check("#ad-all");
  await waitText(p,"已选 3 站");
  await p.uncheck("#ad-all");
  await p.fill("#ad-query","");
  await p.locator('[data-a="filter"][data-id=bad]').click();
  assert.equal(await p.locator(".grid.data").count(),2);
  assert(await p.locator("#ad-all").isDisabled());
  await p.locator('[data-a="filter"][data-id=all]').click();
  const scroller=p.locator(".scroller");
  await scroller.evaluate(el=>el.scrollTop=150);
  const first=await p.locator("#ad-instance").inputValue();
  await p.selectOption("#ad-instance",{index:1});
  assert.equal(await p.locator(".pick:checked").count(),0);
  await p.fill("#ad-query","site115");
  await p.locator(".pick").first().check();
  await p.selectOption("#ad-instance",first);
  assert.equal(await p.locator(".pick:checked").count(),2);
  assert.equal(await scroller.evaluate(el=>el.scrollTop),150);
  await click(p,"migrate");
  assert.equal(await p.locator(".manifest tbody tr").count(),2);
  assert.equal(await p.locator(".summary").count(),0);
  await click(p,"sites");
  assert.equal(await scroller.evaluate(el=>el.scrollTop),150);
  await click(p,"clear");
  await p.locator(".pick").nth(2).check();
  await click(p,"migrate");
}
async function endToEnd(browser) {
  let p=await start(browser);
  const target=await start(browser,true);
  const calls=[];
  p.on("request",req=>{if(req.method()==="POST") calls.push(req.postDataJSON());});
  await selectSites(p);
  const code=await ticket(target);
  await p.fill("#ad-code",code);
  await click(p,"pair");await ready(p);
  await visible(p,".board");
  assert.equal(await p.locator(".lane").count(),3);
  assert(!("key" in calls.find(req=>req.op==="pair").data));
  calls.length=0;
  assert((await p.locator(".summary").innerText()).includes("web-02"));
  assert(!(await p.locator("body").innerText()).includes(code));
  assert.deepEqual(await saved(p),[0,0]);
  await visible(target,'[data-a=approve]');
  assert((await target.locator(".summary").innerText()).includes("web-01"));
  await click(target,"revoke");await apply(target);
  await visible(p,"[data-a=reauth]");
  for (const page of [p,target]) assert.equal(await page.locator(".summary").count(),0);
  const nextCode=await ticket(target);
  await click(p,"reauth");
  await p.fill("#ad-code",nextCode);
  await apply(p);
  await visible(target,"[data-a=approve]:enabled");
  assert(!(await p.locator("body").innerText()).includes(nextCode));
  await click(target,"approve");await apply(target);
  await waitText(p,"确认启动");
  await click(p,"card");
  await p.fill("[data-db]","destination_only");
  await click(p,"rename");await apply(p);
  assert.equal(await act(p,"reviewPlan").innerText(),"核对计划");
  await visible(target,"[data-a=approve]:enabled");
  await waitText(target,"destination_only");
  await click(target,"approve");await apply(target);
  await waitText(p,"确认启动");
  await click(p,"reviewPlan");await apply(p);
  await p.close();
  p=await start(browser);
  await click(p,"jobs");
  await visible(p,".lane:nth-child(3) article");
  await click(p,"card");
  assert(await act(p,"cleanup").isDisabled());
  await shot(p,"accepted");
  await click(p,"enable");await apply(p);
  await visible(p,"[data-a=recheck]");
  await click(p,"recheck");
  await p.check("#ad-dns");
  await apply(p);
  await waitText(p,"再次确认清理源站");
  await apply(p);
  await waitText(p,"暂无活动迁移");
  await click(p,"history");
  await waitText(p,"已清源");
  await click(p,"close");
  for (const fmt of ["json","csv"]) {
    const [file]=await Promise.all([p.waitForEvent("download"),click(p,fmt)]);
    assert.equal(file.suggestedFilename(),"anqidock-audit."+fmt);
    const exportText=fs.readFileSync(await file.path(),"utf8");
    if (fmt==="csv") assert(exportText.startsWith("\ufeffseq,ts,job,"));
    else {
      const rows=JSON.parse(exportText);
      assert(rows.some(r=>r.step==="remove_dir" && r.phase==="verified" && r.target_site));
    }
    assert(![code,nextCode,"/www/wwwroot/","password","token_secret","SELECT "].some(s=>exportText.includes(s)));
    await file.delete();
  }
  await click(p,"sites");await ready(p);
  assert.equal(await p.locator(".grid.data").count(),25);
  await p.locator(".grid.data").first().click();
  await click(p,"repair");await apply(p);
  assert.equal(await p.locator(".grid.data.problem").count(),1);
  await click(p,"create");
  await p.fill("#ad-domains","新站.cn\nshop.demo.com.cn");
  await apply(p);
  await waitText(p,"核对建站清单");
  await apply(p);
  await waitText(p,"空白站已创建");
  await click(p,"close");
  assert.equal(await p.locator(".grid.data").count(),27);
  assert.deepEqual(await saved(p),[0,0]);
  await p.close();
  await target.close();
}
async function panelReadOnly(browser) {
  const p=await browser.newPage({viewport:{width:1220,height:800}});
  p.setDefaultTimeout(7500);
  p.on("pageerror",e=>errors.push(e.message));
  const calls=[];
  const csrf="local-panel-fixture",notice="实机写入待解锁";
  const sites=[{id:3,domain:"locked.example.cn",db:"tenant",root:"/www/wwwroot/tenant",
    template:"default",hosts:["locked.example.cn"],checks:["ok","unknown","unknown","ok"],
    eligible:false,protected:true,bad:true,issues:["子库读取无权限"],protect_reasons:["核对失败，禁止迁出"]}];
  // Exercise the plugin entry without the simulator's data-role/session attributes.
  await p.route("**/fixture-panel",route=>route.fulfill({
    contentType:"text/html; charset=utf-8",
    body:'<!doctype html><meta charset="utf-8"><script>window.jQuery={ajaxSettings:{headers:{"x-http-token":"fixture-panel-token"}}}</script>'+
      fs.readFileSync("anqidock/index.html","utf8")
  }));
  await p.route("**/plugin?*",async route=>{
    const req=route.request(), form=new URLSearchParams(req.postData());
    const op=form.get("op"),data=JSON.parse(form.get("payload"));
    calls.push([op,data]);
    assert.equal(req.method(),"POST");
    assert.equal(req.headers()["x-anqidock"],"1");
    assert.equal(req.headers()["x-http-token"],"fixture-panel-token");
    if(op!=="bootstrap") assert.equal(req.headers()["x-anqidock-csrf"],csrf);
    const instance={id:"verified",name:"anqi",port:8001,running:true,sites};
    const content={mode:"panel",writable:false,notice,inspected:123,jobs:[],windows:[],
      evidence:["未验证的面板记录 <b>原样文本</b>"],instances:op==="discover"?[instance]:[]};
    if(op==="plan") {
      assert.equal(data.path,"/www/wwwroot/demo");
      assert.equal(data.port,8001);
      content.rows=[{domain:"www.test.cn",scheme:"https",hosts:["test.cn","www.test.cn"],
        db:"test_cn",dir:"test.cn",errors:[]}];
    }
    await route.fulfill({json:{ok:true,data:op==="bootstrap"?{csrf}:content}});
  });
  await p.goto(url+"/fixture-panel");
  await waitText(p,"尚未确认 AnqiCMS 实例");
  await click(p,"manual");
  await p.fill("#ad-path","/www/wwwroot/demo");
  await apply(p);
  assert(await p.locator(".pick").isDisabled());
  assert(await p.locator("#ad-all").isDisabled());
  await click(p,"expand");
  await waitText(p,"子库读取无权限");
  assert.equal(await p.locator("[data-a=repair]").count(),0);
  await click(p,"evidence");
  await waitText(p,"<b>原样文本</b>");
  await click(p,"close");
  await click(p,"create");
  await p.fill("#ad-domains","test.cn");
  await apply(p);
  await waitText(p,"核对建站清单");
  assert.equal(await p.locator("[data-a=confirm]").count(),0);
  await click(p,"close");
  await click(p,"receive");
  assert(await act(p,"issue").isDisabled());
  assert.deepEqual(calls.map(entry=>entry[0]),["bootstrap","state","discover","plan"]);
  assert.deepEqual(await saved(p),[0,0]);
  await p.close();
}

async function layout(browser) {
  const p=await browser.newPage({viewport:{width:1280,height:820}});
  p.on("pageerror",e=>errors.push(e.message));
  p.setDefaultTimeout(5500);
  let n=3, paired=false, changed=false;
  const instances=[{id:"uid",name:"anqi",port:8001,running:true,sites:Array.from({length:26},(_,k)=>({
    id:k+2,domain:"site"+k+".example.cn",db:"site"+k,checks:["ok","ok","ok","ok"],hosts:[],issues:[],
    eligible:true,signature:"stable",bad:false
  }))}];
  function rows() {
    return Array.from({length:n},(_,i)=>{
      const lane=i<Math.ceil(n/2)?0:i<n-Math.max(1,Math.floor(n*.15))?1:2;
      return {id:i+2,lane,phase:["PREFLIGHT","IMPORTING","PENDING_CUTOVER"][lane],errors:i===0?["库名冲突"]:[],
        percent:100-i*3,source_db:"db"+i,size:200000,excluded:[],mapping:{domain:"shop"+i+".example.cn",
          db:"db"+i,root:"/www/wwwroot/shop"+i,hosts:["shop"+i+".example.cn"],port:8001,proxy_host:"shop"+i+".example.cn"}};
    });
  }
  await p.route("**/rpc/source",async route=>{
    const op=route.request().postDataJSON().op;
    const jobs=[{id:"job",rows:rows(),paired,peer:paired?"peer-verified":"should-not-show",approved:false,blocked:true}];
    if (changed) Object.assign(instances[0].sites[0],{signature:"other",eligible:false,issues:["归属变化"]});
    await route.fulfill({json:{ok:true,data:{mode:"source",instances,windows:[],jobs,writable:true,inspected:123,op}}});
  });
  await p.goto(url);
  await visible(p,".grid.data");
  assert.equal(await p.locator("#ad-instance").count(),0);
  assert(!/web-01|127\.0|should-not-show|主机|设备/.test(await p.locator("body").innerText()));
  await p.locator(".pick").first().check();
  changed=true;
  await click(p,"refresh");await ready(p);
  await waitText(p,"归属变化");
  assert(await act(p,"migrate").isDisabled());
  await click(p,"reconfirm");
  await click(p,"jobs");
  assert(!(await p.locator("body").innerText()).includes("should-not-show"));
  for (n of [3,14,15,20]) {
    paired=true;
    await p.reload();await visible(p,".grid.data");await click(p,"jobs");
    assert.equal(await p.locator("article.card").count(),n);
    assert.equal(await p.locator(".board.compact").count(),n>=15?1:0);
    assert.equal(await p.locator(".summary").count(),1);
    assert.equal(await p.locator("input[data-db]").count(),1);
  }
  assert.deepEqual(await p.locator(".lanehead .count").allTextContents(),["10","7","3"]);
  const col=p.locator(".column").first();
  await col.evaluate(el=>el.scrollTop=90);
  assert((await col.evaluate(el=>el.scrollTop))>0);
  assert.equal(await p.locator(".column").nth(1).evaluate(el=>el.scrollTop),0);
  await col.evaluate(el=>el.scrollTop=0);
  await shot(p,"lanes");
  await p.fill("#ad-taskquery","shop0");
  assert.equal(await p.locator("article.card").count(),1);
  assert.equal(await p.locator(".board.compact").count(),1);
  await p.fill("#ad-taskquery","");
  await p.setViewportSize({width:390,height:844});
  await visible(p,".tabs");
  await col.evaluate(el=>el.scrollTop=70);
  await p.locator('[data-a="lane"][data-id="2"]').click();
  assert.equal(await p.locator(".lane:visible").count(),1);
  await p.locator('[data-a="lane"][data-id="0"]').click();
  assert.equal(await col.evaluate(el=>el.scrollTop),70);
  await shot(p,"mobile-lanes");
  await click(p,"sites");
  await shot(p,"mobile-sites");
  assert(await p.evaluate(()=>document.body.scrollWidth<=innerWidth));
  await p.close();
}
(async()=>{
  fs.mkdirSync("dist/qa",{recursive:true});
  const browser=await chromium.launch();
  try {
    await endToEnd(browser);
    console.log("Revocation, new code, rename, two-host reapproval, browser close, cutover, retirement, audit downloads and creation passed");
    await panelReadOnly(browser);
    console.log("Read-only panel bridge, CSRF, discovery evidence, unknown database, locked actions passed");
    await layout(browser);
    console.log("Single/multiple instances, 3/14/15/20 site layouts and narrow screens passed");
    assert.deepEqual(errors,[]);
  } catch(err) {
    for (const [i,page] of browser.contexts().flatMap(c=>c.pages()).entries()) {
      console.error("Page",i,"visible alerts:",await page.locator('[role=alert]:visible,.toast:visible').allTextContents());
      if (!await page.locator(".secret").count()) await shot(page,"error"+i);
    }
    console.error(errors);
    throw err;
  } finally { await browser.close(); }
})().catch(err=>{console.error(err);process.exitCode=1;});
