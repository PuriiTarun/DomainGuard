import assert from "node:assert/strict";
import {test} from "node:test";
import {createHandler} from "../domain_guard/static/api/hosted-pilot.js";
import {createPreviewSandbox} from "../domain_guard/static/hosted-backend/preview-sandbox.mjs";

const DOMAIN = "domainguard-check.vercel.app";
const HOST = "preview-123.vercel.app";
const paths = ["domain_guard/hosted_probe.py","domain_guard/checks/headers.py","domain_guard/checks/redirects.py","domain_guard/validation.py"];
const probe = {domain:DOMAIN,schema_version:1,scope:"hosted-web-probe",status:"complete",addresses:["1.1.1.1"],records:{},checks:{
    https:{status:"pass",message:"Verified HTTPS",status_code:200},
    tls:{status:"pass",message:"Verified TLS",expires:"2027-01-01",days_remaining:10},
    headers:{status:"info",message:"Observed headers",findings:[]},
    redirects:{status:"info",message:"No redirect"}
}};

function response() {
    return {headers:{},code:0,body:null,setHeader(key,value){this.headers[key]=value;},status(code){this.code=code;return this;},json(body){this.body=body;return this;},end(){return this;}};
}

function request(domain=DOMAIN) {
    const body={domain};
    return {method:"POST",headers:{host:HOST,origin:"https://"+HOST,"sec-fetch-site":"same-origin","content-type":"application/json","content-length":String(Buffer.byteLength(JSON.stringify(body)))},body};
}

async function withConfig(overrides,run) {
    const config={VERCEL_ENV:"preview",VERCEL_URL:HOST,DOMAIN_GUARD_PILOT:"1",DOMAIN_GUARD_PUBLIC:undefined,DOMAIN_GUARD_PILOT_ALLOWLIST:DOMAIN,
        VERCEL:"1",DOMAIN_GUARD_INGRESS_VERIFIED:"1",DOMAIN_GUARD_QUOTA_HMAC_KEY:"ab".repeat(32),
        DOMAIN_GUARD_BUDGET_ACL_VERIFIED:"1",DOMAIN_GUARD_BUDGET_TOKEN:"budget-only-test-token",
        DOMAIN_GUARD_STAGING_REDIS_URL:"https://test.upstash.io",
        DOMAIN_GUARD_QUOTA_ACL_VERIFIED:"1",DOMAIN_GUARD_QUOTA_TOKEN:"restricted-test-token",UPSTASH_REDIS_REST_TOKEN:"different-standard-token",UPSTASH_REDIS_REST_URL:"https://test.upstash.io",...overrides};
    const prior=Object.fromEntries(Object.keys(config).map(key=>[key,process.env[key]]));
    try {
        for(const [key,value] of Object.entries(config)) value === undefined ? delete process.env[key] : process.env[key]=value;
        return await run();
    } finally {
        for(const [key,value] of Object.entries(prior)) value === undefined ? delete process.env[key] : process.env[key]=value;
    }
}

function services({quota=true,address="1.1.1.1",output=probe,workerError=false,sandboxError=false,stopError=false,
    stagingFetch=async()=>Response.json({result:1})}={}) {
    const calls={files:0,quota:0,dns:0,sandbox:0,stop:0};
    const handler=createHandler({
        stagingFetch,
        loadFiles:async()=>{calls.files++;return Object.fromEntries(paths.map(path=>[path,Buffer.from("source")]));},
        quota:()=>async()=>{calls.quota++;return quota;},
        lookup:async()=>{calls.dns++;if(address instanceof Error) throw address;return address;},
        createSandbox:async()=>{calls.sandbox++;if(sandboxError) throw new Error("Provider unavailable");return {
            currentSession:()=>({sessionId:"fixture"}),
            writeFiles:async()=>{},runCommand:async()=>({exitCode:workerError?1:0,stdout:async()=>JSON.stringify(output)}),
            stop:async()=>{
                calls.stop++;
                if(stopError) throw new Error("Cleanup unavailable");
                return {id:"fixture",status:"stopped"};
            }
        };}
    });
    return {handler,calls};
}

async function invoke(handler,req=request()) {const res=response();await handler(req,res);return res;}

test("pilot is disabled by default and always disabled in production",async()=>{
    const {handler,calls}=services();
    await withConfig({DOMAIN_GUARD_PILOT:undefined},async()=>assert.equal((await invoke(handler)).code,404));
    await withConfig({VERCEL_ENV:"production"},async()=>assert.equal((await invoke(handler)).code,404));
    assert.equal(calls.files+calls.quota+calls.dns+calls.sandbox,0);
});

test("Preview requires one canonical hostname for both capability and admission",async()=>{
    const {handler,calls}=services();
    const get={method:"GET",headers:{host:HOST,"sec-fetch-site":"same-origin"}};
    for(const value of [undefined,"","*.example.com",DOMAIN+",other.example.com"," "+DOMAIN,DOMAIN+"\n",
        DOMAIN.toUpperCase(),"https://"+DOMAIN,DOMAIN+":443","127.0.0.1","metadata.google.internal",
        "a".repeat(60)+"."+"b".repeat(60)+".org"]) {
        await withConfig({DOMAIN_GUARD_PILOT_ALLOWLIST:value},async()=>{
            assert.equal((await invoke(handler,get)).code,503);
            assert.equal((await invoke(handler)).code,503);
        });
    }
    assert.equal(calls.files+calls.quota+calls.dns+calls.sandbox,0);
});

test("only the configured pilot hostname reaches quota and returns a valid worker result",async()=>{
    const {handler,calls}=services();
    await withConfig({},async()=>{const res=await invoke(handler);assert.equal(res.code,200);assert.deepEqual(res.body,probe);});
    assert.deepEqual(calls,{files:1,quota:1,dns:1,sandbox:1,stop:1});
});

test("a configured Preview target replaces the old target even if the public flag is set",async()=>{
    const target="fixture.example.com";
    const output={...probe,domain:target};
    const {handler,calls}=services({output});
    await withConfig({DOMAIN_GUARD_PILOT_ALLOWLIST:target,DOMAIN_GUARD_PUBLIC:"1"},async()=>{
        const get={method:"GET",headers:{host:HOST,"sec-fetch-site":"same-origin"}};
        assert.equal((await invoke(handler,get)).headers["X-DomainGuard-Pilot"],target);
        for(const other of [DOMAIN,"sub."+target,target+".org"]) {
            assert.equal((await invoke(handler,request(other))).code,403);
        }
        assert.equal(calls.files+calls.quota+calls.dns+calls.sandbox,0);
        const result=await invoke(handler,request(target));
        assert.equal(result.code,200);
        assert.deepEqual(result.body,output);
    });
    assert.deepEqual(calls,{files:1,quota:1,dns:1,sandbox:1,stop:1});
});

test("malformed requests and untrusted routing headers fail before side effects",async()=>{
    const {handler,calls}=services();
    const bad=[[{...request(),method:"PUT"},405],[{...request(),body:{domain:"localhost"}},400],
        [{...request(),body:{__proto__:{domain:DOMAIN},extra:true}},400],
        [{...request(),body:{domain:DOMAIN,extra:true}},400],[{...request(),headers:{...request().headers,"content-length":"129"}},413],
        [{...request(),headers:{...request().headers,origin:"https://other.vercel.app"}},403],
        [{...request(),headers:{...request().headers,host:"other.vercel.app"}},403],
        [{...request(),headers:{...request().headers,"sec-fetch-site":"cross-site"}},403]];
    await withConfig({},async()=>{for(const [req,code] of bad) assert.equal((await invoke(handler,req)).code,code);});
    await withConfig({VERCEL_URL:"evil.example.com"},async()=>assert.equal((await invoke(handler)).code,403));
    await withConfig({VERCEL_URL:DOMAIN},async()=>assert.equal((await invoke(handler,productionRequest())).code,403));
    assert.equal(calls.files+calls.quota+calls.dns+calls.sandbox,0);
});

test("missing or unrestricted quota credentials deny admission",async()=>{
    const {handler,calls}=services();
    await withConfig({DOMAIN_GUARD_QUOTA_ACL_VERIFIED:undefined},async()=>assert.equal((await invoke(handler)).code,503));
    await withConfig({DOMAIN_GUARD_QUOTA_TOKEN:"different-standard-token"},async()=>assert.equal((await invoke(handler)).code,503));
    assert.equal(calls.quota+calls.dns+calls.sandbox,0);
});

test("Preview checks budget isolation before capability or scan admission",async()=>{
    const {handler,calls}=services();
    const get={method:"GET",headers:{host:HOST,"sec-fetch-site":"same-origin"}};
    for(const config of [
        {DOMAIN_GUARD_STAGING_REDIS_URL:undefined},
        {UPSTASH_REDIS_REST_URL:"https://inherited.upstash.io"},
        {DOMAIN_GUARD_BUDGET_ACL_VERIFIED:undefined},
        {DOMAIN_GUARD_BUDGET_TOKEN:undefined},
        {DOMAIN_GUARD_BUDGET_TOKEN:"restricted-test-token"},
        {DOMAIN_GUARD_BUDGET_TOKEN:"different-standard-token"}
    ]) {
        await withConfig(config,async()=>{
            assert.equal((await invoke(handler,get)).code,503);
            assert.equal((await invoke(handler)).code,503);
        });
    }
    assert.deepEqual(calls,{files:0,quota:0,dns:0,sandbox:0,stop:0});
});

const budget={url:"https://test.upstash.io",token:"budget-only-test-token"};

function sharedBudget() {
    const state={remaining:4,owner:"idle"};
    state.request=async(url,options)=>{
        assert.equal(url,"https://test.upstash.io");
        assert.equal(options.headers.Authorization,"Bearer budget-only-test-token");
        assert.equal(options.redirect,"error");
        const [command,script,count,key,lease,action,attempt]=JSON.parse(options.body);
        assert.equal(command,"EVAL");
        assert.match(script,/DECR/);
        assert.equal(count,"2");
        assert.equal(key,"domainguard:staging:sandbox-remaining:v1");
        assert.equal(lease,"{"+key+"}:lease");
        assert.match(attempt,/^[a-f0-9]{32}$/);
        if(action==="release" && state.owner===attempt) {
            state.owner="idle";
        } else if(action==="acquire" && state.owner==="idle" && state.remaining>0) {
            state.remaining--;
            state.owner=attempt;
        } else return Response.json({result:0});
        return Response.json({result:1});
    };
    return state;
}

test("concurrent Preview handlers admit one at a time and share four attempts across restarts",async()=>{
    const state=sharedBudget();
    const stagingFetch=state.request;
    await withConfig({},async()=>{
        const first=services({stagingFetch});
        const second=services({stagingFetch});
        const results=await Promise.all(Array.from({length:10},(_,i)=>invoke(i%2 ? first.handler : second.handler)));
        assert.equal(results.filter(result=>result.code===200).length,1);
        assert.equal(results.filter(result=>result.code===503).length,9);
        assert.equal(first.calls.sandbox+second.calls.sandbox,1);
        assert.equal(state.remaining,3);
        for(let i=0;i<3;i++) assert.equal((await invoke(services({stagingFetch}).handler)).code,200);
        assert.equal(state.remaining,0);
        const restarted=services({stagingFetch});
        assert.equal((await invoke(restarted.handler)).code,503);
        assert.equal(restarted.calls.sandbox,0);
        await assert.rejects(createPreviewSandbox({},budget,()=>assert.fail("Firewall over budget"),stagingFetch),{status:503});
    });
});

test("unconfirmed creates, stops and releases keep subsequent handlers and the firewall blocked",async()=>{
    for(const failure of ["create","stop","release"]) {
        const state=sharedBudget();
        const stagingFetch=async(url,init)=>{
            if(failure==="release" && JSON.parse(init.body)[5]==="release") throw new Error("Redis unavailable");
            return state.request(url,init);
        };
        await withConfig({},async()=>{
            const first=services({stagingFetch,sandboxError:failure==="create",stopError:failure==="stop"});
            assert.equal((await invoke(first.handler)).code,503);
            assert.equal(first.calls.sandbox,1);
            assert.notEqual(state.owner,"idle");
            const restarted=services({stagingFetch});
            assert.equal((await invoke(restarted.handler)).code,503);
            assert.equal(restarted.calls.sandbox,0);
            await assert.rejects(createPreviewSandbox({},budget,()=>assert.fail(),stagingFetch),{status:503});
            assert.equal(state.remaining,3);
        });
    }
});

test("only the original session's confirmed stop may release a staging slot",async()=>{
    for(const result of [undefined,{id:"other",status:"stopped"},{id:"fixture",status:"stopping"}]) {
        const state=sharedBudget();
        const instance=await createPreviewSandbox({},budget,async()=>({
            currentSession:()=>({sessionId:"fixture"}),stop:async()=>result
        }),state.request);
        await assert.rejects(instance.stop(),{status:503});
        assert.notEqual(state.owner,"idle");
        assert.equal(state.remaining,3);
    }
});

test("a lost release response fails the report without refunding the stopped attempt",async()=>{
    const state=sharedBudget();
    const stagingFetch=async(url,init)=>{
        const response=await state.request(url,init);
        if(JSON.parse(init.body)[5]==="release") throw new Error("Release acknowledgement lost");
        return response;
    };
    await withConfig({},async()=>{
        const first=services({stagingFetch});
        assert.equal((await invoke(first.handler)).code,503);
        assert.equal(first.calls.stop,1);
        assert.equal(state.owner,"idle");
        assert.equal(state.remaining,3);
        assert.equal((await invoke(services({stagingFetch:state.request}).handler)).code,200);
        assert.equal(state.remaining,2);
    });
});

test("budget errors never create or retry, and capability and screening never spend slots",async()=>{
    for(const reply of [
        ()=>{throw new Error("timeout");}, ()=>new Response("invalid JSON"),
        ()=>Response.json({result:1},{status:503}), ()=>Response.json({result:"1"}),
        ()=>Response.json({result:1,error:"denied"}), ()=>Response.json({result:0}),
        ()=>new Response('{"result":0,"result":1}'), ()=>new Response(" ".repeat(130)+'{"result":1}')
    ]) {
        let requests=0;
        const stagingFetch=async()=>{requests++;return reply();};
        await withConfig({},async()=>{
            const {handler,calls}=services({stagingFetch});
            assert.equal((await invoke(handler,{method:"GET",headers:{host:HOST,"sec-fetch-site":"same-origin"}})).code,204);
            assert.equal((await invoke(services({stagingFetch,quota:false}).handler)).code,429);
            assert.equal((await invoke(services({stagingFetch,address:"127.0.0.1"}).handler)).code,422);
            assert.equal(requests,0);
            assert.equal((await invoke(handler)).code,503);
            assert.equal(requests,1);
            assert.equal(calls.sandbox,0);
        });
    }
});

test("the pinned SDK sends one tagged create and holds ownership on timeout or provider error",async t=>{
    t.mock.method(globalThis,"fetch",async()=>assert.fail("Unexpected external request"));
    const {Sandbox}=await import("@vercel/sandbox");
    const options={teamId:"offline",projectId:"offline",token:"offline"};
    for(const failure of ["timeout","503","429"]) {
        const state=sharedBudget();
        const calls=[];
        const transport=async (url,init)=>{
            if(url===budget.url) return state.request(url,init);
            calls.push([new URL(url).pathname,init.method,init.redirect,JSON.parse(init.body).tags.domainguardAttempt]);
            if(failure==="timeout") throw new DOMException("Response lost","TimeoutError");
            return new Response("provider unavailable",{status:Number(failure)});
        };
        await assert.rejects(createPreviewSandbox(options,budget,opts=>Sandbox.create(opts),transport),{name:"AbortError"});
        assert.notEqual(state.owner,"idle");
        assert.deepEqual(calls,[["/api/v3/sandboxes","POST","error",state.owner]]);
        await assert.rejects(createPreviewSandbox(options,budget,()=>assert.fail(),transport),{status:503});
        assert.equal(state.remaining,3);
    }
    assert.equal(globalThis.fetch.mock.callCount(),0);
});

test("staging transport blocks session resume and other unapproved requests before dispatch",async()=>{
    const state=sharedBudget();
    const providerCalls=[];
    const api="https://vercel.com/api";
    const session=api+"/v2/sandboxes/sessions/fixture";
    let send;
    await createPreviewSandbox({},budget,async options=>{
        send=options.fetch;
        await send(api+"/v3/sandboxes",{method:"POST"});
        return {currentSession:()=>({sessionId:"fixture"})};
    },async(url,init)=>{
        if(url===budget.url) return state.request(url,init);
        providerCalls.push(url);
        return Response.json({});
    });
    for(const [method,url] of [
        ["POST",session+"/resume"],
        ["GET",api+"/v2/sandboxes/offline?resume=true"],
        ["POST",api+"/v3/sandboxes"],
        ["POST",session+"/cmd?resume=true"],
        ["GET",session+"/cmd/task?wait=true&wait=false"],
        ["GET",session+"/resume/cmd/task/logs"],
        ["POST",session+"/cmd/task/logs"],
        ["POST",session+"/extend-timeout"],
        ["GET",session+"/stop"],
        ["POST",api+"/v2/sandboxes/sessions/other/cmd"],
        ["POST",session.replace("vercel.com","other.invalid")+"/cmd"]
    ]) {
        await assert.rejects(async()=>send(url,{method}),{name:"AbortError"});
    }
    assert.deepEqual(providerCalls,[api+"/v3/sandboxes"]);
    assert.notEqual(state.owner,"idle");
    assert.equal(state.remaining,3);
});

test("the pinned SDK writes, runs, recovers interrupted output and stops the original session",async t=>{
    t.mock.method(globalThis,"fetch",async()=>assert.fail("Unexpected external request"));
    const {Sandbox}=await import("@vercel/sandbox");
    const options={teamId:"offline",projectId:"offline",token:"offline",persistent:false};
    const state=sharedBudget();
    const session={id:"fixture",memory:2048,vcpus:1,region:"offline",timeout:30000,status:"running",
        requestedAt:1,createdAt:1,updatedAt:1,cwd:"/tmp"};
    const sandbox={name:"offline",persistent:false,createdAt:1,updatedAt:1,currentSessionId:session.id,status:"running"};
    const command={id:"cmd_1",name:"python3",args:[],cwd:"/tmp",sessionId:session.id,exitCode:null,startedAt:1};
    const finished={command:{...command,exitCode:0}};
    const output={stream:"stdout",data:"offline"};
    const stream=(...chunks)=>new Response(chunks.map(chunk=>JSON.stringify(chunk)+"\n").join(""),{
        headers:{"content-type":"application/x-ndjson"}
    });
    const base="/api/v2/sandboxes/sessions/fixture";
    const calls=[];
    let interrupt=false;
    const stopping=Promise.withResolvers();
    const transport=async (url,init)=>{
        if(url===budget.url) return state.request(url,init);
        const path=new URL(url).pathname;
        calls.push([init.method,path]);
        if(path==="/api/v3/sandboxes") return Response.json({sandbox,session,routes:[]});
        if(path===base+"/fs/write") return Response.json({});
        if(path===base+"/cmd") return interrupt ? stream({command}) : stream({command},output,finished);
        if(path===base+"/cmd/cmd_1/logs") return stream(output);
        if(path===base+"/cmd/cmd_1") {
            assert.equal(new URL(url).searchParams.get("wait"),"true");
            return Response.json(finished);
        }
        assert.equal(path,base+"/stop");
        return stopping.promise;
    };
    const instance=await createPreviewSandbox(options,budget,opts=>Sandbox.create(opts),transport);
    await instance.writeFiles([{path:"fixture.py",content:Buffer.from("pass")}]);
    const normal=await instance.runCommand("python3",["fixture.py"]);
    assert.equal(await normal.stdout(),"offline");
    interrupt=true;
    const result=await instance.runCommand("python3",["fixture.py"]);
    assert.equal(result.exitCode,0);
    assert.equal(await result.stdout(),"offline");
    const pending=instance.stop();
    await assert.rejects(createPreviewSandbox(options,budget,()=>assert.fail(),transport),{status:503});
    stopping.resolve(Response.json({session:{...session,status:"stopped"}}));
    await pending;
    assert.deepEqual(calls,[
        ["POST","/api/v3/sandboxes"],["POST",base+"/fs/write"],["POST",base+"/cmd"],
        ["POST",base+"/cmd"],["GET",base+"/cmd/cmd_1/logs"],["GET",base+"/cmd/cmd_1"],["POST",base+"/stop"]
    ]);
    assert.equal(state.owner,"idle");
    assert.equal(state.remaining,3);
    assert.equal(globalThis.fetch.mock.callCount(),0);
});

test("quota and DNS failures prevent Sandbox creation",async()=>{
    const quotaFailure=services({quota:false});
    await withConfig({},async()=>assert.equal((await invoke(quotaFailure.handler)).code,429));
    assert.equal(quotaFailure.calls.dns+quotaFailure.calls.sandbox,0);
    const dnsFailure=services({address:new Error("provider unavailable")});
    await withConfig({},async()=>assert.equal((await invoke(dnsFailure.handler)).code,503));
    assert.equal(dnsFailure.calls.quota,1);assert.equal(dnsFailure.calls.sandbox,0);
});

test("invalid or failed worker results are rejected and Sandbox is stopped",async()=>{
    for(const options of [{output:{...probe,domain:"other.example.com"}},{workerError:true}]) {
        const {handler,calls}=services(options);
        await withConfig({},async()=>assert.equal((await invoke(handler)).code,502));
        assert.equal(calls.sandbox,1);assert.equal(calls.stop,1);
    }
});

test("Sandbox provisioning and cleanup failures never return a successful report",async()=>{
    const provider=services({sandboxError:true});
    await withConfig({},async()=>assert.equal((await invoke(provider.handler)).code,503));
    assert.equal(provider.calls.sandbox,1);
    const cleanup=services({stopError:true});
    await withConfig({},async()=>assert.equal((await invoke(cleanup.handler)).code,503));
    assert.equal(cleanup.calls.stop,1);
});

test("bundled worker runs without runtime filesystem lookup",async()=>{
    const seen=[];
    let stopped=false;
    const handler=createHandler({
        stagingFetch:async()=>Response.json({result:1}),
        quota:()=>async()=>true,
        lookup:async()=> "1.1.1.1",
        createSandbox:async()=>({
            currentSession:()=>({sessionId:"fixture"}),
            writeFiles:async files=>{seen.push(...files);},
            runCommand:async()=>({exitCode:0,stdout:async()=>JSON.stringify(probe)}),
            stop:async()=>{stopped=true;return {id:"fixture",status:"stopped"};}
        })
    });
    await withConfig({},async()=>{
        const res=await invoke(handler);
        assert.equal(res.code,200);
        assert.deepEqual(res.body,probe);
    });
    assert.equal(seen.length,paths.length);
    for(const path of paths) {
        const file=seen.find(item=>item.path===path);
        assert.ok(file && Buffer.isBuffer(file.content) && file.content.length>100);
    }
    assert.equal(stopped,true);
});

function productionRequest(domain=DOMAIN) {
    const req=request(domain);
    return {...req,headers:{...req.headers,host:DOMAIN,origin:"https://"+DOMAIN,"x-vercel-forwarded-for":"192.0.2.1"}};
}

test("hostname-free capability checks configuration without scan side effects",async()=>{
    const {handler,calls}=services();
    const get={method:"GET",headers:{host:HOST,"sec-fetch-site":"same-origin"}};
    await withConfig({},async()=>{
        const ready=await invoke(handler,get);
        assert.equal(ready.code,204);
        assert.equal(ready.body,null);
        assert.equal(ready.headers["X-DomainGuard-Hosted"],"enabled");
        assert.equal(ready.headers["Cache-Control"],"no-store");
        assert.equal((await invoke(handler,{...get,headers:{...get.headers,"content-length":"5"}})).code,413);
        assert.equal((await invoke(handler,{...get,headers:{...get.headers,origin:"https://other.example.com"}})).code,403);
        assert.equal((await invoke(handler,{...get,headers:{...get.headers,"sec-fetch-site":"cross-site"}})).code,403);
    });
    const production={...get,headers:{...get.headers,host:DOMAIN,"x-vercel-forwarded-for":"192.0.2.1"}};
    await withConfig({VERCEL_ENV:"production"},async()=>assert.equal((await invoke(handler,production)).code,404));
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1",DOMAIN_GUARD_PILOT_ALLOWLIST:"*"},async()=>{
        const ready=await invoke(handler,production);
        assert.equal(ready.code,204);
        assert.equal(ready.headers["X-DomainGuard-Pilot"],undefined);
    });
    await withConfig({UPSTASH_REDIS_REST_URL:undefined},async()=>assert.equal((await invoke(handler,get)).code,503));
    await withConfig({DOMAIN_GUARD_PILOT_ALLOWLIST:undefined},async()=>assert.equal((await invoke(handler,get)).code,503));
    assert.deepEqual(calls,{files:0,quota:0,dns:0,sandbox:0,stop:0});
});

test("production public endpoint remains disabled without explicit opt-in",async()=>{
    const {handler,calls}=services();
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:undefined},async()=>{
        assert.equal((await invoke(handler,productionRequest())).code,404);
    });
    assert.equal(calls.files+calls.quota+calls.dns+calls.sandbox,0);
});

test("production accepts validated public domains only behind quota and pinned sandbox",async()=>{
    const target="owner-approved.org";
    const output={...probe,domain:target};
    for(const pilot of [undefined,"fixture.example.com"]) {
        const {handler,calls}=services({output,stagingFetch:async()=>assert.fail("Production touched the staging budget")});
        const config={VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1",
            DOMAIN_GUARD_PILOT:pilot ? "1" : undefined,DOMAIN_GUARD_PILOT_ALLOWLIST:pilot};
        if(!pilot) {
            config.DOMAIN_GUARD_BUDGET_TOKEN=undefined;
            config.DOMAIN_GUARD_BUDGET_ACL_VERIFIED=undefined;
            config.DOMAIN_GUARD_STAGING_REDIS_URL=undefined;
        }
        await withConfig(config,async()=>{
            assert.equal((await invoke(handler,request("fixture.example.com"))).code,403);
            const res=await invoke(handler,productionRequest(target));
            assert.equal(res.code,200);
            assert.deepEqual(res.body,output);
        });
        assert.deepEqual(calls,{files:1,quota:1,dns:1,sandbox:1,stop:1});
    }
});

test("public production rejects forged origin, forbidden names and absent restricted quota",async()=>{
    const {handler,calls}=services();
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1"},async()=>{
        const badOrigin=productionRequest();
        badOrigin.headers.origin="https://other.vercel.app";
        assert.equal((await invoke(handler,badOrigin)).code,403);
        assert.equal((await invoke(handler,productionRequest("localhost"))).code,400);
        assert.equal((await invoke(handler,productionRequest("metadata.google.internal"))).code,400);
        assert.equal((await invoke(handler,productionRequest("127.0.0.1"))).code,400);
    });
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1",DOMAIN_GUARD_QUOTA_ACL_VERIFIED:undefined},async()=>{
        assert.equal((await invoke(handler,productionRequest())).code,503);
    });
    assert.equal(calls.quota+calls.dns+calls.sandbox,0);
});

test("public production refuses scanning when global quota is exhausted",async()=>{
    const {handler,calls}=services({quota:false});
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1"},async()=>{
        assert.equal((await invoke(handler,productionRequest())).code,429);
    });
    assert.equal(calls.dns+calls.sandbox,0);
});

test("unverified ingress or caller-supplied fallback never reaches quota or workers",async()=>{
    const {handler,calls}=services();
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1",DOMAIN_GUARD_INGRESS_VERIFIED:undefined},async()=>{
        assert.equal((await invoke(handler,productionRequest())).code,503);
    });
    await withConfig({VERCEL_ENV:"production",DOMAIN_GUARD_PUBLIC:"1"},async()=>{
        const req=productionRequest();
        delete req.headers["x-vercel-forwarded-for"];
        req.headers["x-forwarded-for"]="192.0.2.1";
        assert.equal((await invoke(handler,req)).code,503);
    });
    assert.deepEqual(calls,{files:0,quota:0,dns:0,sandbox:0,stop:0});
});
