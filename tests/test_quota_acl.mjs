import assert from "node:assert/strict";
import {test} from "node:test";
import {verifyQuotaAcl} from "../scripts/verify-quota-acl.mjs";

const url = "https://safe-example.upstash.io";
const token = "restricted-test-token";
const state = "v1:0:0:0:0:0";

test("ACL verification checks exact quota key and denies direct and Lua access elsewhere", async()=>{
    const calls=[];
    const request=async (_,options)=>{
        const args=JSON.parse(options.body);calls.push(args);
        const allowed=args.at(-1)==="domainguard:scan-quota:v1";
        return new Response(JSON.stringify(allowed?{result:state}:{error:"NOPERM No permissions to access a key"}));
    };
    const result=await verifyQuotaAcl({url,token,request});
    assert.equal(result.directReadDenied,true);
    assert.equal(result.luaReadDenied,true);
    assert.deepEqual(calls.map(call=>call[0]),["GET","EVAL","GET","EVAL"]);
    assert.equal(calls.some(call=>call.includes("SET")),false);
});

test("ACL verification fails closed for unrestricted tokens and false denial evidence",async()=>{
    await assert.rejects(verifyQuotaAcl({url,token,standardToken:token,request:()=>{throw new Error("network use");}}),/Restricted token/);
    const request=async (_,options)=>new Response(JSON.stringify({result:options.body.includes("acl-probe")?null:state}));
    await assert.rejects(verifyQuotaAcl({url,token,request}),/verification failed/);
});

test("ACL verification accepts migrated quota state larger than the legacy reply cap", async()=>{
    const rows=Array.from({length:64},(_,index)=>`${index.toString(16).padStart(32,"0")},0,1;`).join("");
    const migrated=`v2:1795737600:1:1793491200:65:1795737635:0:64:0:${"a".repeat(32)}:${rows}`;
    const fixture=value=>async (_,options)=>new Response(JSON.stringify(options.body.includes("acl-probe")?
        {error:"NOPERM No permissions to access a key"}:{result:value}));
    assert.ok(migrated.length>2048);
    assert.equal((await verifyQuotaAcl({url,token,request:fixture(migrated)})).luaReadDenied,true);
    await assert.rejects(verifyQuotaAcl({url,token,request:fixture(migrated+"0".repeat(8192))}),/Oversized provider reply/);
    await assert.rejects(verifyQuotaAcl({url,token,request:fixture(migrated+"invalid")}),/verification failed/);
});
