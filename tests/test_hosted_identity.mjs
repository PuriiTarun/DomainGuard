import assert from "node:assert/strict";
import {test} from "node:test";
import {publicQuotaIdentity} from "../domain_guard/static/hosted-backend/public-identity.mjs";

const env={VERCEL:"1",DOMAIN_GUARD_INGRESS_VERIFIED:"1",DOMAIN_GUARD_QUOTA_HMAC_KEY:"ab".repeat(32)};
const identify=(ip, month="1796083200")=>publicQuotaIdentity({"x-vercel-forwarded-for":ip},env,month);

test("network pseudonyms canonicalize IPv4-mapped IPv6 and group IPv6 by /64",()=>{
    assert.deepEqual(identify("192.0.2.1"),identify("::FFFF:192.0.2.1"));
    assert.deepEqual(identify("192.0.2.1"),identify("::ffff:c000:201"));
    assert.deepEqual(identify("2001:db8:0:5::1"),identify("2001:db8:0:5:7777::2"));
    assert.notEqual(identify("2001:db8:0:5::1").bucket,identify("2001:db8:0:6::1").bucket);
    assert.notEqual(identify("192.0.2.1").bucket,identify("192.0.2.1","1798761600").bucket);
    assert.match(identify("192.0.2.1").bucket,/^[a-f0-9]{32}$/);
});

test("identity refuses verification gaps, alternate headers and ambiguous values",()=>{
    for(const value of [undefined,["192.0.2.1"],"192.0.2.1, 192.0.2.2"," 192.0.2.1","192.0.2.1:80","fe80::1%eth0","[::1]"]) {
        assert.equal(identify(value),null);
    }
    assert.equal(publicQuotaIdentity({"x-forwarded-for":"192.0.2.1","x-real-ip":"192.0.2.1"},env,"1"),null);
    for(const field of Object.keys(env)) {
        assert.equal(publicQuotaIdentity({"x-vercel-forwarded-for":"192.0.2.1"},{...env,[field]:undefined},"1"),null);
    }
});
