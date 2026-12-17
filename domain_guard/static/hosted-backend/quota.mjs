const KEY = "domainguard:scan-quota:v1";
export const LIMITS = Object.freeze({daily:10, monthly:100, cooldown:35});
export const INITIAL_STATE = "v1:0:0:0:0:0";
export const MAX_STATE_BYTES = 8192;

export const RESERVE = `
local MAX_STATE = ${MAX_STATE_BYTES}
local function number(raw, maximum)
    if not raw or not string.match(raw, "^%d+$") then return nil end
    local n = tonumber(raw)
    if not n or n > maximum or tostring(n) ~= raw then return nil end
    return n
end

local function month_start(day)
    local year, start = 1970, 0
    local function leap(y)
        return y % 4 == 0 and (y % 100 ~= 0 or y % 400 == 0)
    end
    while day >= start + (leap(year) and 366 or 365) * 86400 do
        start = start + (leap(year) and 366 or 365) * 86400
        year = year + 1
    end
    local lengths = {31, leap(year) and 29 or 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
    for _, days in ipairs(lengths) do
        local ending = start + days * 86400
        if day < ending then return start, ending end
        start = ending
    end
end

local function digest(value)
    return value and #value == 32 and string.match(value, "^[0-9a-f]+$")
end

local raw = redis.call("GET", KEYS[1])
if not raw or #raw > MAX_STATE then return 0 end
local now = number(redis.call("TIME")[1], 4133980799)
if not now then return 0 end
local day = now - now % 86400
local month, monthEnd = month_start(day)
if ARGV[1] ~= tostring(day) or ARGV[2] ~= tostring(day + 86400)
    or ARGV[3] ~= tostring(month) or ARGV[4] ~= tostring(monthEnd) then return 0 end
local class, bucket, keyTag = ARGV[5], ARGV[6], ARGV[7]
if class == "public" then
    if not digest(bucket) or not digest(keyTag) then return 0 end
elseif class ~= "preview" or bucket ~= "-" or keyTag ~= "-" then return 0 end

local d, dc, m, mc, nextAt, pd, pm, blocked, tag, rows =
    string.match(raw, "^v2:(%d+):(%d+):(%d+):(%d+):(%d+):(%d+):(%d+):([01]):([^:]+):(.*)$")
local legacy = not d
if legacy then
    d, dc, m, mc, nextAt = string.match(raw, "^v1:(%d+):(%d+):(%d+):(%d+):(%d+)$")
    pd, pm, blocked, tag, rows = "0", "0", mc == "0" and "0" or "1", "-", ""
end
d, dc, m, mc, nextAt = number(d, day), number(dc, 10), number(m, month), number(mc, 100), number(nextAt, now + 35)
pd, pm = number(pd, 8), number(pm, 80)
if not d or not dc or not m or not mc or not nextAt or not pd or not pm
    or d % 86400 ~= 0 or m ~= month_start(d) or dc > mc or pd > dc or pm > mc or pd > pm then return 0 end
if dc == 0 then
    if not legacy or d ~= 0 or m ~= 0 or mc ~= 0 or nextAt ~= 0 then return 0 end
elseif nextAt < d + 35 or nextAt >= d + 86400 + 35 then return 0 end
if (tag ~= "-" and not digest(tag)) or (tag == "-" and pm ~= 0)
    or (blocked == "1" and (pm ~= 0 or tag ~= "-")) then return 0 end

local buckets, order, sumDay, sumMonth, parsedLength = {}, {}, 0, 0, 0
for row in string.gmatch(rows, "[^;]+") do
    local id, daily, monthly = string.match(row, "^([0-9a-f]+),(%d+),(%d+)$")
    daily, monthly = number(daily, 2), number(monthly, 10)
    if not digest(id) or not daily or not monthly or monthly == 0 or daily > monthly
        or buckets[id] or #order >= 80 then return 0 end
    buckets[id] = {daily, monthly}
    order[#order + 1] = id
    sumDay, sumMonth = sumDay + daily, sumMonth + monthly
    parsedLength = parsedLength + #row + 1
end
if parsedLength ~= #rows or (#rows > 0 and string.sub(rows, -1) ~= ";")
    or sumDay ~= pd or sumMonth ~= pm then return 0 end

if m < month then
    mc, pm, blocked, tag, buckets, order = 0, 0, "0", "-", {}, {}
end
if d < day then
    dc, pd = 0, 0
    for _, id in ipairs(order) do buckets[id][1] = 0 end
end
if dc >= 10 or mc >= 100 or now < nextAt then return 0 end
if class == "public" then
    if blocked == "1" or pd >= 8 or pm >= 80 or (tag ~= "-" and tag ~= keyTag) then return 0 end
    local counts = buckets[bucket]
    if not counts then
        counts = {0, 0}
        buckets[bucket] = counts
        order[#order + 1] = bucket
    end
    if counts[1] >= 2 or counts[2] >= 10 then return 0 end
    counts[1], counts[2] = counts[1] + 1, counts[2] + 1
    pd, pm, tag = pd + 1, pm + 1, keyTag
end
local encoded = {}
for _, id in ipairs(order) do
    local counts = buckets[id]
    encoded[#encoded + 1] = string.format("%s,%d,%d;", id, counts[1], counts[2])
end
local state = string.format("v2:%d:%d:%d:%d:%d:%d:%d:%s:%s:%s",
    day, dc + 1, month, mc + 1, now + 35, pd, pm, blocked, tag, table.concat(encoded))
if #state > MAX_STATE then return 0 end
if not redis.call("SET", KEYS[1], state, "XX") then return 0 end
return 1
`;

export function utcWindows(now) {
    if(!Number.isSafeInteger(now) || now < 0) throw new Error("Invalid clock");
    const t = new Date(now);
    const y = t.getUTCFullYear(), m = t.getUTCMonth(), d = t.getUTCDate();
    return [Date.UTC(y,m,d),Date.UTC(y,m,d+1),Date.UTC(y,m,1),Date.UTC(y,m+1,1)].map(x=>String(x/1000));
}

export function quotaEndpoint(url,token) {
    if(typeof token !== "string" || token.length < 16 || token.length > 2048 || !/^[\x21-\x7e]+$/.test(token)) return null;
    try {
        const u = new URL(url);
        if(u.protocol !== "https:" || !/^[a-z0-9-]+\.upstash\.io$/.test(u.hostname) || u.username || u.password || u.port || u.pathname !== "/" || u.search || u.hash) return null;
        return u.origin;
    } catch { return null; }
}

export function createQuota({url,token,fetcher=fetch,clock=Date.now,identity}={}) {
    const endpoint = quotaEndpoint(url,token);
    if(!endpoint) return async()=>false;
    return async function reserve() {
        try {
            const window = utcWindows(clock());
            const admission = identity === undefined ? ["preview","-","-"] :
                ["public", identity?.bucket, identity?.keyTag];
            if(identity !== undefined && (identity?.month !== window[2] ||
                admission.slice(1).some(value => typeof value !== "string" || !/^[0-9a-f]{32}$/.test(value)))) return false;
            const response = await fetcher(endpoint,{method:"POST",headers:{"Authorization":"Bearer "+token,"Content-Type":"application/json"},body:JSON.stringify(["EVAL",RESERVE,"1",KEY,...window,...admission]),redirect:"error",cache:"no-store",signal:AbortSignal.timeout(3000)});
            if(!response.ok || !response.body) return false;
            const reader=response.body.getReader();
            const chunks=[]; let size=0;
            try {
                while(true) {
                    const {done,value}=await reader.read();
                    if(done) break;
                    size+=value.byteLength;
                    if(size>1024) {await reader.cancel();return false;}
                    chunks.push(Buffer.from(value));
                }
            } finally {reader.releaseLock();}
            const data=JSON.parse(Buffer.concat(chunks).toString("utf8"));
            return Object.keys(data).length===1 && data.result===1;
        } catch { return false; }
    };
}
