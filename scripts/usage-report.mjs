// Private terminal dashboard. Use a local read-only ACL token, never the collector credential.
import { events } from "../domain_guard/static/usage.mjs";

function parseDay(value) {
    const time = Date.parse(value);
    if(!Number.isFinite(time) || new Date(time).toISOString().slice(0, 10) !== value) {
        throw new Error("Use YYYY-MM-DD UTC dates");
    }
    return time;
}

export async function report(from, through, env, transport = fetch) {
    const first = parseDay(from);
    const last = parseDay(through);
    const day = 86400000;
    if(last < first || last - first >= 90 * day) throw new Error("Choose 1 to 90 consecutive days");
    if(!/^https:\/\/[a-z0-9-]+\.upstash\.io$/.test(env.USAGE_URL) || !env.USAGE_READ_TOKEN) {
        throw new Error("Set USAGE_URL and USAGE_READ_TOKEN locally");
    }
    const dates = [];
    for(let time = first; time <= last; time += day) dates.push(new Date(time).toISOString().slice(0, 10));
    const response = await transport(env.USAGE_URL + "/pipeline", {
        method: "POST", redirect: "error", signal: AbortSignal.timeout(5000),
        headers: {Authorization: "Bearer " + env.USAGE_READ_TOKEN, "Content-Type": "application/json"},
        body: JSON.stringify(dates.map(date => ["HMGET", "dg:usage:v1:" + date, ...events]))
    });
    if(!response.ok) throw new Error("Usage store unavailable");
    const replies = await response.json();
    if(!Array.isArray(replies) || replies.length !== dates.length) throw new Error("Missing daily responses");
    const totals = {date: "Observed"};
    for(const event of events) totals[event] = 0;
    const rows = dates.map((date, index) => {
        const values = replies[index]?.result;
        if(!Array.isArray(values) || values.length !== events.length) throw new Error("Invalid daily response");
        if(values.every(value => value === null)) return {date: date + " (no data)"};
        const row = {date};
        for(const [i, event] of events.entries()) {
            const value = values[i] ?? "0";
            if(!/^\d+$/.test(value) || !Number.isSafeInteger(totals[event] + Number(value))) {
                throw new Error("Invalid counter");
            }
            row[event] = Number(value);
            totals[event] += row[event];
        }
        return row;
    });
    if(rows.every(row => row.views === undefined)) throw new Error("No observations for this period");
    return [...rows, totals];
}

if(import.meta.main) {
    try {
        const rows = await report(process.argv[2], process.argv[3], process.env);
        console.table(rows);
        console.log("Daily browsers sum to browser-days. Missing days are unknown. Counts are opt-in only.");
    } catch {
        console.error("Usage report failed. Check data availability, the inclusive UTC range (YYYY-MM-DD YYYY-MM-DD), ACL and service.");
        process.exitCode = 1;
    }
}
