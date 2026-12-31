// Only fixed event names cross the browser boundary. The date stays on this device.
export const events = Object.freeze([
    "views", "daily_browsers", "dns_started", "dns_complete", "dns_incomplete", "dns_failed",
    "web_started", "web_complete", "web_unavailable"
]);

async function send(event) {
    if(!events.includes(event)) return;
    try {
        await fetch("/api/usage", {
            method: "POST", headers: {"X-Usage": event}, mode: "same-origin",
            credentials: "omit", cache: "no-store", redirect: "error",
            referrerPolicy: "no-referrer", signal: AbortSignal.timeout(2000)
        });
    } catch {
        // Never retry an uncertain increment or interrupt a check.
    }
}

export function setupUsage(choice) {
    const key = "dg-usage-day";
    let counted = false;
    let enabled = false;
    let browserCounted = false;
    choice.checked = false;
    choice.addEventListener("change", () => {
        enabled = choice.checked;
        if(enabled && !counted) {
            counted = true;
            void send("views");
        }
        try {
            if(!enabled) {
                localStorage.removeItem(key);
                return;
            }
            const today = new Date().toISOString().slice(0, 10);
            if(localStorage.getItem(key) !== today) {
                localStorage.setItem(key, today);
                if(!browserCounted) void send("daily_browsers");
            }
            browserCounted = true;
        } catch {
            // Blocked storage cannot support a daily estimate.
        }
    });
    choice.parentElement.hidden = false;
    return () => {
        if(!enabled) return;
        const sent = new Set();
        return event => {
            if(!enabled || sent.has(event)) return;
            sent.add(event);
            void send(event);
        };
    };
}
