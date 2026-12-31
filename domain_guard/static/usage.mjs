// Only fixed event names cross the browser boundary. The date stays on this device.
export const events = Object.freeze([
    "views", "daily_browsers", "dns_started", "dns_complete", "dns_incomplete", "dns_failed",
    "web_started", "web_complete", "web_unavailable"
]);

async function send(event, consent) {
    if(consent.aborted || !events.includes(event)) return;
    try {
        await fetch("/api/usage", {
            method: "POST", headers: {"X-Usage": event}, mode: "same-origin",
            credentials: "omit", cache: "no-store", redirect: "error",
            // Suppress Referer while retaining Origin on a same-origin POST.
            referrer: "", referrerPolicy: "same-origin",
            signal: AbortSignal.any([consent, AbortSignal.timeout(2000)])
        });
    } catch {
        // Never retry an uncertain increment or interrupt a check.
    }
}

export function setupUsage(choice) {
    const key = "dg-usage-day";
    let viewed = false;
    let countedDay;
    let consent;

    async function countBrowser(signal) {
        function update() {
            if(signal.aborted) return;
            const today = new Date().toISOString().slice(0, 10);
            if(localStorage.getItem(key) !== today) {
                localStorage.setItem(key, today);
                if(countedDay !== today) void send("daily_browsers", signal);
            }
            countedDay = today;
        }
        try {
            // Serialize simultaneous opt-ins across tabs when Web Locks are available.
            if(navigator.locks) await navigator.locks.request(key, {signal}, update);
            else update();
        } catch {
            // No estimate if storage is blocked or consent ended while waiting.
        }
    }

    choice.checked = false;
    choice.addEventListener("change", () => {
        if(!choice.checked) {
            consent?.abort();
            consent = undefined;
            try {
                localStorage.removeItem(key);
            } catch {
                // Withdrawal still stops collection when site storage is inaccessible.
            }
            return;
        }
        if(consent) return;
        consent = new AbortController();
        if(!viewed) {
            viewed = true;
            void send("views", consent.signal);
        }
        void countBrowser(consent.signal);
    });
    choice.parentElement.hidden = false;
    return () => {
        if(!consent) return;
        // A later opt-in must never revive a check started under an earlier choice.
        const {signal} = consent;
        const sent = new Set();
        return event => {
            if(signal.aborted || sent.has(event)) return;
            sent.add(event);
            void send(event, signal);
        };
    };
}
