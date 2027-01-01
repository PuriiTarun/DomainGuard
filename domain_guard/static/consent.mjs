// Only the reviewed project script path can enable the offer. The checker never calls this module.
const scriptPath = null;
const home = "https://domainguard-check.vercel.app/";

export function offerAnalytics(page, path = scriptPath) {
    const doc = page.document;
    const eligible = () => page.location.href === home && doc.referrer === "" && page.top === page;
    if(typeof path !== "string" || !/^\/[A-Za-z0-9_-]+\/script\.js$/.test(path)) return;
    if(!eligible() || page.va || page.vaq) return;

    const panel = doc.getElementById("analytics-choice");
    const allow = doc.getElementById("analytics-allow");
    const decline = doc.getElementById("analytics-decline");
    const status = doc.getElementById("analytics-status");
    let active = false;
    let counted = false;
    let script;

    function stop(message) {
        active = false;
        script?.remove();
        allow.hidden = true;
        decline.hidden = true;
        status.textContent = message;
    }

    function beforeSend(event) {
        if(!active || counted || !eligible()) return null;
        if(event?.type !== "pageview" || event.url !== home) return null;
        counted = true;
        return {type: "pageview", url: home};
    }

    allow.addEventListener("click", event => {
        if(!event.isTrusted || allow.hidden) return;
        if(!eligible() || page.va || page.vaq) {
            stop("Analytics unavailable. You can still check domains.");
            return;
        }

        active = true;
        allow.hidden = true;
        decline.textContent = "Withdraw consent";
        status.textContent = "Analytics allowed on this page only.";
        // Queue the filter before the provider can attempt its automatic page view.
        page.vaq = [];
        page.va = function () { page.vaq.push(arguments); };
        page.va("beforeSend", beforeSend);
        script = doc.createElement("script");
        script.referrerPolicy = "no-referrer";
        script.src = path;
        script.addEventListener("error", () => {
            if(active) stop("Analytics unavailable. You can still check domains.");
        });
        doc.head.append(script);
    });

    decline.addEventListener("click", () => {
        stop(active ? "Consent withdrawn. Requests already sent cannot be recalled." : "Analytics declined.");
    });
    page.addEventListener("pagehide", () => stop("Analytics off for this page."));
    panel.hidden = false;
}

if(typeof window !== "undefined") offerAnalytics(window);
