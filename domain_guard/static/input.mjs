const MAX_INPUT_LENGTH = 512;
const NON_PRINTABLE_ASCII = /[^\x20-\x7e]/;

export function normalizeDomain(value) {
    if(typeof value !== "string" || value.length > MAX_INPUT_LENGTH || NON_PRINTABLE_ASCII.test(value)) return null;
    const name = value.trim().toLowerCase();
    if(name.length > 253 || name.length < 4 || !/^[a-z0-9.-]+$/.test(name)) return null;
    const labels = name.split(".");
    if(labels.length < 2 || !/^[a-z]{2,63}$/.test(labels.at(-1))) return null;
    if(labels.some(label => label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label))) return null;
    if(labels.some(label => label.startsWith("xn--"))) return null;
    if(["localhost", "local", "internal", "invalid", "test", "onion", "home", "lan", "example", "arpa", "alt", "localdomain", "corp", "intranet", "private"].includes(labels.at(-1))) return null;
    return name;
}

export function normalizeScanInput(value) {
    if(typeof value !== "string" || value.length > MAX_INPUT_LENGTH || NON_PRINTABLE_ASCII.test(value)) return null;
    const input = value.trim();
    const prefix = /^https?:\/\//i.exec(input);
    if(!prefix) return normalizeDomain(input);

    // Reject ambiguous URL forms before the parser can repair them or decode the host.
    const authority = input.slice(prefix[0].length).split(/[/?#]/, 1)[0];
    if(!authority || /[@%]/.test(authority) || authority.endsWith(":")) return null;
    if(/[ "<>\\^`{|}]|%(?![0-9a-f]{2})/i.test(input)) return null;
    let url;
    try {
        url = new URL(input);
    } catch {
        return null;
    }
    return normalizeDomain(url.hostname);
}
