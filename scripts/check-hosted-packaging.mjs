import {readFile} from "node:fs/promises";
import {EMBEDDED_WORKERS} from "../domain_guard/static/hosted-backend/embedded-workers.mjs";

const mirrors=["domain_guard/hosted_probe.py","domain_guard/checks/headers.py","domain_guard/checks/redirects.py","domain_guard/validation.py"];
for(const path of mirrors) {
    const source=await readFile(path);
    const deployed=await readFile("domain_guard/static/"+path);
    if(!source.equals(deployed)) throw new Error(`Deployment mirror differs: ${path}`);
    if(!Buffer.isBuffer(EMBEDDED_WORKERS[path]) || !source.equals(EMBEDDED_WORKERS[path])) throw new Error(`Bundled hosted worker differs: ${path}`);
}
for(const path of ["scripts/build-hosted-preview.mjs","domain_guard/static/hosted-backend/build.mjs"]) {
    if(!(await readFile(path,"utf8")).includes('"hosted-report.mjs"')) throw new Error(`Hosted browser asset missing: ${path}`);
}
const lock=await readFile("package-lock.json");
for(const path of ["domain_guard/static/package-lock.json","domain_guard/hosted-sdk/package-lock.json"]) {
    if(!lock.equals(await readFile(path))) throw new Error(`Hosted dependency lock differs: ${path}`);
}
const pilot=await readFile("domain_guard/hosted-sdk/pilot.mjs");
if(!pilot.equals(await readFile("domain_guard/static/hosted-backend/pilot.mjs"))) {
    throw new Error("Hosted pilot browser modules differ");
}
process.stdout.write("Hosted deployment mirrors, bundled workers and assets verified\n");
