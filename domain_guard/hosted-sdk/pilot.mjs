import { PUBLIC_HOST, canRequestHosted, requestHosted } from "./hosted-report.mjs";

const button=document.getElementById("run");
const output=document.getElementById("result");
button.addEventListener("click",async()=>{
    button.disabled=true;
    output.textContent="Checking pilot availability...";
    try {
        const domain = location.hostname === PUBLIC_HOST ? PUBLIC_HOST : null;
        if(!canRequestHosted(domain,location)) throw new Error("Pilot unavailable");
        const result=await requestHosted(domain,AbortSignal.timeout(45000));
        output.textContent=JSON.stringify({status:200,result},null,2);
    } catch {output.textContent="The pilot could not be reached.";}
    finally {button.disabled=false;}
});
