import { canRequestHosted, requestHosted } from "./hosted-report.mjs";

const domain = "domainguard-check.vercel.app";
const button=document.getElementById("run");
const output=document.getElementById("result");
button.addEventListener("click",async()=>{
    button.disabled=true;
    output.textContent="Checking pilot availability...";
    try {
        if(!canRequestHosted(domain,location)) throw new Error("Pilot unavailable");
        const result=await requestHosted(domain,AbortSignal.timeout(45000));
        output.textContent=JSON.stringify({status:200,result},null,2);
    } catch {output.textContent="The pilot could not be reached.";}
    finally {button.disabled=false;}
});
