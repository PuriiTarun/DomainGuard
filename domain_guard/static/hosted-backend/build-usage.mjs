// Both hosting roots insert the opt-in only in an approved production build.
import { copyFile, readFile, writeFile } from "node:fs/promises";
import { configured } from "./usage.mjs";

if(configured(process.env)) {
    const index = "public/index.html";
    const source = await readFile(index, "utf8");
    const prompt = `
                    <p hidden class="scan-consent">
                        <label><input id="usage-choice" type="checkbox" autocomplete="off">
                        Share optional page and check counts for project statistics and résumé reporting.
                        Store today's UTC date on this device to estimate daily browsers.
                        Uncheck to stop and clear it.</label>
                        <a href="./privacy.html">Privacy details</a>
                    </p>`;
    await copyFile(new URL("../usage.mjs", import.meta.url), "public/usage.mjs");
    await writeFile(index, source.replace("</form>", "</form>" + prompt));
}
