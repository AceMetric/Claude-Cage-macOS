import assert from "node:assert/strict";
import { createWorkbench } from "./workbench-fixture.mjs";

let release, calls = 0;
const availability = [];
const fixture = await createWorkbench({
  waitForReady: false,
  launchOptions: { args: ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost"] },
  async beforeNavigate(page, state) {
    state.account.guest_system = "macos";
    Object.assign(state.status, { guest_system: "macos", vm_running: true, ready: true, safety: { mode: "closed" } });
    await page.addInitScript(() => { window.cageMacConsoleAvailable = true; });
  },
  nativeRequest({ action, available }) {
    if (action === "macConsoleAvailability") {
      availability.push(available);
      return true;
    }
    if (action === "macConsole") {
      calls++;
      if (calls === 1) return new Promise((resolve) => { release = resolve; });
      throw new Error("测试客机控制台尚未就绪");
    }
    return null;
  },
});

const { page, browser, state, errors } = fixture;
try {
  const consoleButton = page.getByRole("button", { name: "客机控制台", exact: true });
  await consoleButton.waitFor();
  await consoleButton.focus();
  await page.keyboard.press("Enter");
  await page.waitForFunction(() => document.querySelector(".mac-console-button")?.disabled);
  assert.equal(calls, 1, "exactly one host request while opening");
  release({ ok: true });
  await page.waitForFunction(() => !document.querySelector(".mac-console-button")?.disabled);
  assert.ok(availability.includes(true), "native window menu enabled for the local guest");

  await page.setViewportSize({ width: 680, height: 740 });
  await page.emulateMedia({ colorScheme: "dark", reducedMotion: "reduce" });
  assert.ok(await consoleButton.isVisible(), "console remains reachable at a narrow width");
  await consoleButton.click();
  const dialog = page.getByRole("dialog", { name: "无法打开客机控制台" });
  await dialog.getByText(/测试客机控制台尚未就绪/).waitFor();
  await dialog.getByRole("button", { name: "关闭", exact: true }).click();
  await dialog.waitFor({ state: "hidden" });

  state.status.vm_running = false;
  state.status.ready = false;
  await consoleButton.waitFor({ state: "hidden" });
  assert.deepEqual(errors, []);
  console.log("macOS console action verified with a local, offline workbench fixture");
} finally {
  await browser.close();
}
