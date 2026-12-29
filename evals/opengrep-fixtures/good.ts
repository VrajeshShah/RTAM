import { spawn } from "node:child_process";

export const goodTls = { hostname: "example.com", rejectUnauthorized: true };
export const goodCookie = { name: "sid", httpOnly: true };

export function good(el: Element, win: Window, cmd: string) {
  spawn(cmd, [], { shell: false });
  el.textContent = cmd;
  win.postMessage("hi", "https://example.com");
}
