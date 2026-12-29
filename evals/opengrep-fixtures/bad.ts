import { spawn } from "node:child_process";

export const badTls = { hostname: "example.com", rejectUnauthorized: false };
export const badCookie = { name: "sid", httpOnly: false };

export function bad(el: Element, win: Window, cmd: string) {
  spawn(cmd, [], { shell: true });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  el.insertAdjacentHTML("beforeend", cmd);
  win.postMessage("hi", "*");
}
