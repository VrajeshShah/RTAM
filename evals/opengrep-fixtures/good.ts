import { spawn } from "node:child_process";
import axios from "axios";
import jwt from "jsonwebtoken";

export const goodTls = { hostname: "example.com", rejectUnauthorized: true };
export const goodCookie = { name: "sid", httpOnly: true };
export const goodCors = { origin: "https://example.com", credentials: true };

export async function good(el: Element, win: Window, cmd: string, tok: string, key: string) {
  spawn(cmd, [], { shell: false });
  el.textContent = cmd;
  win.postMessage("hi", "https://example.com");
  jwt.verify(tok, key, { algorithms: ["HS256"] });
  await axios.get("https://example.com", { timeout: 5000 });
}
