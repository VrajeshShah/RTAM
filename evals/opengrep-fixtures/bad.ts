import { spawn } from "node:child_process";
import axios from "axios";
import jwt from "jsonwebtoken";

export const badTls = { hostname: "example.com", rejectUnauthorized: false };
export const badCookie = { name: "sid", httpOnly: false };
export const badCors = { origin: "*", credentials: true };

export async function bad(el: Element, win: Window, cmd: string, tok: string, key: string) {
  spawn(cmd, [], { shell: true });
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  el.insertAdjacentHTML("beforeend", cmd);
  win.postMessage("hi", "*");
  jwt.verify(tok, key, { algorithms: ["HS256", "none"] });
  await axios.get("https://example.com");
}
