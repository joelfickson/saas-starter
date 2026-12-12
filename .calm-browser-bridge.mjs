import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { existsSync } from "node:fs";
import http from "node:http";
import { spawn } from "node:child_process";

const BRIDGE_PORT = Number(process.env.CALM_BRIDGE_PORT || "9223");
const CDP_PORT = Number(process.env.CALM_CDP_PORT || "9222");
const BRIDGE_SECRET = process.env.CALM_BRIDGE_SECRET || "";
const INITIAL_URL = process.env.CALM_BRIDGE_INITIAL_URL || "about:blank";
const INITIAL_CONTROL = process.env.CALM_BRIDGE_CONTROL || "idle";
const INITIAL_VERIFIER = process.env.CALM_BRIDGE_VERIFIER === "1";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_LOGS = 80;

const state = {
  control: INITIAL_CONTROL,
  url: INITIAL_URL,
  title: "",
  viewport: "desktop",
  designMode: false,
  verifierActive: INITIAL_VERIFIER,
  verifierStep: INITIAL_VERIFIER ? "Booting browser verifier" : null,
  consoleLogs: [],
  pageErrors: [],
  networkLogs: [],
  verifierSteps: [],
  extraHeaders: {},
  lastFrame: null,
};

const clients = new Set();
let cdpWs = null;
let cdpSeq = 0;
const cdpPending = new Map();
let chromeProc = null;

function nowIso() {
  return new Date().toISOString().slice(11, 19);
}

function pushLimited(arr, item) {
  arr.push(item);
  if (arr.length > MAX_LOGS) {
    arr.splice(0, arr.length - MAX_LOGS);
  }
}

function verifyToken(token) {
  if (!BRIDGE_SECRET) return true;
  if (!token || typeof token !== "string") return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payloadB64, sigB64] = parts;
  const expected = createHmac("sha256", BRIDGE_SECRET).update(payloadB64).digest("base64url");
  const a = Buffer.from(sigB64);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    if (typeof payload.exp === "number" && Date.now() > payload.exp) return false;
    return true;
  } catch {
    return false;
  }
}

function encodeWsFrame(text, opcode = 0x01) {
  const payload = Buffer.from(text, "utf8");
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

function sendToClient(client, msg) {
  if (client.socket.destroyed || !client.socket.writable) return;
  try {
    client.socket.write(encodeWsFrame(JSON.stringify(msg)));
  } catch {
    clients.delete(client);
  }
}

function broadcast(msg) {
  if (clients.size === 0) return;
  const frame = encodeWsFrame(JSON.stringify(msg));
  for (const client of clients) {
    if (client.socket.destroyed || !client.socket.writable) {
      clients.delete(client);
      continue;
    }
    try {
      client.socket.write(frame);
    } catch {
      clients.delete(client);
    }
  }
}

function broadcastState() {
  broadcast({
    type: "state",
    control: state.control,
    url: state.url,
    viewport: state.viewport,
    designMode: state.designMode,
    verifierActive: state.verifierActive,
    verifierStep: state.verifierStep,
  });
}

function broadcastTelemetry() {
  broadcast({
    type: "telemetry",
    consoleLogs: state.consoleLogs,
    pageErrors: state.pageErrors,
    networkLogs: state.networkLogs,
    verifierSteps: state.verifierSteps,
  });
}

function findChromeBinary() {
  const candidates = [
    process.env.CALM_CHROMIUM_BIN,
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  ].filter(Boolean);
  for (const bin of candidates) {
    if (existsSync(bin)) return bin;
  }
  return "chromium";
}

function sendCdp(method, params = {}) {
  return new Promise((resolve, reject) => {
    if (!cdpWs || cdpWs.readyState !== WebSocket.OPEN) {
      reject(new Error("CDP not connected"));
      return;
    }
    const id = ++cdpSeq;
    cdpPending.set(id, { resolve, reject });
    cdpWs.send(JSON.stringify({ id, method, params }));
  });
}

async function applyViewport(preset) {
  state.viewport = preset === "phone" ? "phone" : "desktop";
  const width = state.viewport === "phone" ? 390 : 1280;
  const height = state.viewport === "phone" ? 844 : 800;
  await sendCdp("Emulation.setDeviceMetricsOverride", {
    width,
    height,
    deviceScaleFactor: 1,
    mobile: state.viewport === "phone",
  }).catch(() => undefined);
  await sendCdp("Page.stopScreencast").catch(() => undefined);
  await sendCdp("Page.startScreencast", {
    format: "jpeg",
    quality: 72,
    maxWidth: width,
    maxHeight: height,
    everyNthFrame: 1,
  }).catch(() => undefined);
  broadcastState();
}

async function applyExtraHeaders(headers) {
  if (!headers || typeof headers !== "object") return;
  state.extraHeaders = { ...state.extraHeaders, ...headers };
  await sendCdp("Network.setExtraHTTPHeaders", { headers: state.extraHeaders }).catch(() => undefined);
}

async function navigateTo(url) {
  if (!url || typeof url !== "string") return;
  state.url = url;
  await sendCdp("Page.navigate", { url }).catch(() => undefined);
  broadcastState();
}

async function pickElementAt(x, y) {
  const expr = `(() => {
    const el = document.elementFromPoint(${Number(x)}, ${Number(y)});
    if (!el) return null;
    const parts = [];
    let cur = el;
    while (cur && cur.nodeType === 1 && parts.length < 4) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) {
        part += "#" + cur.id;
        parts.unshift(part);
        break;
      }
      if (typeof cur.className === "string" && cur.className.trim()) {
        const cls = cur.className.trim().split(/\\s+/).slice(0, 2).join(".");
        if (cls) part += "." + cls;
      }
      parts.unshift(part);
      cur = cur.parentElement;
    }
    const cs = window.getComputedStyle(el);
    const props = ["color", "background-color", "font-size", "font-weight", "padding", "margin", "border-radius", "display", "gap"];
    const styles = {};
    for (const p of props) {
      const v = cs.getPropertyValue(p);
      if (v) styles[p] = v;
    }
    const textPreview = (el.textContent || "").trim().slice(0, 80);
    return { selector: parts.join(" > "), styles, textPreview };
  })()`;
  const res = await sendCdp("Runtime.evaluate", {
    expression: expr,
    returnByValue: true,
  }).catch(() => null);
  const val = res?.result?.value;
  if (val && typeof val.selector === "string") {
    broadcast({
      type: "picked",
      selector: val.selector,
      styles: val.styles || {},
      textPreview: val.textPreview || "",
    });
  }
}

async function captureScreenshot() {
  const res = await sendCdp("Page.captureScreenshot", { format: "png" }).catch(() => null);
  if (!res || typeof res.data !== "string") return null;
  return `data:image/png;base64,${res.data}`;
}

async function runDomAction(domAction) {
  if (!domAction || typeof domAction !== "object") {
    return { ok: false, status: "inconclusive", detail: "Missing DOM action" };
  }
  const kind = domAction.kind;
  const selector = typeof domAction.selector === "string" ? domAction.selector.trim() : "";
  const value = typeof domAction.value === "string" ? domAction.value : "";

  if (kind === "wait") {
    const ms = Math.min(Math.max(Number(domAction.timeoutMs) || 300, 0), 10_000);
    await new Promise((r) => setTimeout(r, ms));
    return { ok: true, status: "pass", detail: `Waited ${ms}ms` };
  }

  if (kind === "assert-url") {
    const res = await sendCdp("Runtime.evaluate", {
      expression: "window.location.href",
      returnByValue: true,
    }).catch(() => null);
    const actualUrl = typeof res?.result?.value === "string" ? res.result.value : state.url;
    const matched = value ? actualUrl.includes(value) : Boolean(actualUrl);
    return {
      ok: matched,
      status: matched ? "pass" : "fail",
      actualUrl,
      detail: matched ? `URL matched ${value}` : `Expected URL containing "${value}", got "${actualUrl}"`,
    };
  }

  const expr = `(() => {
    const kind = ${JSON.stringify(kind)};
    const selector = ${JSON.stringify(selector)};
    const value = ${JSON.stringify(value)};

    function findTarget(sel) {
      if (!sel) return null;
      try {
        const direct = document.querySelector(sel);
        if (direct) return direct;
      } catch {}
      const lower = sel.toLowerCase();
      const candidates = Array.from(document.querySelectorAll("button, a, [role='button'], input, textarea, select, label, h1, h2, h3, p, span, div"));
      for (const el of candidates) {
        const text = (el.textContent || "").trim().toLowerCase();
        const aria = (el.getAttribute("aria-label") || "").trim().toLowerCase();
        const placeholder = (el.getAttribute("placeholder") || "").trim().toLowerCase();
        const name = (el.getAttribute("name") || "").trim().toLowerCase();
        if (text === lower || aria === lower || placeholder === lower || name === lower) {
          return el;
        }
      }
      return null;
    }

    if (kind === "assert-text") {
      if (selector) {
        const el = findTarget(selector);
        if (!el) {
          return { ok: false, status: "inconclusive", detail: "Selector not found: " + selector };
        }
        const actualText = (el.textContent || "").trim();
        const matched = actualText.includes(value);
        return {
          ok: matched,
          status: matched ? "pass" : "fail",
          actualText: actualText.slice(0, 300),
          detail: matched ? "Matched text" : 'Expected "' + value + '" in rendered element, got "' + actualText.slice(0, 120) + '"',
        };
      }
      const bodyText = (document.body?.innerText || document.body?.textContent || "").trim();
      const matched = bodyText.includes(value);
      return {
        ok: matched,
        status: matched ? "pass" : "fail",
        actualText: bodyText.slice(0, 300),
        detail: matched ? "Matched page text" : 'Expected text "' + value + '" not found in rendered page',
      };
    }

    const el = findTarget(selector);
    if (!el) {
      return { ok: false, status: "inconclusive", detail: "Selector not found: " + selector };
    }

    if (kind === "assert-visible") {
      const rect = el.getBoundingClientRect();
      const cs = window.getComputedStyle(el);
      const visible = rect.width > 0 && rect.height > 0 && cs.visibility !== "hidden" && cs.display !== "none";
      return {
        ok: visible,
        status: visible ? "pass" : "fail",
        detail: visible ? "Element visible" : "Element is not visible: " + selector,
      };
    }

    if (kind === "click") {
      el.click();
      return { ok: true, status: "pass", detail: "Clicked " + selector };
    }

    if (kind === "fill") {
      if ("value" in el) {
        el.focus();
        el.value = value;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
        return { ok: true, status: "pass", detail: "Filled " + selector };
      }
      return { ok: false, status: "inconclusive", detail: "Element is not fillable: " + selector };
    }

    return { ok: false, status: "inconclusive", detail: "Unsupported DOM action: " + kind };
  })()`;

  const res = await sendCdp("Runtime.evaluate", {
    expression: expr,
    returnByValue: true,
  }).catch((err) => ({ error: err instanceof Error ? err.message : String(err) }));

  const val = res?.result?.value;
  if (val && typeof val === "object" && typeof val.status === "string") {
    return val;
  }
  return {
    ok: false,
    status: "inconclusive",
    detail: res?.error || "Unable to evaluate DOM action",
  };
}

async function connectCdp() {
  const deadline = Date.now() + 20_000;
  let wsUrl = null;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${CDP_PORT}/json/list`);
      if (res.ok) {
        const targets = await res.json();
        const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page) {
          wsUrl = page.webSocketDebuggerUrl;
          break;
        }
      }
    } catch {
      void 0;
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  if (!wsUrl) {
    throw new Error("Timed out waiting for Chromium CDP target");
  }

  const reqStart = new Map();

  await new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    cdpWs = ws;
    ws.addEventListener("open", () => resolve());
    ws.addEventListener("error", (err) => reject(err));
    ws.addEventListener("message", (ev) => {
      let msg;
      try {
        msg = JSON.parse(String(ev.data));
      } catch {
        return;
      }
      if (typeof msg.id === "number") {
        const pending = cdpPending.get(msg.id);
        if (pending) {
          cdpPending.delete(msg.id);
          if (msg.error) {
            pending.reject(new Error(msg.error.message || "CDP error"));
          } else {
            pending.resolve(msg.result);
          }
        }
        return;
      }
      if (msg.method === "Page.screencastFrame") {
        const { data, metadata, sessionId } = msg.params || {};
        sendCdp("Page.screencastFrameAck", { sessionId }).catch(() => undefined);
        const frameMsg = {
          type: "frame",
          data,
          width: metadata?.deviceWidth || (state.viewport === "phone" ? 390 : 1280),
          height: metadata?.deviceHeight || (state.viewport === "phone" ? 844 : 800),
          url: state.url,
          title: state.title,
        };
        state.lastFrame = frameMsg;
        broadcast(frameMsg);
      } else if (msg.method === "Page.frameNavigated") {
        const frame = msg.params?.frame;
        if (frame && !frame.parentId && typeof frame.url === "string") {
          state.url = frame.url;
          broadcastState();
        }
      } else if (msg.method === "Runtime.consoleAPICalled") {
        const kind = msg.params?.type || "log";
        const args = Array.isArray(msg.params?.args) ? msg.params.args : [];
        const text = args
          .map((a) => (typeof a.value === "string" ? a.value : a.description || String(a.value ?? "")))
          .join(" ")
          .slice(0, 300);
        const level = kind === "error" ? "error" : kind === "warning" ? "warn" : "info";
        pushLimited(state.consoleLogs, { ts: nowIso(), level, message: text });
        broadcastTelemetry();
      } else if (msg.method === "Runtime.exceptionThrown") {
        const details = msg.params?.exceptionDetails;
        const text = details?.exception?.description || details?.text || "Uncaught exception";
        pushLimited(state.pageErrors, String(text).slice(0, 300));
        broadcastTelemetry();
      } else if (msg.method === "Network.requestWillBeSent") {
        const { requestId, request } = msg.params || {};
        if (requestId && request?.url) {
          reqStart.set(requestId, {
            method: request.method || "GET",
            url: request.url,
            startedAt: Date.now(),
          });
        }
      } else if (msg.method === "Network.responseReceived") {
        const { requestId, response } = msg.params || {};
        const meta = reqStart.get(requestId);
        if (meta && response) {
          reqStart.delete(requestId);
          const status = typeof response.status === "number" ? response.status : null;
          if ((status !== null && status >= 400) || response.mimeType === "application/json") {
            pushLimited(state.networkLogs, {
              ts: nowIso(),
              method: meta.method,
              url: meta.url.slice(0, 240),
              status,
              durationMs: Date.now() - meta.startedAt,
              failed: status !== null && status >= 400,
            });
            broadcastTelemetry();
          }
        }
      } else if (msg.method === "Network.loadingFailed") {
        const { requestId, errorText } = msg.params || {};
        const meta = reqStart.get(requestId);
        if (meta) {
          reqStart.delete(requestId);
          pushLimited(state.networkLogs, {
            ts: nowIso(),
            method: meta.method,
            url: `${meta.url.slice(0, 180)} (${errorText || "failed"})`,
            status: null,
            durationMs: Date.now() - meta.startedAt,
            failed: true,
          });
          broadcastTelemetry();
        }
      }
    });
  });

  await sendCdp("Page.enable");
  await sendCdp("Runtime.enable");
  await sendCdp("Network.enable");
  await applyViewport("desktop");
  if (INITIAL_URL && INITIAL_URL !== "about:blank") {
    await navigateTo(INITIAL_URL);
  }
}

async function handleClientMessage(msg) {
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "designMode") {
    state.designMode = Boolean(msg.enabled);
    broadcastState();
    return;
  }
  if (msg.type === "takeover") {
    state.control = "human";
    broadcastState();
    return;
  }
  if (msg.type === "handback") {
    state.control = state.verifierActive ? "agent" : "idle";
    broadcastState();
    return;
  }
  if (msg.type === "viewport") {
    await applyViewport(msg.viewport);
    return;
  }
  if (msg.type === "pick") {
    await pickElementAt(msg.x, msg.y);
    return;
  }
  if (msg.type === "navigate") {
    if (msg.back) {
      await sendCdp("Runtime.evaluate", { expression: "window.history.back()" }).catch(() => undefined);
    } else if (msg.forward) {
      await sendCdp("Runtime.evaluate", { expression: "window.history.forward()" }).catch(() => undefined);
    } else if (msg.reload) {
      await sendCdp("Page.reload", { ignoreCache: false }).catch(() => undefined);
    } else if (typeof msg.url === "string") {
      await navigateTo(msg.url);
    }
    return;
  }
  if (state.control !== "human") return;

  if (msg.type === "mouse") {
    await sendCdp("Input.dispatchMouseEvent", {
      type: msg.eventType,
      x: Number(msg.x) || 0,
      y: Number(msg.y) || 0,
      button: msg.button || "left",
      clickCount: Number(msg.clickCount) || 1,
      deltaX: Number(msg.deltaX) || 0,
      deltaY: Number(msg.deltaY) || 0,
    }).catch(() => undefined);
  } else if (msg.type === "key") {
    await sendCdp("Input.dispatchKeyEvent", {
      type: msg.eventType,
      key: msg.key,
      code: msg.code,
      text: msg.text,
      windowsVirtualKeyCode: msg.keyCode,
      modifiers: Number(msg.modifiers) || 0,
    }).catch(() => undefined);
  }
}

function attachWsClient(socket) {
  const client = { socket, buffer: Buffer.alloc(0) };
  clients.add(client);

  sendToClient(client, {
    type: "state",
    control: state.control,
    url: state.url,
    viewport: state.viewport,
    designMode: state.designMode,
    verifierActive: state.verifierActive,
    verifierStep: state.verifierStep,
  });
  sendToClient(client, {
    type: "telemetry",
    consoleLogs: state.consoleLogs,
    pageErrors: state.pageErrors,
    networkLogs: state.networkLogs,
    verifierSteps: state.verifierSteps,
  });
  if (state.lastFrame) {
    sendToClient(client, state.lastFrame);
  } else {
    void sendCdp("Page.captureScreenshot", { format: "jpeg", quality: 72 })
      .then((res) => {
        if (res && typeof res.data === "string") {
          const width = state.viewport === "phone" ? 390 : 1280;
          const height = state.viewport === "phone" ? 844 : 800;
          const frameMsg = {
            type: "frame",
            data: res.data,
            width,
            height,
            url: state.url,
            title: state.title,
          };
          state.lastFrame = frameMsg;
          sendToClient(client, frameMsg);
        }
      })
      .catch(() => undefined);
  }

  socket.on("data", (chunk) => {
    client.buffer = Buffer.concat([client.buffer, chunk]);
    while (client.buffer.length >= 2) {
      const b0 = client.buffer[0];
      const b1 = client.buffer[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;
      if (payloadLen === 126) {
        if (client.buffer.length < 4) return;
        payloadLen = client.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (client.buffer.length < 10) return;
        payloadLen = Number(client.buffer.readBigUInt64BE(2));
        offset = 10;
      }
      const maskLen = masked ? 4 : 0;
      if (client.buffer.length < offset + maskLen + payloadLen) return;
      const mask = masked ? client.buffer.subarray(offset, offset + 4) : null;
      const raw = client.buffer.subarray(offset + maskLen, offset + maskLen + payloadLen);
      client.buffer = client.buffer.subarray(offset + maskLen + payloadLen);

      if (opcode === 0x08) {
        clients.delete(client);
        socket.end();
        return;
      }
      if (opcode === 0x09) {
        socket.write(encodeWsFrame("", 0x0a));
        continue;
      }
      if (opcode !== 0x01) continue;

      const decoded = Buffer.alloc(raw.length);
      for (let i = 0; i < raw.length; i += 1) {
        decoded[i] = mask ? raw[i] ^ mask[i % 4] : raw[i];
      }
      try {
        const parsed = JSON.parse(decoded.toString("utf8"));
        void handleClientMessage(parsed);
      } catch {
        void 0;
      }
    }
  });

  socket.on("close", () => clients.delete(client));
  socket.on("error", () => clients.delete(client));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 1_000_000) reject(new Error("Payload too large"));
    });
    req.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function writeJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(body);
}

const server = http.createServer(async (req, res) => {
  const parsed = new URL(req.url || "/", `http://127.0.0.1:${BRIDGE_PORT}`);

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    });
    res.end();
    return;
  }

  if (parsed.pathname === "/health") {
    writeJson(res, 200, {
      ok: true,
      cdpConnected: Boolean(cdpWs && cdpWs.readyState === WebSocket.OPEN),
      control: state.control,
      url: state.url,
      viewport: state.viewport,
      verifierActive: state.verifierActive,
      verifierStep: state.verifierStep,
    });
    return;
  }

  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ")
    ? authHeader.slice(7).trim()
    : parsed.searchParams.get("token") || "";

  if (!verifyToken(token)) {
    writeJson(res, 401, { error: "Unauthorized" });
    return;
  }

  if (parsed.pathname === "/state" && req.method === "GET") {
    writeJson(res, 200, {
      control: state.control,
      url: state.url,
      viewport: state.viewport,
      designMode: state.designMode,
      verifierActive: state.verifierActive,
      verifierStep: state.verifierStep,
      consoleLogs: state.consoleLogs,
      pageErrors: state.pageErrors,
      networkLogs: state.networkLogs,
      verifierSteps: state.verifierSteps,
    });
    return;
  }

  if (parsed.pathname === "/control" && req.method === "POST") {
    try {
      const body = await readJsonBody(req);
      if (body.extraHeaders) {
        await applyExtraHeaders(body.extraHeaders);
      }
      if (typeof body.control === "string") {
        state.control = body.control;
      }
      if (typeof body.verifierActive === "boolean") {
        state.verifierActive = body.verifierActive;
      }
      if (body.verifierStep !== undefined) {
        state.verifierStep = body.verifierStep;
      }
      if (body.stepLog && typeof body.stepLog.detail === "string") {
        pushLimited(state.verifierSteps, {
          ts: nowIso(),
          status: body.stepLog.status || "run",
          detail: body.stepLog.detail,
        });
        broadcastTelemetry();
      }
      if (typeof body.viewport === "string") {
        await applyViewport(body.viewport);
      }
      if (typeof body.url === "string" && body.url.trim()) {
        await navigateTo(body.url.trim());
      }
      let screenshotDataUrl = null;
      if (body.action === "screenshot") {
        screenshotDataUrl = await captureScreenshot();
      }
      let actionResult = null;
      if (body.domAction && typeof body.domAction === "object") {
        actionResult = await runDomAction(body.domAction);
      }
      broadcastState();
      writeJson(res, 200, {
        ok: true,
        control: state.control,
        url: state.url,
        viewport: state.viewport,
        verifierActive: state.verifierActive,
        verifierStep: state.verifierStep,
        consoleLogs: state.consoleLogs,
        pageErrors: state.pageErrors,
        networkLogs: state.networkLogs,
        verifierSteps: state.verifierSteps,
        screenshotDataUrl,
        actionResult,
      });
    } catch (err) {
      writeJson(res, 400, { error: err instanceof Error ? err.message : String(err) });
    }
    return;
  }

  writeJson(res, 404, { error: "Not found" });
});

server.on("upgrade", (req, socket) => {
  const parsed = new URL(req.url || "/", `http://127.0.0.1:${BRIDGE_PORT}`);
  const token = parsed.searchParams.get("token") || "";
  if (parsed.pathname !== "/ws" || !verifyToken(token)) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
    socket.destroy();
    return;
  }
  const key = req.headers["sec-websocket-key"];
  if (!key || typeof key !== "string") {
    socket.write("HTTP/1.1 400 Bad Request\r\n\r\n");
    socket.destroy();
    return;
  }
  const accept = createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.write(
    [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      "\r\n",
    ].join("\r\n"),
  );
  attachWsClient(socket);
});

async function main() {
  const chromeBin = findChromeBinary();
  chromeProc = spawn(
    chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-setuid-sandbox",
      "--disable-dev-shm-usage",
      "--disable-gpu",
      `--remote-debugging-port=${CDP_PORT}`,
      "--remote-debugging-address=127.0.0.1",
      "--window-size=1280,800",
      "about:blank",
    ],
    { stdio: "ignore" },
  );

  chromeProc.on("error", (err) => {
    process.stderr.write(`Chromium spawn failed (${chromeBin}): ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });

  await connectCdp();
  server.listen(BRIDGE_PORT, "0.0.0.0", () => {
    process.stdout.write(`CALM browser bridge listening on :${BRIDGE_PORT}\n`);
  });
}

process.on("SIGTERM", () => {
  try {
    chromeProc?.kill("SIGTERM");
  } catch {
    void 0;
  }
  process.exit(0);
});

main().catch((err) => {
  process.stderr.write(`CALM browser bridge failed: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
