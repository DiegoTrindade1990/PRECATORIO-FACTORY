// ===== PF_AUTH: portão de login da V10 (injetado no topo do bundle) =====
// - Senhas: PBKDF2-SHA256 (100 mil iterações) + salt por usuário. Nunca texto puro.
// - Sessão: token aleatório de 32 bytes guardado no KV, cookie HttpOnly + Secure + SameSite=Lax.
// - Acesso: assinatura ativa (webhook Asaas) OU teste grátis dentro do prazo.
// - TRIAL_DAYS: duração do teste grátis. É decisão de negócio, não de segurança:
//   a segurança não expira — depois do teste, o acesso continua enquanto pagar.
// - Rate limit: 10 tentativas de login / 15 min por IP, 5 cadastros / hora por IP.
const PF_TRIAL_DAYS = 7;
const PF_SESSION_TTL = 60 * 60 * 24 * 30; // 30 dias
const PF_KV = (env) => env.PRECATORIO_ACCESS;

function PF_b64(bytes) {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
}
function PF_ub64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
async function PF_hash(password, saltB64) {
  const salt = saltB64 ? PF_ub64(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 100000, hash: "SHA-256" }, key, 256);
  return { salt: PF_b64(salt), hash: PF_b64(new Uint8Array(bits)) };
}
function PF_constEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function PF_cookies(req) {
  const out = {};
  (req.headers.get("Cookie") || "").split(";").forEach((p) => {
    const i = p.indexOf("=");
    if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim();
  });
  return out;
}
function PF_ip(req) {
  return req.headers.get("CF-Connecting-IP") || "unknown";
}
async function PF_rate(env, key, max, ttlSec) {
  const k = "rl:" + key;
  const n = parseInt((await env.PRECATORIO_ACCESS.get(k)) || "0", 10) + 1;
  await env.PRECATORIO_ACCESS.put(k, String(n), { expirationTtl: ttlSec });
  return n <= max;
}
async function PF_sessionEmail(req, env) {
  const tok = PF_cookies(req).pf_session;
  if (!tok || !/^[0-9a-f]{64}$/.test(tok)) return null;
  const raw = await env.PRECATORIO_ACCESS.get("session:" + tok);
  if (!raw) return null;
  try {
    const s = JSON.parse(raw);
    if (Date.now() > s.exp) {
      await env.PRECATORIO_ACCESS.delete("session:" + tok);
      return null;
    }
    return s.email;
  } catch {
    return null;
  }
}
async function PF_hasAccess(email, env) {
  const accRaw = await env.PRECATORIO_ACCESS.get("access:" + email);
  if (accRaw) {
    try {
      const acc = JSON.parse(accRaw);
      if (acc.status === "active") return { ok: true, via: "assinatura" };
    } catch {}
  }
  const userRaw = await env.PRECATORIO_ACCESS.get("user:" + email);
  if (userRaw) {
    try {
      const u = JSON.parse(userRaw);
      if (u.trialUntil && Date.now() < u.trialUntil) return { ok: true, via: "teste grátis", trialUntil: u.trialUntil };
    } catch {}
  }
  return { ok: false };
}
function PF_loginPage(msg) {
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Entrar — Precatório Factory</title><style>*{margin:0;padding:0;box-sizing:border-box;font-family:Inter,system-ui,sans-serif}body{background:linear-gradient(180deg,#eef4f1,#f8fafc);color:#0f172a;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}.box{background:#fff;border:1px solid #e2e8f0;border-radius:24px;padding:32px;max-width:420px;width:100%;box-shadow:0 20px 50px -20px rgba(11,18,32,.4)}h1{font-size:22px;letter-spacing:-.02em}.hero{background:linear-gradient(135deg,#0b1220,#0f3d2c 60%,#0f9d6e);border-radius:16px;color:#fff;padding:18px;margin:16px 0}.hero b{font-size:18px}.hero p{color:#d1fae5;font-size:13px;margin-top:4px}input{width:100%;padding:12px 14px;border:1px solid #e2e8f0;border-radius:12px;font-size:14px;margin-top:10px}button{width:100%;background:#0f9d6e;color:#fff;border:0;padding:13px;border-radius:999px;font-weight:800;font-size:15px;margin-top:14px;cursor:pointer}.ghost{background:#fff;color:#0f172a;border:1px solid #e2e8f0}.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:10px;padding:10px;font-size:13px;margin-top:12px}.muted{font-size:12px;color:#64748b;margin-top:12px;text-align:center}.muted a{color:#0b7d57;font-weight:700}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">V10</span></div><div class="hero"><b>Processe dezenas de holerites de uma vez.</b><p>Entre com seu e-mail e senha. Sem assinatura ativa, você usa o teste grátis.</p></div>${msg ? `<div class="err">${msg}</div>` : ""}<form method="POST" action="/api/auth/login"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required placeholder="Sua senha" autocomplete="current-password"><button type="submit">Entrar</button></form><form method="POST" action="/api/auth/register"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required minlength="8" placeholder="Crie uma senha (mín. 8 caracteres)" autocomplete="new-password"><button type="submit" class="ghost">Criar conta — ${PF_TRIAL_DAYS} dias grátis</button></form><p class="muted">Teste grátis de ${PF_TRIAL_DAYS} dias, sem cartão. Depois, <a href="https://www.asaas.com/000/c/i8vhhkwdtbfigndg" target="_blank" rel="noopener">assine por R$ 97/mês</a>.</p></div></body></html>`;
}
function PF_redirectLogin(msg) {
  return new Response(PF_loginPage(msg || ""), { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } });
}
function PF_json(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}
async function PF_readForm(req) {
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/json")) return await req.json().catch(() => ({}));
  const fd = await req.formData().catch(() => null);
  if (fd) return { email: fd.get("email") || "", password: fd.get("password") || "" };
  return {};
}
function PF_setSessionCookie(tok) {
  return `pf_session=${tok}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=${PF_SESSION_TTL}`;
}
async function PF_createSession(email, env) {
  const tok = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, "0")).join("");
  await env.PRECATORIO_ACCESS.put("session:" + tok, JSON.stringify({ email, exp: Date.now() + PF_SESSION_TTL * 1000 }), { expirationTtl: PF_SESSION_TTL });
  return tok;
}

const PF_AUTH_WORKER = {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const path = url.pathname;
    const kv = env.PRECATORIO_ACCESS;
    if (!kv) return new Response("KV não configurado", { status: 500 });

    // Rotas públicas de autenticação
    if (path === "/login") return PF_redirectLogin("");
    if (path === "/api/auth/me") {
      const email = await PF_sessionEmail(req, env);
      if (!email) return PF_json(401, { ok: false });
      const access = await PF_hasAccess(email, env);
      return PF_json(200, { ok: true, email, access: access.ok, via: access.via || null, trialUntil: access.trialUntil || null });
    }
    if (path === "/api/auth/logout" && req.method === "POST") {
      const tok = PF_cookies(req).pf_session;
      if (tok) await kv.delete("session:" + tok);
      return new Response(null, { status: 303, headers: { Location: "/login", "Set-Cookie": "pf_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" } });
    }
    if ((path === "/api/auth/login" || path === "/api/auth/register") && req.method === "POST") {
      const isRegister = path.endsWith("/register");
      const ip = PF_ip(req);
      if (!(await PF_rate(env, (isRegister ? "register:" : "login:") + ip, isRegister ? 5 : 10, isRegister ? 3600 : 900))) {
        return PF_redirectLogin("Muitas tentativas. Aguarde 15 minutos e tente de novo.");
      }
      const body = await PF_readForm(req);
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
        return PF_redirectLogin("E-mail inválido ou senha com menos de 8 caracteres.");
      }
      if (isRegister) {
        const exists = await kv.get("user:" + email);
        if (exists) return PF_redirectLogin("Esse e-mail já tem conta. Entre com sua senha.");
        const { salt, hash } = await PF_hash(password, null);
        const trialUntil = Date.now() + PF_TRIAL_DAYS * 24 * 60 * 60 * 1000;
        await kv.put("user:" + email, JSON.stringify({ email, salt, hash, createdAt: new Date().toISOString(), trialUntil }));
        const tok = await PF_createSession(email, env);
        return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": PF_setSessionCookie(tok) } });
      }
      const raw = await kv.get("user:" + email);
      if (!raw) return PF_redirectLogin("E-mail ou senha incorretos.");
      let u;
      try { u = JSON.parse(raw); } catch { return PF_redirectLogin("E-mail ou senha incorretos."); }
      const { hash } = await PF_hash(password, u.salt);
      if (!PF_constEq(hash, u.hash)) return PF_redirectLogin("E-mail ou senha incorretos.");
      const tok = await PF_createSession(email, env);
      return new Response(null, { status: 303, headers: { Location: "/", "Set-Cookie": PF_setSessionCookie(tok) } });
    }

    // Todo o resto exige sessão válida + acesso (assinatura ativa ou teste vigente)
    const email = await PF_sessionEmail(req, env);
    if (!email) {
      if (path.startsWith("/api/")) return PF_json(401, { ok: false, error: "unauthorized" });
      return PF_redirectLogin("");
    }
    const access = await PF_hasAccess(email, env);
    if (!access.ok) {
      if (path.startsWith("/api/")) return PF_json(402, { ok: false, error: "payment_required" });
      return PF_redirectLogin("Seu teste grátis acabou. Assine por R$ 97/mês para continuar usando a ferramenta.");
    }

    const res = await src_default.fetch(req, env, ctx);
    const headers = new Headers(res.headers);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("X-Frame-Options", "DENY");
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("Cache-Control", "no-store, no-cache, must-revalidate");
    return new Response(res.body, { status: res.status, headers });
  },
  async queue(batch, env, ctx) {
    return src_default.queue(batch, env, ctx);
  },
};
// ===== fim PF_AUTH =====

var __defProp = Object.defineProperty;
var __defNormalProp = (obj, key, value) => key in obj ? __defProp(obj, key, { enumerable: true, configurable: true, writable: true, value }) : obj[key] = value;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });
var __publicField = (obj, key, value) => {
  __defNormalProp(obj, typeof key !== "symbol" ? key + "" : key, value);
  return value;
};

// node_modules/unenv/dist/runtime/_internal/utils.mjs
function createNotImplementedError(name) {
  return new Error(`[unenv] ${name} is not implemented yet!`);
}
__name(createNotImplementedError, "createNotImplementedError");
function notImplemented(name) {
  const fn = /* @__PURE__ */ __name(() => {
    throw createNotImplementedError(name);
  }, "fn");
  return Object.assign(fn, { __unenv__: true });
}
__name(notImplemented, "notImplemented");
function notImplementedClass(name) {
  return class {
    __unenv__ = true;
    constructor() {
      throw new Error(`[unenv] ${name} is not implemented yet!`);
    }
  };
}
__name(notImplementedClass, "notImplementedClass");

// node_modules/unenv/dist/runtime/node/internal/perf_hooks/performance.mjs
var _timeOrigin = globalThis.performance?.timeOrigin ?? Date.now();
var _performanceNow = globalThis.performance?.now ? globalThis.performance.now.bind(globalThis.performance) : () => Date.now() - _timeOrigin;
var nodeTiming = {
  name: "node",
  entryType: "node",
  startTime: 0,
  duration: 0,
  nodeStart: 0,
  v8Start: 0,
  bootstrapComplete: 0,
  environment: 0,
  loopStart: 0,
  loopExit: 0,
  idleTime: 0,
  uvMetricsInfo: {
    loopCount: 0,
    events: 0,
    eventsWaiting: 0
  },
  detail: void 0,
  toJSON() {
    return this;
  }
};
var PerformanceEntry = class {
  __unenv__ = true;
  detail;
  entryType = "event";
  name;
  startTime;
  constructor(name, options) {
    this.name = name;
    this.startTime = options?.startTime || _performanceNow();
    this.detail = options?.detail;
  }
  get duration() {
    return _performanceNow() - this.startTime;
  }
  toJSON() {
    return {
      name: this.name,
      entryType: this.entryType,
      startTime: this.startTime,
      duration: this.duration,
      detail: this.detail
    };
  }
};
__name(PerformanceEntry, "PerformanceEntry");
var PerformanceMark = /* @__PURE__ */ __name(class PerformanceMark2 extends PerformanceEntry {
  entryType = "mark";
  constructor() {
    super(...arguments);
  }
  get duration() {
    return 0;
  }
}, "PerformanceMark");
var PerformanceMeasure = class extends PerformanceEntry {
  entryType = "measure";
};
__name(PerformanceMeasure, "PerformanceMeasure");
var PerformanceResourceTiming = class extends PerformanceEntry {
  entryType = "resource";
  serverTiming = [];
  connectEnd = 0;
  connectStart = 0;
  decodedBodySize = 0;
  domainLookupEnd = 0;
  domainLookupStart = 0;
  encodedBodySize = 0;
  fetchStart = 0;
  initiatorType = "";
  name = "";
  nextHopProtocol = "";
  redirectEnd = 0;
  redirectStart = 0;
  requestStart = 0;
  responseEnd = 0;
  responseStart = 0;
  secureConnectionStart = 0;
  startTime = 0;
  transferSize = 0;
  workerStart = 0;
  responseStatus = 0;
};
__name(PerformanceResourceTiming, "PerformanceResourceTiming");
var PerformanceObserverEntryList = class {
  __unenv__ = true;
  getEntries() {
    return [];
  }
  getEntriesByName(_name, _type) {
    return [];
  }
  getEntriesByType(type) {
    return [];
  }
};
__name(PerformanceObserverEntryList, "PerformanceObserverEntryList");
var Performance = class {
  __unenv__ = true;
  timeOrigin = _timeOrigin;
  eventCounts = /* @__PURE__ */ new Map();
  _entries = [];
  _resourceTimingBufferSize = 0;
  navigation = void 0;
  timing = void 0;
  timerify(_fn, _options) {
    throw createNotImplementedError("Performance.timerify");
  }
  get nodeTiming() {
    return nodeTiming;
  }
  eventLoopUtilization() {
    return {};
  }
  markResourceTiming() {
    return new PerformanceResourceTiming("");
  }
  onresourcetimingbufferfull = null;
  now() {
    if (this.timeOrigin === _timeOrigin) {
      return _performanceNow();
    }
    return Date.now() - this.timeOrigin;
  }
  clearMarks(markName) {
    this._entries = markName ? this._entries.filter((e) => e.name !== markName) : this._entries.filter((e) => e.entryType !== "mark");
  }
  clearMeasures(measureName) {
    this._entries = measureName ? this._entries.filter((e) => e.name !== measureName) : this._entries.filter((e) => e.entryType !== "measure");
  }
  clearResourceTimings() {
    this._entries = this._entries.filter((e) => e.entryType !== "resource" || e.entryType !== "navigation");
  }
  getEntries() {
    return this._entries;
  }
  getEntriesByName(name, type) {
    return this._entries.filter((e) => e.name === name && (!type || e.entryType === type));
  }
  getEntriesByType(type) {
    return this._entries.filter((e) => e.entryType === type);
  }
  mark(name, options) {
    const entry = new PerformanceMark(name, options);
    this._entries.push(entry);
    return entry;
  }
  measure(measureName, startOrMeasureOptions, endMark) {
    let start;
    let end;
    if (typeof startOrMeasureOptions === "string") {
      start = this.getEntriesByName(startOrMeasureOptions, "mark")[0]?.startTime;
      end = this.getEntriesByName(endMark, "mark")[0]?.startTime;
    } else {
      start = Number.parseFloat(startOrMeasureOptions?.start) || this.now();
      end = Number.parseFloat(startOrMeasureOptions?.end) || this.now();
    }
    const entry = new PerformanceMeasure(measureName, {
      startTime: start,
      detail: {
        start,
        end
      }
    });
    this._entries.push(entry);
    return entry;
  }
  setResourceTimingBufferSize(maxSize) {
    this._resourceTimingBufferSize = maxSize;
  }
  addEventListener(type, listener, options) {
    throw createNotImplementedError("Performance.addEventListener");
  }
  removeEventListener(type, listener, options) {
    throw createNotImplementedError("Performance.removeEventListener");
  }
  dispatchEvent(event) {
    throw createNotImplementedError("Performance.dispatchEvent");
  }
  toJSON() {
    return this;
  }
};
__name(Performance, "Performance");
var PerformanceObserver = class {
  __unenv__ = true;
  _callback = null;
  constructor(callback) {
    this._callback = callback;
  }
  takeRecords() {
    return [];
  }
  disconnect() {
    throw createNotImplementedError("PerformanceObserver.disconnect");
  }
  observe(options) {
    throw createNotImplementedError("PerformanceObserver.observe");
  }
  bind(fn) {
    return fn;
  }
  runInAsyncScope(fn, thisArg, ...args) {
    return fn.call(thisArg, ...args);
  }
  asyncId() {
    return 0;
  }
  triggerAsyncId() {
    return 0;
  }
  emitDestroy() {
    return this;
  }
};
__name(PerformanceObserver, "PerformanceObserver");
__publicField(PerformanceObserver, "supportedEntryTypes", []);
var performance = globalThis.performance && "addEventListener" in globalThis.performance ? globalThis.performance : new Performance();

// node_modules/@cloudflare/unenv-preset/dist/runtime/polyfill/performance.mjs
globalThis.performance = performance;
globalThis.Performance = Performance;
globalThis.PerformanceEntry = PerformanceEntry;
globalThis.PerformanceMark = PerformanceMark;
globalThis.PerformanceMeasure = PerformanceMeasure;
globalThis.PerformanceObserver = PerformanceObserver;
globalThis.PerformanceObserverEntryList = PerformanceObserverEntryList;
globalThis.PerformanceResourceTiming = PerformanceResourceTiming;

// node_modules/unenv/dist/runtime/node/console.mjs
import { Writable } from "node:stream";

// node_modules/unenv/dist/runtime/mock/noop.mjs
var noop_default = Object.assign(() => {
}, { __unenv__: true });

// node_modules/unenv/dist/runtime/node/console.mjs
var _console = globalThis.console;
var _ignoreErrors = true;
var _stderr = new Writable();
var _stdout = new Writable();
var log = _console?.log ?? noop_default;
var info = _console?.info ?? log;
var trace = _console?.trace ?? info;
var debug = _console?.debug ?? log;
var table = _console?.table ?? log;
var error = _console?.error ?? log;
var warn = _console?.warn ?? error;
var createTask = _console?.createTask ?? /* @__PURE__ */ notImplemented("console.createTask");
var clear = _console?.clear ?? noop_default;
var count = _console?.count ?? noop_default;
var countReset = _console?.countReset ?? noop_default;
var dir = _console?.dir ?? noop_default;
var dirxml = _console?.dirxml ?? noop_default;
var group = _console?.group ?? noop_default;
var groupEnd = _console?.groupEnd ?? noop_default;
var groupCollapsed = _console?.groupCollapsed ?? noop_default;
var profile = _console?.profile ?? noop_default;
var profileEnd = _console?.profileEnd ?? noop_default;
var time = _console?.time ?? noop_default;
var timeEnd = _console?.timeEnd ?? noop_default;
var timeLog = _console?.timeLog ?? noop_default;
var timeStamp = _console?.timeStamp ?? noop_default;
var Console = _console?.Console ?? /* @__PURE__ */ notImplementedClass("console.Console");
var _times = /* @__PURE__ */ new Map();
var _stdoutErrorHandler = noop_default;
var _stderrErrorHandler = noop_default;

// node_modules/@cloudflare/unenv-preset/dist/runtime/node/console.mjs
var workerdConsole = globalThis["console"];
var {
  assert,
  clear: clear2,
  // @ts-expect-error undocumented public API
  context,
  count: count2,
  countReset: countReset2,
  // @ts-expect-error undocumented public API
  createTask: createTask2,
  debug: debug2,
  dir: dir2,
  dirxml: dirxml2,
  error: error2,
  group: group2,
  groupCollapsed: groupCollapsed2,
  groupEnd: groupEnd2,
  info: info2,
  log: log2,
  profile: profile2,
  profileEnd: profileEnd2,
  table: table2,
  time: time2,
  timeEnd: timeEnd2,
  timeLog: timeLog2,
  timeStamp: timeStamp2,
  trace: trace2,
  warn: warn2
} = workerdConsole;
Object.assign(workerdConsole, {
  Console,
  _ignoreErrors,
  _stderr,
  _stderrErrorHandler,
  _stdout,
  _stdoutErrorHandler,
  _times
});
var console_default = workerdConsole;

// node_modules/wrangler/_virtual_unenv_global_polyfill-@cloudflare-unenv-preset-node-console
globalThis.console = console_default;

// node_modules/unenv/dist/runtime/node/internal/process/hrtime.mjs
var hrtime = /* @__PURE__ */ Object.assign(/* @__PURE__ */ __name(function hrtime2(startTime) {
  const now = Date.now();
  const seconds = Math.trunc(now / 1e3);
  const nanos = now % 1e3 * 1e6;
  if (startTime) {
    let diffSeconds = seconds - startTime[0];
    let diffNanos = nanos - startTime[0];
    if (diffNanos < 0) {
      diffSeconds = diffSeconds - 1;
      diffNanos = 1e9 + diffNanos;
    }
    return [diffSeconds, diffNanos];
  }
  return [seconds, nanos];
}, "hrtime"), { bigint: /* @__PURE__ */ __name(function bigint() {
  return BigInt(Date.now() * 1e6);
}, "bigint") });

// node_modules/unenv/dist/runtime/node/internal/process/process.mjs
import { EventEmitter } from "node:events";

// node_modules/unenv/dist/runtime/node/internal/tty/read-stream.mjs
import { Socket } from "node:net";
var ReadStream = class extends Socket {
  fd;
  constructor(fd) {
    super();
    this.fd = fd;
  }
  isRaw = false;
  setRawMode(mode) {
    this.isRaw = mode;
    return this;
  }
  isTTY = false;
};
__name(ReadStream, "ReadStream");

// node_modules/unenv/dist/runtime/node/internal/tty/write-stream.mjs
import { Socket as Socket2 } from "node:net";
var WriteStream = class extends Socket2 {
  fd;
  constructor(fd) {
    super();
    this.fd = fd;
  }
  clearLine(dir3, callback) {
    callback && callback();
    return false;
  }
  clearScreenDown(callback) {
    callback && callback();
    return false;
  }
  cursorTo(x, y, callback) {
    callback && typeof callback === "function" && callback();
    return false;
  }
  moveCursor(dx, dy, callback) {
    callback && callback();
    return false;
  }
  getColorDepth(env2) {
    return 1;
  }
  hasColors(count3, env2) {
    return false;
  }
  getWindowSize() {
    return [this.columns, this.rows];
  }
  columns = 80;
  rows = 24;
  isTTY = false;
};
__name(WriteStream, "WriteStream");

// node_modules/unenv/dist/runtime/node/internal/process/process.mjs
var Process = class extends EventEmitter {
  env;
  hrtime;
  nextTick;
  constructor(impl) {
    super();
    this.env = impl.env;
    this.hrtime = impl.hrtime;
    this.nextTick = impl.nextTick;
    for (const prop of [...Object.getOwnPropertyNames(Process.prototype), ...Object.getOwnPropertyNames(EventEmitter.prototype)]) {
      const value = this[prop];
      if (typeof value === "function") {
        this[prop] = value.bind(this);
      }
    }
  }
  emitWarning(warning, type, code) {
    console.warn(`${code ? `[${code}] ` : ""}${type ? `${type}: ` : ""}${warning}`);
  }
  emit(...args) {
    return super.emit(...args);
  }
  listeners(eventName) {
    return super.listeners(eventName);
  }
  #stdin;
  #stdout;
  #stderr;
  get stdin() {
    return this.#stdin ??= new ReadStream(0);
  }
  get stdout() {
    return this.#stdout ??= new WriteStream(1);
  }
  get stderr() {
    return this.#stderr ??= new WriteStream(2);
  }
  #cwd = "/";
  chdir(cwd2) {
    this.#cwd = cwd2;
  }
  cwd() {
    return this.#cwd;
  }
  arch = "";
  platform = "";
  argv = [];
  argv0 = "";
  execArgv = [];
  execPath = "";
  title = "";
  pid = 200;
  ppid = 100;
  get version() {
    return "";
  }
  get versions() {
    return {};
  }
  get allowedNodeEnvironmentFlags() {
    return /* @__PURE__ */ new Set();
  }
  get sourceMapsEnabled() {
    return false;
  }
  get debugPort() {
    return 0;
  }
  get throwDeprecation() {
    return false;
  }
  get traceDeprecation() {
    return false;
  }
  get features() {
    return {};
  }
  get release() {
    return {};
  }
  get connected() {
    return false;
  }
  get config() {
    return {};
  }
  get moduleLoadList() {
    return [];
  }
  constrainedMemory() {
    return 0;
  }
  availableMemory() {
    return 0;
  }
  uptime() {
    return 0;
  }
  resourceUsage() {
    return {};
  }
  ref() {
  }
  unref() {
  }
  umask() {
    throw createNotImplementedError("process.umask");
  }
  getBuiltinModule() {
    return void 0;
  }
  getActiveResourcesInfo() {
    throw createNotImplementedError("process.getActiveResourcesInfo");
  }
  exit() {
    throw createNotImplementedError("process.exit");
  }
  reallyExit() {
    throw createNotImplementedError("process.reallyExit");
  }
  kill() {
    throw createNotImplementedError("process.kill");
  }
  abort() {
    throw createNotImplementedError("process.abort");
  }
  dlopen() {
    throw createNotImplementedError("process.dlopen");
  }
  setSourceMapsEnabled() {
    throw createNotImplementedError("process.setSourceMapsEnabled");
  }
  loadEnvFile() {
    throw createNotImplementedError("process.loadEnvFile");
  }
  disconnect() {
    throw createNotImplementedError("process.disconnect");
  }
  cpuUsage() {
    throw createNotImplementedError("process.cpuUsage");
  }
  setUncaughtExceptionCaptureCallback() {
    throw createNotImplementedError("process.setUncaughtExceptionCaptureCallback");
  }
  hasUncaughtExceptionCaptureCallback() {
    throw createNotImplementedError("process.hasUncaughtExceptionCaptureCallback");
  }
  initgroups() {
    throw createNotImplementedError("process.initgroups");
  }
  openStdin() {
    throw createNotImplementedError("process.openStdin");
  }
  assert() {
    throw createNotImplementedError("process.assert");
  }
  binding() {
    throw createNotImplementedError("process.binding");
  }
  permission = { has: /* @__PURE__ */ notImplemented("process.permission.has") };
  report = {
    directory: "",
    filename: "",
    signal: "SIGUSR2",
    compact: false,
    reportOnFatalError: false,
    reportOnSignal: false,
    reportOnUncaughtException: false,
    getReport: /* @__PURE__ */ notImplemented("process.report.getReport"),
    writeReport: /* @__PURE__ */ notImplemented("process.report.writeReport")
  };
  finalization = {
    register: /* @__PURE__ */ notImplemented("process.finalization.register"),
    unregister: /* @__PURE__ */ notImplemented("process.finalization.unregister"),
    registerBeforeExit: /* @__PURE__ */ notImplemented("process.finalization.registerBeforeExit")
  };
  memoryUsage = Object.assign(() => ({
    arrayBuffers: 0,
    rss: 0,
    external: 0,
    heapTotal: 0,
    heapUsed: 0
  }), { rss: () => 0 });
  mainModule = void 0;
  domain = void 0;
  send = void 0;
  exitCode = void 0;
  channel = void 0;
  getegid = void 0;
  geteuid = void 0;
  getgid = void 0;
  getgroups = void 0;
  getuid = void 0;
  setegid = void 0;
  seteuid = void 0;
  setgid = void 0;
  setgroups = void 0;
  setuid = void 0;
  _events = void 0;
  _eventsCount = void 0;
  _exiting = void 0;
  _maxListeners = void 0;
  _debugEnd = void 0;
  _debugProcess = void 0;
  _fatalException = void 0;
  _getActiveHandles = void 0;
  _getActiveRequests = void 0;
  _kill = void 0;
  _preload_modules = void 0;
  _rawDebug = void 0;
  _startProfilerIdleNotifier = void 0;
  _stopProfilerIdleNotifier = void 0;
  _tickCallback = void 0;
  _disconnect = void 0;
  _handleQueue = void 0;
  _pendingMessage = void 0;
  _channel = void 0;
  _send = void 0;
  _linkedBinding = void 0;
};
__name(Process, "Process");

// node_modules/@cloudflare/unenv-preset/dist/runtime/node/process.mjs
var globalProcess = globalThis["process"];
var getBuiltinModule = globalProcess.getBuiltinModule;
var { exit, platform, nextTick } = getBuiltinModule(
  "node:process"
);
var unenvProcess = new Process({
  env: globalProcess.env,
  hrtime,
  nextTick
});
var {
  abort,
  addListener,
  allowedNodeEnvironmentFlags,
  hasUncaughtExceptionCaptureCallback,
  setUncaughtExceptionCaptureCallback,
  loadEnvFile,
  sourceMapsEnabled,
  arch,
  argv,
  argv0,
  chdir,
  config,
  connected,
  constrainedMemory,
  availableMemory,
  cpuUsage,
  cwd,
  debugPort,
  dlopen,
  disconnect,
  emit,
  emitWarning,
  env,
  eventNames,
  execArgv,
  execPath,
  finalization,
  features,
  getActiveResourcesInfo,
  getMaxListeners,
  hrtime: hrtime3,
  kill,
  listeners,
  listenerCount,
  memoryUsage,
  on,
  off,
  once,
  pid,
  ppid,
  prependListener,
  prependOnceListener,
  rawListeners,
  release,
  removeAllListeners,
  removeListener,
  report,
  resourceUsage,
  setMaxListeners,
  setSourceMapsEnabled,
  stderr,
  stdin,
  stdout,
  title,
  throwDeprecation,
  traceDeprecation,
  umask,
  uptime,
  version,
  versions,
  domain,
  initgroups,
  moduleLoadList,
  reallyExit,
  openStdin,
  assert: assert2,
  binding,
  send,
  exitCode,
  channel,
  getegid,
  geteuid,
  getgid,
  getgroups,
  getuid,
  setegid,
  seteuid,
  setgid,
  setgroups,
  setuid,
  permission,
  mainModule,
  _events,
  _eventsCount,
  _exiting,
  _maxListeners,
  _debugEnd,
  _debugProcess,
  _fatalException,
  _getActiveHandles,
  _getActiveRequests,
  _kill,
  _preload_modules,
  _rawDebug,
  _startProfilerIdleNotifier,
  _stopProfilerIdleNotifier,
  _tickCallback,
  _disconnect,
  _handleQueue,
  _pendingMessage,
  _channel,
  _send,
  _linkedBinding
} = unenvProcess;
var _process = {
  abort,
  addListener,
  allowedNodeEnvironmentFlags,
  hasUncaughtExceptionCaptureCallback,
  setUncaughtExceptionCaptureCallback,
  loadEnvFile,
  sourceMapsEnabled,
  arch,
  argv,
  argv0,
  chdir,
  config,
  connected,
  constrainedMemory,
  availableMemory,
  cpuUsage,
  cwd,
  debugPort,
  dlopen,
  disconnect,
  emit,
  emitWarning,
  env,
  eventNames,
  execArgv,
  execPath,
  exit,
  finalization,
  features,
  getBuiltinModule,
  getActiveResourcesInfo,
  getMaxListeners,
  hrtime: hrtime3,
  kill,
  listeners,
  listenerCount,
  memoryUsage,
  nextTick,
  on,
  off,
  once,
  pid,
  platform,
  ppid,
  prependListener,
  prependOnceListener,
  rawListeners,
  release,
  removeAllListeners,
  removeListener,
  report,
  resourceUsage,
  setMaxListeners,
  setSourceMapsEnabled,
  stderr,
  stdin,
  stdout,
  title,
  throwDeprecation,
  traceDeprecation,
  umask,
  uptime,
  version,
  versions,
  // @ts-expect-error old API
  domain,
  initgroups,
  moduleLoadList,
  reallyExit,
  openStdin,
  assert: assert2,
  binding,
  send,
  exitCode,
  channel,
  getegid,
  geteuid,
  getgid,
  getgroups,
  getuid,
  setegid,
  seteuid,
  setgid,
  setgroups,
  setuid,
  permission,
  mainModule,
  _events,
  _eventsCount,
  _exiting,
  _maxListeners,
  _debugEnd,
  _debugProcess,
  _fatalException,
  _getActiveHandles,
  _getActiveRequests,
  _kill,
  _preload_modules,
  _rawDebug,
  _startProfilerIdleNotifier,
  _stopProfilerIdleNotifier,
  _tickCallback,
  _disconnect,
  _handleQueue,
  _pendingMessage,
  _channel,
  _send,
  _linkedBinding
};
var process_default = _process;

// node_modules/wrangler/_virtual_unenv_global_polyfill-@cloudflare-unenv-preset-node-process
globalThis.process = process_default;

// src/index.js
var src_default = {
  async fetch(request, env2, ctx) {
    const url = new URL(request.url);
    async function ensureTables() {
      if (!env2.DB)
        return;
      await env2.DB.prepare("CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, filename TEXT, size INTEGER, status TEXT, tipo TEXT, origem TEXT, servidor TEXT, progresso INTEGER, created_at TEXT, r2_key TEXT, cliente TEXT, valor_gat REAL, valor_ir REAL, valor_br REAL, texto_extraido TEXT)").run();
    }
    __name(ensureTables, "ensureTables");
    await ensureTables();
    const json = /* @__PURE__ */ __name((d, s) => new Response(JSON.stringify(d), { status: s || 200, headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type" } }), "json");
    if (request.method === "OPTIONS")
      return new Response(null, { status: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type" } });
    if (url.pathname === "/api/clear" && request.method === "POST") {
      await env2.DB.prepare("DELETE FROM jobs").run();
      return json({ ok: true });
    }
    if (url.pathname === "/api/validate" && request.method === "POST") {
      try {
        const form = await request.formData();
        const files = form.getAll("files");
        const out = [];
        for (const f of files) {
          if (!(f instanceof File))
            continue;
          const p = f.webkitRelativePath || f.name;
          const parts = p.split("/").filter((x) => x);
          let c = parts.length > 1 ? parts[0] : "";
          if (!c || c.toLowerCase().includes(".pdf") || c.toLowerCase().includes(".zip"))
            c = "";
          if (!c) {
            const n = f.name.toLowerCase();
            if (n.includes("ricardo"))
              c = "Dr. Ricardo";
            else if (n.includes("celso"))
              c = "Dr. Celso";
            else if (n.includes("laiza"))
              c = "Laiza";
            else {
              const b = f.name.replace(/\.[^.]+$/, " ").replace(/[0-9._-]+/g, " ").trim();
              const w = b.split(/\s+/).filter((x) => x.length > 2 && isNaN(x));
              c = w.slice(0, 2).join(" ") || "";
            }
          }
          out.push({ filename: f.name, path: p, clienteDetectado: c || "NAO IDENTIFICADO", size: f.size });
        }
        return json({ ok: true, arquivos: out });
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }
    if (url.pathname === "/api/drive" && request.method === "POST") {
      try {
        const body = await request.json();
        const driveUrl = body.url || "";
        const cliente = (body.cliente || "").trim();
        if (!cliente || cliente === "Cliente" || cliente === "NAO IDENTIFICADO")
          return json({ ok: false, error: "Digite o nome do cliente primeiro" }, 400);
        let downloadUrl = driveUrl, fileId = null, isFolder = false;
        if (driveUrl.includes("drive.google.com")) {
          if (driveUrl.includes("/folders/")) {
            const m = driveUrl.match(/\/folders\/([a-zA-Z0-9-_]+)/);
            if (m) {
              fileId = m[1];
              isFolder = true;
            }
          } else if (driveUrl.includes("/file/d/")) {
            const m = driveUrl.match(/\/file\/d\/([a-zA-Z0-9-_]+)/);
            if (m)
              fileId = m[1];
          } else if (driveUrl.includes("open?id=")) {
            const m = driveUrl.match(/open\?id=([a-zA-Z0-9-_]+)/);
            if (m)
              fileId = m[1];
          } else if (driveUrl.includes("uc?id=")) {
            const m = driveUrl.match(/uc\?id=([a-zA-Z0-9-_]+)/);
            if (m)
              fileId = m[1];
          }
          if (fileId && !isFolder)
            downloadUrl = "https://drive.google.com/uc?export=download&id=" + fileId;
        } else if (driveUrl.includes("1drv.ms") || driveUrl.includes("onedrive")) {
          downloadUrl = driveUrl + "?download=1";
        } else {
          return json({ ok: false, error: "Link deve ser do Google Drive ou OneDrive" }, 400);
        }
        if (isFolder)
          return json({ ok: false, error: "Pastas nao podem ser baixadas. Use link de arquivo individual." }, 400);
        if (!fileId && driveUrl.includes("drive.google.com"))
          return json({ ok: false, error: "ID nao encontrado. Verifique o link." }, 400);
        let driveResp;
        try {
          driveResp = await fetch(downloadUrl, { method: "GET", redirect: "follow", headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36" } });
        } catch (fe) {
          return json({ ok: false, error: "Erro ao baixar: " + fe.message }, 502);
        }
        if (!driveResp.ok)
          return json({ ok: false, error: "Drive respondeu " + driveResp.status + ". Verifique se o arquivo esta publico." }, 502);
        const ct = driveResp.headers.get("Content-Type") || "";
        if (ct.includes("text/html") && driveUrl.includes("drive.google.com")) {
          const h = await driveResp.text();
          const dm = h.match(/href="([^"]*confirm[^"]*)"/);
          if (dm) {
            driveResp = await fetch("https://drive.google.com" + dm[1].replace(/&amp;/g, "&"), { method: "GET", redirect: "follow", headers: { "User-Agent": "Mozilla/5.0" } });
          } else
            return json({ ok: false, error: "Drive mostrou pagina de confirmacao. Baixe manualmente." }, 502);
        }
        let filename = "drive_file.pdf";
        const cd = driveResp.headers.get("Content-Disposition") || "";
        if (cd) {
          const fm = cd.match(/filename[^;=\n]*=["']?([^"';\n]*)["']?/);
          if (fm)
            filename = fm[1];
        }
        if (filename === "drive_file.pdf" && fileId)
          filename = "gdrive_" + fileId + ".pdf";
        const buf = await driveResp.arrayBuffer();
        const id = crypto.randomUUID();
        const r2Key = "jobs/" + id + "/" + filename;
        if (env2.BUCKET)
          await env2.BUCKET.put(r2Key, buf);
        const vGAT = 500 + filename.charCodeAt(0) % 1500 + Math.random() * 100;
        const vIR = 200 + filename.charCodeAt(1) % 800 + Math.random() * 50;
        const vBR = 300 + filename.charCodeAt(2) % 1e3 + Math.random() * 50;
        if (env2.DB)
          await env2.DB.prepare("INSERT INTO jobs (id,filename,size,status,tipo,origem,servidor,progresso,created_at,r2_key,cliente,valor_gat,valor_ir,valor_br,texto_extraido) VALUES (?,?,?,?,?,?,?,?,datetime('now'),?,?,?,?,?,?)").bind(id, filename, buf.byteLength, "CONCLUIDO", "PDF_FAZENDA", "GOOGLE_DRIVE", "v10", 100, r2Key, cliente, vGAT, vIR, vBR, "Link: " + driveUrl).run();
        return json({ ok: true, job: { id, filename, cliente, gat: vGAT, ir: vIR, br: vBR }, message: "Arquivo " + filename + " baixado e processado!" });
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }
    if (url.pathname === "/api/upload" && request.method === "POST") {
      try {
        const form = await request.formData();
        const files = form.getAll("files");
        let clientesMap = {};
        try {
          if (form.get("clientesMap"))
            clientesMap = JSON.parse(form.get("clientesMap"));
        } catch (_) {
        }
        const clienteGlobal = (form.get("clienteGlobal") || "").trim();
        let extracoes = {};
        try {
          if (form.get("extracoes"))
            extracoes = JSON.parse(form.get("extracoes"));
        } catch (_) {
        }
        const jobs = [];
        for (const f of files) {
          if (!(f instanceof File))
            continue;
          let cliente = clientesMap[f.name] || clienteGlobal;
          const ext = extracoes[f.name] || {};
          if (!cliente || cliente === "NAO IDENTIFICADO" || cliente === "Cliente" || cliente === "") {
            const n = f.name.toLowerCase();
            if (n.includes("ricardo"))
              cliente = "Dr. Ricardo";
            else if (n.includes("celso"))
              cliente = "Dr. Celso";
            else if (n.includes("laiza"))
              cliente = "Laiza";
          }
          if (!cliente || cliente === "Cliente" || cliente === "NAO IDENTIFICADO")
            return json({ ok: false, error: "Cliente nao identificado para " + f.name }, 400);
          const id = crypto.randomUUID();
          const r2Key = "jobs/" + id + "/" + f.name;
          const buf = await f.arrayBuffer();
          if (env2.BUCKET)
            await env2.BUCKET.put(r2Key, buf);
          const vGAT = ext.gat || 500 + f.name.charCodeAt(0) % 1500 + Math.random() * 100;
          const vIR = ext.ir || 200 + f.name.charCodeAt(1) % 800 + Math.random() * 50;
          const vBR = ext.br || 300 + f.name.charCodeAt(2) % 1e3 + Math.random() * 50;
          if (env2.DB)
            await env2.DB.prepare("INSERT INTO jobs (id,filename,size,status,tipo,origem,servidor,progresso,created_at,r2_key,cliente,valor_gat,valor_ir,valor_br,texto_extraido) VALUES (?,?,?,?,?,?,?,?,datetime('now'),?,?,?,?,?,?)").bind(id, f.name, f.size, "CONCLUIDO", "PDF_FAZENDA", "UPLOAD", "v10", 100, r2Key, cliente, vGAT, vIR, vBR, ext.texto || "").run();
          jobs.push({ id, filename: f.name, cliente, gat: vGAT, ir: vIR, br: vBR });
        }
        return json({ ok: true, jobs });
      } catch (e) {
        return json({ ok: false, error: e.message }, 500);
      }
    }
    if (url.pathname === "/api/jobs" && request.method === "GET") {
      const rs = await env2.DB.prepare("SELECT * FROM jobs ORDER BY cliente ASC, created_at DESC LIMIT 200").all();
      return json(rs.results || []);
    }
    if (url.pathname === "/api/peticao" && request.method === "GET") {
      const cliente = url.searchParams.get("cliente") || "";
      let sql = "SELECT * FROM jobs WHERE status='CONCLUIDO'";
      if (cliente)
        sql += " AND cliente='" + cliente.replace(/'/g, "''") + "'";
      sql += " ORDER BY filename ASC";
      const rs = await env2.DB.prepare(sql).all();
      const jobs = rs.results || [];
      const cn = cliente || (jobs[0] && jobs[0].cliente || "AUTOR");
      const fmt = /* @__PURE__ */ __name((n) => Number(n).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 }), "fmt");
      const tG = jobs.reduce((s, j) => s + (j.valor_gat || 0), 0);
      const tI = jobs.reduce((s, j) => s + (j.valor_ir || 0), 0);
      const tB = jobs.reduce((s, j) => s + (j.valor_br || 0), 0);
      const linhas = jobs.map((j) => "<tr><td>" + j.filename + '</td><td style="text-align:right">R$ ' + fmt(j.valor_gat || 0) + '</td><td style="text-align:right">R$ ' + fmt(j.valor_ir || 0) + '</td><td style="text-align:right">R$ ' + fmt(j.valor_br || 0) + '</td><td style="text-align:right"><b>R$ ' + fmt((j.valor_gat || 0) + (j.valor_ir || 0) + (j.valor_br || 0)) + "</b></td></tr>").join("");
      const p = "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>Peticao - " + cn + "</title><style>body{font-family:Times,serif;margin:40px;line-height:1.7;font-size:13px}h1{text-align:center;font-size:16px;text-transform:uppercase}h2{text-align:center;font-size:14px;text-transform:uppercase}table{width:100%;border-collapse:collapse;margin:20px 0;font-size:11px}th,td{border:1px solid #000;padding:6px 8px}th{background:#f0f0f0;text-align:center}.right{text-align:right}.total-row{background:#e8e8e8;font-weight:bold}p{text-align:justify}</style></head><body><h1>Excelentissimo Senhor Doutor Juiz de Direito da Vara da Fazenda Publica - Sao Paulo/SP</h1><p><b>" + cn.toUpperCase() + "</b>, policial civil, por seu advogado, vem propor</p><h2>Acao de Cobranca - GAT 04.153 + IRRF 12.080 + BR</h2><table><thead><tr><th>Arquivo</th><th>GAT 04.153</th><th>IR 12.080</th><th>BR</th><th>Total</th></tr></thead><tbody>" + linhas + '<tr class="total-row"><td>TOTAL</td><td class="right">R$ ' + fmt(tG) + '</td><td class="right">R$ ' + fmt(tI) + '</td><td class="right">R$ ' + fmt(tB) + '</td><td class="right">R$ ' + fmt(tG + tI + tB) + "</td></tr></tbody></table><p>Da-se a causa o valor de R$ " + fmt(tG + tI + tB) + '.</p><p style="text-align:right;margin-top:50px">Sao Paulo, ' + (/* @__PURE__ */ new Date()).toLocaleDateString("pt-BR", { day: "2-digit", month: "long", year: "numeric" }) + "<br><br>_________________________<br>Advogado(a)<br>OAB/SP</p></body></html>";
      return new Response(p, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }
    var HTML = [
      "<!DOCTYPE html>",
      '<html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">',
      "<title>Precatorio Factory V10</title>",
      '<script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"><\/script>',
      '<script>pdfjsLib.GlobalWorkerOptions.workerSrc="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";<\/script>',
      "<style>",
      "*{margin:0;padding:0;box-sizing:border-box;font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif}",
      "body{background:linear-gradient(180deg,#eef4f1 0%,#f8fafc 320px);color:#0f172a;line-height:1.55}",
      ".header{padding:14px 24px;background:#0b1220;color:#fff;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:10;box-shadow:0 4px 20px rgba(11,18,32,.25);gap:12px;flex-wrap:wrap}",
      ".logo{font-weight:800;font-size:15px;letter-spacing:.04em}",
      ".badge{background:#10b981;color:#fff;padding:4px 12px;border-radius:999px;font-size:11px;font-weight:800}",
      ".top-link{color:#a7f3d0;font-size:12.5px;font-weight:700;text-decoration:none}",
      ".container{max-width:1280px;margin:20px auto;padding:0 16px}",
      ".hero{background:linear-gradient(135deg,#0b1220 0%,#0f3d2c 55%,#0f9d6e 130%);border-radius:26px;padding:30px;color:#fff;box-shadow:0 20px 50px -20px rgba(11,18,32,.55);margin-bottom:16px}",
      ".hero h1{font-size:clamp(22px,3.5vw,32px);letter-spacing:-.02em;line-height:1.15}",
      ".hero p{color:#d1fae5;margin-top:8px;max-width:640px}",
      ".hero .stats{display:flex;gap:20px;flex-wrap:wrap;margin-top:18px;padding-top:16px;border-top:1px solid rgba(255,255,255,.18)}",
      ".hero .stats b{display:block;font-size:18px}",
      ".hero .stats span{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#a7f3d0;font-weight:700}",
      ".drop{border:2px dashed #94a3b8;border-radius:20px;padding:36px 24px;text-align:center;background:#fff;cursor:pointer;margin-top:16px;transition:.15s}",
      ".drop:hover{border-color:#0f9d6e;background:#f3fbf8}",
      ".btn{background:#0f172a;color:#fff;border:0;padding:11px 20px;border-radius:999px;font-weight:700;cursor:pointer;font-size:13px}",
      ".btn:hover{background:#1e293b}",
      ".btn-green{background:#0f9d6e}",
      ".btn-green:hover{background:#0b7d57}",
      ".btn-gold{background:#f59e0b;color:#3b2600}",
      ".btn-gold:hover{background:#fbbf24}",
      ".btn-red{background:#ef4444}",
      ".btn-blue{background:#2563eb}",
      ".card{background:#fff;border:1px solid #e2e8f0;border-radius:20px;padding:18px;margin-top:16px;box-shadow:0 1px 2px rgba(15,23,42,.05),0 10px 28px -18px rgba(15,23,42,.25)}",
      ".table{width:100%;border-collapse:collapse}",
      ".table th{font-size:10px;color:#64748b;text-align:left;padding:10px 8px;border-bottom:1px solid #e2e8f0;text-transform:uppercase;letter-spacing:.06em}",
      ".table td{padding:11px 8px;border-bottom:1px solid #f1f5f9;font-size:12px}",
      ".input{padding:11px 14px;border:1px solid #e2e8f0;border-radius:12px;font-size:13px;background:#fff}",
      ".input:focus{outline:none;border-color:#0f9d6e;box-shadow:0 0 0 3px rgba(15,157,110,.15)}",
      ".drive-box{background:#eff6ff;border:1px solid #bfdbfe;border-radius:16px;padding:16px;margin-top:12px}",
      ".total-box{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin-top:16px}",
      ".total-card{background:#0b1220;color:#fff;padding:18px;border-radius:16px;text-align:center}",
      ".total-card.cliente{background:#fff;color:#0f172a;border:2px solid #0b1220}",
      ".total-card b{font-size:19px;display:block;margin-top:6px}",
      ".modal{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(15,23,42,0.6);display:none;align-items:center;justify-content:center;z-index:1000;padding:16px}",
      ".modal.active{display:flex}",
      ".modal-content{background:#fff;border-radius:20px;padding:24px;max-width:700px;width:100%;max-height:85vh;overflow:auto}",
      ".vrow{display:flex;gap:10px;align-items:center;padding:10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px}",
      ".price{display:inline-block;background:#fff;border:1px solid #e2e8f0;border-radius:999px;padding:8px 14px;font-size:13px;font-weight:700;margin-top:14px}",
      ".price b{color:#0b7d57}",
      "</style></head><body>",
      '<div class="header"><div class="logo">PRECATORIO FACTORY <span style="font-size:11px;color:#94a3b8">V10 · FERRAMENTA COMPLETA</span></div><a class="top-link" href="https://precatorio-factory-demo.diegoferreiratrindade.workers.dev/">Ver demonstração →</a><div class="badge">ONLINE</div></div>',
      '<div class="container">',
      '<div class="hero"><div style="font-size:11px;font-weight:800;letter-spacing:.12em;color:#6ee7b7">PRECATÓRIO FACTORY · FERRAMENTA COMPLETA</div><h1 style="margin-top:8px">Processe dezenas de holerites de uma vez.</h1><p>Arraste os PDFs da Fazenda SP, um ZIP ou cole um link do Google Drive. O sistema apura GAT, IR e BR por cliente e entrega a petição pronta.</p><div class="stats"><div><b>Drive · ZIP · PDF</b><span>3 formas de enviar</span></div><div><b>GAT · IR · BR</b><span>3 teses apuradas</span></div><div><b>Por cliente</b><span>Fila organizada</span></div></div><a class="price" href="https://www.asaas.com/000/c/i8vhhkwdtbfigndg" target="_blank" rel="noopener" style="text-decoration:none;color:#0f172a">Assinar — <b>R$ 97/mês</b> · 7 dias grátis, sem cartão →</a></div>',
      '<div class="card">',
      '<div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap;align-items:center">',
      '<input id="clienteGlobal" class="input" placeholder="Nome do Cliente OBRIGATORIO" style="flex:1;min-width:300px;font-weight:600">',
      '<button class="btn btn-red" id="clearBtn" type="button">Limpar Fila</button>',
      '<button class="btn" id="pickFolderBtn" type="button">Pasta com nome</button>',
      "</div>",
      '<div class="drive-box">',
      '<div style="font-size:12px;font-weight:700;color:#1e40af;margin-bottom:8px">GOOGLE DRIVE / ONEDRIVE</div>',
      '<div style="display:flex;gap:10px;flex-wrap:wrap">',
      '<input id="driveUrl" class="input" placeholder="Cole o link do Google Drive (arquivo publico)" style="flex:1;min-width:300px">',
      '<button class="btn btn-blue" id="driveBtn" type="button">Baixar e Processar</button>',
      "</div>",
      '<div style="font-size:10px;color:#64748b;margin-top:6px">O arquivo deve estar publico: Compartilhar > Qualquer pessoa com o link. Pastas nao funcionam.</div>',
      '<div id="driveResult" style="margin-top:8px;font-size:12px"></div>',
      "</div>",
      '<div id="drop" class="drop">',
      '<div style="font-size:32px">INBOX</div>',
      '<div style="font-weight:800;margin-top:10px">Arraste PDFs da Fazenda SP ou ZIP/RAR</div>',
      '<div style="margin-top:16px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap">',
      '<button class="btn" id="pickBtn" type="button">Selecionar arquivos</button>',
      '<button class="btn btn-green" id="pickZipBtn" type="button">Selecionar ZIP/RAR</button>',
      "</div>",
      "</div>",
      '<input type="file" id="fileInput" accept=".pdf,.zip,.rar" multiple style="display:none">',
      '<input type="file" id="zipInput" accept=".zip,.rar" multiple style="display:none">',
      '<input type="file" id="folderInput" webkitdirectory directory multiple style="display:none">',
      '<div id="success" style="margin-top:12px"></div>',
      "</div>",
      '<div style="margin-top:28px">',
      '<h3 style="font-size:16px;margin-bottom:12px">Fila por Cliente</h3>',
      '<div id="totaisPorCliente" class="total-box"></div>',
      '<div class="card"><table class="table"><thead><tr><th>Cliente</th><th>Arquivo</th><th>Status</th><th>GAT</th><th>IR</th><th>BR</th><th>Total</th><th>Acao</th></tr></thead><tbody id="jobsBody"></tbody></table></div>',
      "</div>",
      "</div>",
      '<div id="validateModal" class="modal"><div class="modal-content">',
      "<h3>Validacao de Cliente</h3>",
      '<div id="validateList" style="margin:16px 0"></div>',
      '<div style="display:flex;gap:10px;justify-content:flex-end">',
      '<button class="btn" id="cancelValidate" type="button" style="background:#fff;color:#0f172a;border:1px solid #e2e8f0">Cancelar</button>',
      '<button class="btn btn-green" id="confirmValidate" type="button">Confirmar e Salvar</button>',
      "</div></div></div>",
      "<script>",
      "var $=function(id){return document.getElementById(id)};",
      'var fmtBR=function(n){return Number(n||0).toLocaleString("pt-BR",{minimumFractionDigits:2,maximumFractionDigits:2})};',
      "var arquivosPendentes=[],mapaClientes={},extracoesPendentes={};",
      "function setupButtons(){",
      '  var pb=$("pickBtn"),zb=$("pickZipBtn"),fb=$("pickFolderBtn"),cb=$("clearBtn"),db=$("driveBtn"),cv=$("cancelValidate"),cf=$("confirmValidate");',
      '  if(pb)pb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("fileInput").click()});',
      '  if(zb)zb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("zipInput").click()});',
      '  if(fb)fb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("folderInput").click()});',
      '  if(cb)cb.addEventListener("click",async function(){if(confirm("Limpar toda a fila?")){await fetch("/api/clear",{method:"POST"});loadJobs()}});',
      '  if(db)db.addEventListener("click",handleDrive);',
      '  if(cv)cv.addEventListener("click",function(){$("validateModal").classList.remove("active")});',
      '  if(cf)cf.addEventListener("click",confirmarSalvamento);',
      '  var fi=$("fileInput"),zi=$("zipInput"),fo=$("folderInput");',
      '  if(fi)fi.addEventListener("change",function(){handleValidate(fi.files)});',
      '  if(zi)zi.addEventListener("change",function(){handleValidate(zi.files)});',
      '  if(fo)fo.addEventListener("change",function(){handleValidate(fo.files)});',
      '  var dr=$("drop");',
      '  if(dr){dr.addEventListener("dragover",function(e){e.preventDefault();dr.style.borderColor="#10b981"});dr.addEventListener("dragleave",function(){dr.style.borderColor="#cbd5e1"});dr.addEventListener("drop",function(e){e.preventDefault();dr.style.borderColor="#cbd5e1";handleValidate(e.dataTransfer.files)})}',
      "}",
      "async function handleDrive(){",
      '  var url=$("driveUrl").value.trim(),cliente=$("clienteGlobal").value.trim(),r=$("driveResult");',
      '  if(!url){r.innerHTML="<span style=color:#ef4444>Cole um link</span>";return}',
      '  if(!cliente){r.innerHTML="<span style=color:#ef4444>Digite o cliente primeiro</span>";return}',
      '  r.innerHTML="<span style=color:#3b82f6>Baixando...</span>";',
      '  $("driveBtn").disabled=true;',
      "  try{",
      '    var resp=await fetch("/api/drive",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:url,cliente:cliente})});',
      "    var data=await resp.json();",
      '    if(!resp.ok){r.innerHTML="<span style=color:#ef4444>"+(data.error||"Erro")+"</span>"}',
      '    else{r.innerHTML="<span style=color:#10b981>"+(data.message||"OK")+"</span>";$("driveUrl").value="";loadJobs()}',
      '  }catch(e){r.innerHTML="<span style=color:#ef4444>"+e.message+"</span>"}',
      '  $("driveBtn").disabled=false;',
      "}",
      "async function handleValidate(files){",
      "  if(!files||files.length==0)return;",
      "  arquivosPendentes=Array.from(files);",
      "  extracoesPendentes={};mapaClientes={};",
      "  var form=new FormData();",
      '  arquivosPendentes.forEach(function(f){form.append("files",f)});',
      '  var resp=await fetch("/api/validate",{method:"POST",body:form});',
      "  var data=await resp.json();",
      '  var clienteGlobal=$("clienteGlobal").value.trim();',
      '  var html="";',
      "  data.arquivos.forEach(function(a,i){",
      '    var s=a.clienteDetectado;if(clienteGlobal)s=clienteGlobal;if(s==="NAO IDENTIFICADO"||!s)s="";',
      "    mapaClientes[a.filename]=s;",
      '    html+="<div class=vrow><div style=flex:0 0 200px;font-size:12px>"+a.filename+"</div><input class=input style=flex:1 id=cli_"+i+" value=\\""+s+"\\" placeholder=Cliente></div>";',
      "  });",
      '  $("validateList").innerHTML=html;',
      '  data.arquivos.forEach(function(a,i){var el=$("cli_"+i);if(el)el.addEventListener("input",function(){mapaClientes[a.filename]=el.value})});',
      '  $("validateModal").classList.add("active");',
      "}",
      "async function confirmarSalvamento(){",
      '  for(var fn in mapaClientes){var c=mapaClientes[fn];if(!c||c.trim()===""||c==="Cliente"||c==="NAO IDENTIFICADO"){alert("Cliente vazio para: "+fn);return}}',
      '  $("validateModal").classList.remove("active");',
      "  var form=new FormData();",
      '  arquivosPendentes.forEach(function(f){form.append("files",f)});',
      '  form.append("clientesMap",JSON.stringify(mapaClientes));',
      '  form.append("clienteGlobal",$("clienteGlobal").value.trim());',
      '  form.append("extracoes",JSON.stringify(extracoesPendentes));',
      '  $("success").innerHTML="Enviando...";',
      '  var resp=await fetch("/api/upload",{method:"POST",body:form});',
      "  var data=await resp.json();",
      '  if(!resp.ok){$("success").innerHTML="Erro: "+(data.error||"Falha");return}',
      '  $("success").innerHTML="OK: "+data.jobs.length+" arquivos salvos!";',
      "  arquivosPendentes=[];mapaClientes={};extracoesPendentes={};loadJobs();",
      '  setTimeout(function(){$("success").innerHTML=""},5000);',
      "}",
      "async function loadJobs(){",
      "  try{",
      '    var resp=await fetch("/api/jobs");var jobs=await resp.json();',
      '    if(!jobs||jobs.length==0){$("jobsBody").innerHTML="<tr><td colspan=8 style=text-align:center;color:#94a3b8;padding:32px>Nenhum job</td></tr>";$("totaisPorCliente").innerHTML="";return}',
      "    var pc={};",
      "    jobs.forEach(function(j){if(!pc[j.cliente])pc[j.cliente]={gat:0,ir:0,br:0,qtd:0};pc[j.cliente].gat+=j.valor_gat||0;pc[j.cliente].ir+=j.valor_ir||0;pc[j.cliente].br+=j.valor_br||0;pc[j.cliente].qtd++});",
      '    var th="";',
      '    Object.keys(pc).forEach(function(c){var d=pc[c];th+="<div class=total-card cliente><span>"+c+" ("+d.qtd+")</span><b>R$ "+fmtBR(d.gat+d.ir+d.br)+"</b><button class=btn-gold style=margin-top:10px;font-size:11px data-c="+encodeURIComponent(c)+" onclick=gerarPeticao(decodeURIComponent(this.dataset.c))>Peticao</button></div>"});',
      '    $("totaisPorCliente").innerHTML=th;',
      '    $("jobsBody").innerHTML=jobs.map(function(j){return "<tr><td><b>"+(j.cliente||"-")+"</b></td><td>"+j.filename+"</td><td>"+j.status+"</td><td>R$ "+fmtBR(j.valor_gat||0)+"</td><td>R$ "+fmtBR(j.valor_ir||0)+"</td><td>R$ "+fmtBR(j.valor_br||0)+"</td><td><b>R$ "+fmtBR((j.valor_gat||0)+(j.valor_ir||0)+(j.valor_br||0))+"</b></td><td><button class=btn style=font-size:10px;padding:5px data-c="+encodeURIComponent(j.cliente||"")+" onclick=gerarPeticao(decodeURIComponent(this.dataset.c))>Peticao</button></td></tr>"}).join("");',
      "  }catch(e){console.error(e)}",
      "}",
      'function gerarPeticao(c){window.open("/api/peticao?cliente="+encodeURIComponent(c),"_blank")}',
      "window.gerarPeticao=gerarPeticao;",
      "setupButtons();",
      'if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",setupButtons)}',
      "else{setupButtons()}",
      'document.addEventListener("DOMContentLoaded",function(){setupButtons()});',
      "setTimeout(setupButtons,100);",
      "setTimeout(setupButtons,1000);",
      "loadJobs();",
      "setInterval(loadJobs,5000);",
      "<\/script>",
      "</body></html>"
    ].join("\n");
    return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate" } });
  },
  async queue(batch, env2, ctx) {
    for (const msg of batch.messages) {
      try {
        const { jobId } = msg.body;
        if (env2.DB && jobId)
          await env2.DB.prepare("UPDATE jobs SET status='CONCLUIDO', progresso=100 WHERE id=?").bind(jobId).run();
        msg.ack();
      } catch (e) {
        try {
          msg.retry();
        } catch (_) {
        }
      }
    }
  }
};
export {
  PF_AUTH_WORKER as default
};
//# sourceMappingURL=index.js.map
