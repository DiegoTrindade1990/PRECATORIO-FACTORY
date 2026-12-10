// ===== PF_AUTH: portão de login da V10 (injetado no topo do bundle) =====
// - Senhas: PBKDF2-SHA256 (100 mil iterações) + salt por usuário. Nunca texto puro.
// - Sessão: token aleatório de 32 bytes guardado no KV, cookie HttpOnly + Secure + SameSite=Lax.
// - Acesso: assinatura ativa (webhook Asaas) OU teste grátis dentro do prazo.
// - TRIAL_DAYS: duração do teste grátis. É decisão de negócio, não de segurança:
//   a segurança não expira — depois do teste, o acesso continua enquanto pagar.
// - Rate limit: 10 tentativas de login / 15 min por IP, 5 cadastros / hora por IP.
// - v2.5: recuperação de senha assistida pelo dono (sem e-mail no projeto: o
//   usuário pede o código, o dono gera e envia pelo WhatsApp; o código tem
//   8 dígitos, hash SHA-256 no KV, 30 min de validade, uso único, 5 tentativas).
// - v2.5: analytics mínimo — só contadores no KV (stats:*), sem dados pessoais.
// - v2.5: CSP com nonce (sem 'unsafe-inline' para scripts) + headers de
//   segurança em TODAS as respostas do wrapper, não só nas autenticadas.
const PF_TRIAL_DAYS = 7;
const PF_SESSION_TTL = 60 * 60 * 24 * 30; // 30 dias
const PF_OWNER_EMAIL = "diegoferreiratrindade@gmail.com";
const PF_RESET_TTL_SEC = 30 * 60; // 30 minutos
const PF_RESET_MAX_ATTEMPTS = 5;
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
async function PF_sha256Hex(str) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, "0")).join("");
}
function PF_constEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function PF_esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function PF_nonce() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join("");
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
// Analytics mínimo: só contadores no KV (stats:*). Sem dados pessoais.
async function PF_stat(env, name) {
  try {
    const k = "stats:" + name;
    const n = parseInt((await env.PRECATORIO_ACCESS.get(k)) || "0", 10) + 1;
    await env.PRECATORIO_ACCESS.put(k, String(n));
  } catch {}
}
function PF_isOwner(email) {
  return email === PF_OWNER_EMAIL;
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
async function PF_deleteUserSessions(email, env) {
  const list = await env.PRECATORIO_ACCESS.list({ prefix: "session:", limit: 1000 });
  for (const k of list.keys) {
    const raw = await env.PRECATORIO_ACCESS.get(k.name);
    if (!raw) continue;
    try {
      const s = JSON.parse(raw);
      if (s.email === email) await env.PRECATORIO_ACCESS.delete(k.name);
    } catch {}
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
async function PF_listResetReqs(env) {
  const list = await env.PRECATORIO_ACCESS.list({ prefix: "resetreq:", limit: 100 });
  const reqs = [];
  for (const k of list.keys) {
    const v = await env.PRECATORIO_ACCESS.get(k.name);
    if (!v) continue;
    try { reqs.push(JSON.parse(v)); } catch {}
  }
  reqs.sort((a, b) => (b.requestedAt || "").localeCompare(a.requestedAt || ""));
  return reqs;
}
// ---- CSP e headers de segurança ----
function PF_csp(nonce) {
  // Sem 'unsafe-inline' para scripts: os scripts inline da V10 recebem o nonce
  // no wrapper; os botões "Petição" usam delegação de clique, não onclick.
  const script = "script-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net" + (nonce ? " 'nonce-" + nonce + "'" : "");
  return "default-src 'self'; " + script + "; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' https://cdnjs.cloudflare.com blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
}
function PF_cspUnsafe() {
  // Reserva: só usada se a página inicial vier com contagem inesperada de
  // scripts inline (nunca quebrar o funcionamento por causa da CSP).
  return "default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' https://cdnjs.cloudflare.com blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
}
function PF_applySec(headers, csp) {
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()");
  headers.set("Cache-Control", "no-store, no-cache, must-revalidate");
  if (csp) headers.set("Content-Security-Policy", csp);
  return headers;
}
function PF_headers(extra, csp) {
  return PF_applySec(new Headers(extra || {}), csp);
}
const PF_CSS = "*{margin:0;padding:0;box-sizing:border-box;font-family:Inter,system-ui,sans-serif}body{background:linear-gradient(180deg,#eef4f1,#f8fafc);color:#0f172a;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}.box{background:#fff;border:1px solid #e2e8f0;border-radius:24px;padding:32px;max-width:420px;width:100%;box-shadow:0 20px 50px -20px rgba(11,18,32,.4)}h1{font-size:22px;letter-spacing:-.02em}.hero{background:linear-gradient(135deg,#0b1220,#0f3d2c 60%,#0f9d6e);border-radius:16px;color:#fff;padding:18px;margin:16px 0}.hero b{font-size:18px}.hero p{color:#d1fae5;font-size:13px;margin-top:4px}input{width:100%;padding:12px 14px;border:1px solid #e2e8f0;border-radius:12px;font-size:14px;margin-top:10px}button{width:100%;background:#0f9d6e;color:#fff;border:0;padding:13px;border-radius:999px;font-weight:800;font-size:15px;margin-top:14px;cursor:pointer}.ghost{background:#fff;color:#0f172a;border:1px solid #e2e8f0}.tab{flex:1;background:#f1f5f9;color:#0f172a;padding:10px;border-radius:999px;font-size:14px}.tab.on{background:#0f172a;color:#fff}.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:10px;padding:10px;font-size:13px;margin-top:12px}.ok{background:#f0fdf4;border:1px solid #bbf7d0;color:#166534;border-radius:10px;padding:10px;font-size:13px;margin-top:12px}.muted{font-size:12px;color:#64748b;margin-top:12px;text-align:center}.muted a{color:#0b7d57;font-weight:700}.code{font-size:28px;letter-spacing:.3em;text-align:center;background:#f8fafc;border:1px dashed #94a3b8;border-radius:12px;padding:14px;margin:14px 0;font-weight:800}.row{display:flex;gap:8px;align-items:center;justify-content:space-between;border-bottom:1px solid #f1f5f9;padding:10px 0;font-size:13px}.row small{color:#64748b;display:block}.row button{width:auto;margin-top:0;padding:8px 14px;font-size:12px}";
function PF_html(html, nonce) {
  return new Response(html, { status: 200, headers: PF_headers({ "Content-Type": "text/html; charset=utf-8" }, PF_csp(nonce || null)) });
}
function PF_loginPage(msg, kind) {
  const nonce = PF_nonce();
  const box = msg ? `<div class="${kind === "ok" ? "ok" : "err"}">${PF_esc(msg)}</div>` : "";
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Entrar — Precatório Factory</title><style>${PF_CSS}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">V10</span></div><div class="hero"><b>Processe dezenas de holerites de uma vez.</b><p>Primeira vez aqui? Crie sua conta e use o teste grátis. Já tem conta? Entre com seu e-mail e senha.</p></div>${box}<div style="display:flex;gap:8px"><button type="button" class="tab on" id="tabLogin">Já tenho conta</button><button type="button" class="tab" id="tabRegister">Criar conta</button></div><div id="formLogin"><form method="POST" action="/api/auth/login"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required placeholder="Sua senha" autocomplete="current-password"><button type="submit">Entrar</button></form><p class="muted"><a href="/forgot">Esqueci minha senha</a></p></div><div id="formRegister" style="display:none"><form method="POST" action="/api/auth/register"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required minlength="8" placeholder="Crie uma senha (mín. 8 caracteres)" autocomplete="new-password"><button type="submit" class="ghost">Criar conta — ${PF_TRIAL_DAYS} dias grátis</button></form><p class="muted">Sem cartão. Depois do teste, assine por R$ 97/mês para continuar.</p></div><p class="muted">Teste grátis de ${PF_TRIAL_DAYS} dias, sem cartão. Depois, <a href="https://www.asaas.com/000/c/i8vhhkwdtbfigndg" target="_blank" rel="noopener">assine por R$ 97/mês</a>.</p></div><script nonce="${nonce}">function mostrar(q){document.getElementById("formLogin").style.display=q==="login"?"block":"none";document.getElementById("formRegister").style.display=q==="register"?"block":"none";document.getElementById("tabLogin").classList.toggle("on",q==="login");document.getElementById("tabRegister").classList.toggle("on",q==="register")}document.getElementById("tabLogin").addEventListener("click",function(){mostrar("login")});document.getElementById("tabRegister").addEventListener("click",function(){mostrar("register")});</script></body></html>`;
  return new Response(html, { status: 200, headers: PF_headers({ "Content-Type": "text/html; charset=utf-8" }, PF_csp(nonce)) });
}
function PF_forgotPage(msg) {
  const box = msg ? `<div class="ok">${PF_esc(msg)}</div>` : "";
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Recuperar senha — Precatório Factory</title><style>${PF_CSS}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">V10</span></div><h1 style="margin-top:16px">Esqueci minha senha</h1><p class="muted" style="text-align:left;margin-top:8px">Informe o e-mail da conta. O suporte do Precatório Factory vai te enviar um código de recuperação pelo WhatsApp. O código expira em 30 minutos e só pode ser usado uma vez.</p>${box}<form method="POST" action="/api/auth/forgot"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><button type="submit">Pedir código de recuperação</button></form><p class="muted"><a href="/login">Voltar para o login</a></p></div></body></html>`;
  return PF_html(html, null);
}
function PF_resetPage(msg, kind) {
  const box = msg ? `<div class="${kind === "ok" ? "ok" : "err"}">${PF_esc(msg)}</div>` : "";
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Redefinir senha — Precatório Factory</title><style>${PF_CSS}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">V10</span></div><h1 style="margin-top:16px">Redefinir senha</h1><p class="muted" style="text-align:left;margin-top:8px">Use o código de 8 dígitos enviado pelo suporte e crie uma nova senha.</p>${box}<form method="POST" action="/api/auth/reset"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="code" type="text" required minlength="8" maxlength="8" inputmode="numeric" pattern="[0-9]{8}" placeholder="Código de 8 dígitos" autocomplete="one-time-code"><input name="newPassword" type="password" required minlength="8" placeholder="Nova senha (mín. 8 caracteres)" autocomplete="new-password"><button type="submit">Trocar minha senha</button></form><p class="muted"><a href="/login">Voltar para o login</a></p></div></body></html>`;
  return PF_html(html, null);
}
function PF_adminResetPage(reqs, generated, errMsg) {
  const rows = reqs.length
    ? reqs.map((r) => `<div class="row"><div><b>${PF_esc(r.email)}</b><small>pedido em ${PF_esc(r.requestedAt || "")}</small></div><form method="POST" action="/api/auth/admin/reset-generate" style="margin:0"><input type="hidden" name="email" value="${PF_esc(r.email)}"><button type="submit">Gerar código</button></form></div>`).join("")
    : `<p class="muted">Nenhum pedido de recuperação pendente.</p>`;
  const gen = generated
    ? `<div class="ok">Código gerado para <b>${PF_esc(generated.email)}</b>. Ele aparece uma única vez aqui — copie e envie ao usuário pelo WhatsApp.</div><div class="code">${PF_esc(generated.code)}</div><p class="muted">Válido por 30 minutos, uso único, 5 tentativas. Depois de usado, as sessões antigas desse usuário são encerradas.</p>`
    : "";
  const err = errMsg ? `<div class="err">${PF_esc(errMsg)}</div>` : "";
  const html = `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Recuperação de senha — Admin</title><style>${PF_CSS}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">ADMIN</span></div><h1 style="margin-top:16px">Pedidos de recuperação</h1><p class="muted" style="text-align:left;margin-top:8px">O usuário pede o código em /forgot. Você gera aqui e envia pelo WhatsApp. O código nunca aparece para quem não está logado como dono.</p>${err}${gen}${rows}<p class="muted"><a href="/api/auth/admin/stats">Ver contadores (JSON)</a> · <a href="/">Abrir a ferramenta</a></p></div></body></html>`;
  return PF_html(html, null);
}
function PF_redirectLogin(msg, kind) {
  return PF_loginPage(msg || "", kind || "err");
}
function PF_json(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: PF_headers({ "Content-Type": "application/json" }) });
}
async function PF_readForm(req) {
  const ct = req.headers.get("Content-Type") || "";
  if (ct.includes("application/json")) return await req.json().catch(() => ({}));
  const fd = await req.formData().catch(() => null);
  if (fd) return { email: fd.get("email") || "", password: fd.get("password") || "" };
  return {};
}
async function PF_readFields(req, names) {
  const ct = req.headers.get("Content-Type") || "";
  const out = {};
  if (ct.includes("application/json")) {
    const j = await req.json().catch(() => ({}));
    names.forEach((n) => (out[n] = String(j[n] ?? "")));
    return out;
  }
  const fd = await req.formData().catch(() => null);
  if (fd) names.forEach((n) => (out[n] = String(fd.get(n) || "")));
  return out;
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
    if (path === "/forgot") return PF_forgotPage("");
    if (path === "/reset") return PF_resetPage("");
    if (path === "/api/auth/me") {
      const email = await PF_sessionEmail(req, env);
      if (!email) return PF_json(401, { ok: false });
      const access = await PF_hasAccess(email, env);
      return PF_json(200, { ok: true, email, access: access.ok, via: access.via || null, trialUntil: access.trialUntil || null });
    }
    if (path === "/api/auth/logout" && req.method === "POST") {
      const tok = PF_cookies(req).pf_session;
      if (tok) await kv.delete("session:" + tok);
      return new Response(null, { status: 303, headers: PF_headers({ Location: "/login", "Set-Cookie": "pf_session=; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=0" }) });
    }
    if (path === "/api/auth/forgot" && req.method === "POST") {
      const ip = PF_ip(req);
      if (!(await PF_rate(env, "forgot:" + ip, 5, 3600))) {
        return PF_forgotPage("Muitas tentativas. Aguarde uma hora e tente de novo.");
      }
      const body = await PF_readFields(req, ["email"]);
      const email = String(body.email || "").trim().toLowerCase();
      // Resposta sempre igual: não revela se o e-mail tem conta ou não.
      if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        const exists = await kv.get("user:" + email);
        if (exists) {
          await kv.put("resetreq:" + email, JSON.stringify({ email, requestedAt: new Date().toISOString() }), { expirationTtl: 2 * 24 * 60 * 60 });
          if (ctx && ctx.waitUntil) ctx.waitUntil(PF_stat(env, "reset_request"));
        }
      }
      return PF_forgotPage("Pedido registrado. O código de recuperação será enviado pelo suporte do Precatório Factory (WhatsApp). Ele expira em 30 minutos — se não receber, fale com o suporte.");
    }
    if (path === "/api/auth/reset" && req.method === "POST") {
      const ip = PF_ip(req);
      if (!(await PF_rate(env, "reset:" + ip, 10, 900))) {
        return PF_resetPage("Muitas tentativas. Aguarde 15 minutos e tente de novo.");
      }
      const body = await PF_readFields(req, ["email", "code", "newPassword"]);
      const email = String(body.email || "").trim().toLowerCase();
      const code = String(body.code || "").trim();
      const npw = String(body.newPassword || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{8}$/.test(code) || npw.length < 8) {
        return PF_resetPage("Dados inválidos. Confira o e-mail, o código de 8 dígitos e a nova senha (mín. 8 caracteres).");
      }
      const raw = await kv.get("reset:" + email);
      if (!raw) return PF_resetPage("Código inválido ou expirado. Peça um novo código ao suporte.");
      let rec;
      try { rec = JSON.parse(raw); } catch { return PF_resetPage("Código inválido ou expirado. Peça um novo código ao suporte."); }
      if (rec.used || Date.now() > rec.exp || (rec.attempts || 0) >= PF_RESET_MAX_ATTEMPTS) {
        await kv.delete("reset:" + email);
        return PF_resetPage("Código inválido ou expirado. Peça um novo código ao suporte.");
      }
      const h = await PF_sha256Hex(code);
      if (!PF_constEq(h, rec.hash)) {
        rec.attempts = (rec.attempts || 0) + 1;
        if (rec.attempts >= PF_RESET_MAX_ATTEMPTS) await kv.delete("reset:" + email);
        else await kv.put("reset:" + email, JSON.stringify(rec), { expirationTtl: Math.max(60, Math.floor((rec.exp - Date.now()) / 1000)) });
        return PF_resetPage("Código incorreto. Confira o código enviado pelo suporte.");
      }
      const uraw = await kv.get("user:" + email);
      if (!uraw) {
        await kv.delete("reset:" + email);
        return PF_resetPage("Conta não encontrada. Crie uma conta ou fale com o suporte.");
      }
      let u;
      try { u = JSON.parse(uraw); } catch { return PF_resetPage("Conta não encontrada. Crie uma conta ou fale com o suporte."); }
      const { salt, hash } = await PF_hash(npw, null);
      await kv.put("user:" + email, JSON.stringify({ ...u, salt, hash }));
      await kv.delete("reset:" + email);
      await PF_deleteUserSessions(email, env);
      if (ctx && ctx.waitUntil) ctx.waitUntil(PF_stat(env, "reset_done"));
      return PF_redirectLogin("Senha alterada. Entre com a nova senha.", "ok");
    }
    // Rotas do dono (admin): só a sessão do dono vê pedidos, códigos e contadores
    if (path === "/admin/reset") {
      const email = await PF_sessionEmail(req, env);
      if (!email || !PF_isOwner(email)) return PF_redirectLogin("");
      return PF_adminResetPage(await PF_listResetReqs(env), null, null);
    }
    if (path === "/api/auth/admin/reset-generate" && req.method === "POST") {
      const email = await PF_sessionEmail(req, env);
      if (!email || !PF_isOwner(email)) return PF_json(401, { ok: false, error: "unauthorized" });
      const body = await PF_readFields(req, ["email"]);
      const target = String(body.email || "").trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target)) return PF_adminResetPage(await PF_listResetReqs(env), null, "E-mail inválido.");
      const [ureq, u] = await Promise.all([kv.get("resetreq:" + target), kv.get("user:" + target)]);
      if (!u) return PF_adminResetPage(await PF_listResetReqs(env), null, "Esse e-mail não tem conta.");
      if (!ureq) return PF_adminResetPage(await PF_listResetReqs(env), null, "Não há pedido de recuperação pendente para esse e-mail.");
      const code = String(10000000 + Math.floor((crypto.getRandomValues(new Uint32Array(1))[0] % 90000000)));
      const hash = await PF_sha256Hex(code);
      const exp = Date.now() + PF_RESET_TTL_SEC * 1000;
      await kv.put("reset:" + target, JSON.stringify({ email: target, hash, exp, attempts: 0, used: false }), { expirationTtl: PF_RESET_TTL_SEC });
      await kv.delete("resetreq:" + target);
      if (ctx && ctx.waitUntil) ctx.waitUntil(PF_stat(env, "reset_code_generated"));
      return PF_adminResetPage(await PF_listResetReqs(env), { email: target, code });
    }
    if (path === "/api/auth/admin/stats") {
      const email = await PF_sessionEmail(req, env);
      if (!email || !PF_isOwner(email)) return PF_json(401, { ok: false, error: "unauthorized" });
      const list = await kv.list({ prefix: "stats:", limit: 100 });
      const out = {};
      for (const k of list.keys) out[k.name.slice(6)] = parseInt((await kv.get(k.name)) || "0", 10);
      return PF_json(200, { ok: true, stats: out });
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
        if (ctx && ctx.waitUntil) { ctx.waitUntil(PF_stat(env, "register")); ctx.waitUntil(PF_stat(env, "trial_start")); }
        return new Response(null, { status: 303, headers: PF_headers({ Location: "/", "Set-Cookie": PF_setSessionCookie(tok) }) });
      }
      const raw = await kv.get("user:" + email);
      if (!raw) return PF_redirectLogin("E-mail ou senha incorretos.");
      let u;
      try { u = JSON.parse(raw); } catch { return PF_redirectLogin("E-mail ou senha incorretos."); }
      const { hash } = await PF_hash(password, u.salt);
      if (!PF_constEq(hash, u.hash)) return PF_redirectLogin("E-mail ou senha incorretos.");
      const tok = await PF_createSession(email, env);
      if (ctx && ctx.waitUntil) ctx.waitUntil(PF_stat(env, "login"));
      return new Response(null, { status: 303, headers: PF_headers({ Location: "/", "Set-Cookie": PF_setSessionCookie(tok) }) });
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

    const h2 = new Headers(req.headers);
    h2.set("x-pf-email", email);
    const res = await src_default.fetch(new Request(req, { headers: h2 }), env, ctx);
    // Analytics: só contagens, sem dados pessoais
    if (ctx && ctx.waitUntil) {
      if (path === "/api/peticao" && res.status === 200) ctx.waitUntil(PF_stat(env, "petition"));
      else if (path === "/api/peticao" && res.status === 422) ctx.waitUntil(PF_stat(env, "petition_refused"));
      else if (path === "/api/upload" && req.method === "POST" && res.status === 200) ctx.waitUntil(PF_stat(env, "upload"));
    }
    const headers = new Headers(res.headers);
    PF_applySec(headers, null);
    const ct = res.headers.get("Content-Type") || "";
    if (ct.includes("text/html")) {
      const nonce = PF_nonce();
      const body = await res.text();
      const bare = (body.match(/<script>/g) || []).length;
      if (path === "/" && bare === 2) {
        // Página inicial: os 2 scripts inline recebem o nonce; CSP sem 'unsafe-inline'
        headers.set("Content-Security-Policy", PF_csp(nonce));
        return new Response(body.split("<script>").join('<script nonce="' + nonce + '">'), { status: res.status, headers });
      }
      if (path === "/") {
        // Contagem inesperada: não quebrar a página — CSP reserva com 'unsafe-inline'
        headers.set("Content-Security-Policy", PF_cspUnsafe());
        return new Response(body, { status: res.status, headers });
      }
      // Demais HTML (ex.: petição) não tem scripts: CSP restrita, sem inline
      headers.set("Content-Security-Policy", PF_csp(null));
      return new Response(body, { status: res.status, headers });
    }
    return new Response(res.body, { status: res.status, headers });
  },
  async queue(batch, env, ctx) {
    return src_default.queue(batch, env, ctx);
  },
};
// ===== fim PF_AUTH =====

// ===== Precatório Factory V10 — v2 (extração REAL) =====
// Mudanças v2 (2026-12-10):
// - Extração REAL no navegador (pdf.js): lê o texto do holerite da Fazenda SP
//   e apura por competência as rubricas 04.153 (GAT), 08.358 (GAT-AJ),
//   70.012/70.013 (IRRF) e 12.080 (ajuda-custo, NÃO é IR).
// - NUNCA mais valores inventados: sem extração real, o job fica ERRO.
// - ZIP recursivo (ZIP dentro de ZIP, pasta dentro de ZIP), pasta local,
//   arrastar pasta, Drive arquivo E pasta, OneDrive.
// - Barra de progresso + botão "Enviar para a fila" depois da extração.
// - Jobs salvos no KV por usuário (o Worker não tem D1/R2).
// - Petição com tabela por competência e rótulos corrigidos.
const ASAAS_LINK = "https://www.asaas.com/000/c/i8vhhkwdtbfigndg";
const DEMO_URL = "https://precatorio-factory-demo.diegoferreiratrindade.workers.dev/";

const HTML = `<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Precatorio Factory V10</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.min.js"><\/script>
<script>pdfjsLib.GlobalWorkerOptions.workerSrc="https://cdnjs.cloudflare.com/ajax/libs/pdf.js/3.11.174/pdf.worker.min.js";<\/script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jszip/3.10.1/jszip.min.js"><\/script>
<style>
*{margin:0;padding:0;box-sizing:border-box;font-family:Inter,system-ui,-apple-system,'Segoe UI',sans-serif}
body{background:linear-gradient(180deg,#eef4f1 0%,#f8fafc 320px);color:#0f172a;line-height:1.55}
.header{padding:14px 24px;background:#0b1220;color:#fff;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:10;box-shadow:0 4px 20px rgba(11,18,32,.25);gap:12px;flex-wrap:wrap}
.logo{font-weight:800;font-size:15px;letter-spacing:.04em}
.badge{background:#10b981;color:#fff;padding:4px 12px;border-radius:999px;font-size:11px;font-weight:800}
.top-link{color:#a7f3d0;font-size:12.5px;font-weight:700;text-decoration:none}
.container{max-width:1280px;margin:20px auto;padding:0 16px}
.hero{background:linear-gradient(135deg,#0b1220 0%,#0f3d2c 55%,#0f9d6e 130%);border-radius:26px;padding:30px;color:#fff;box-shadow:0 20px 50px -20px rgba(11,18,32,.55);margin-bottom:16px}
.hero h1{font-size:clamp(22px,3.5vw,32px);letter-spacing:-.02em;line-height:1.15}
.hero p{color:#d1fae5;margin-top:8px;max-width:640px}
.hero .stats{display:flex;gap:20px;flex-wrap:wrap;margin-top:18px;padding-top:16px;border-top:1px solid rgba(255,255,255,.18)}
.hero .stats b{display:block;font-size:18px}
.hero .stats span{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#a7f3d0;font-weight:700}
.drop{border:2px dashed #94a3b8;border-radius:20px;padding:36px 24px;text-align:center;background:#fff;cursor:pointer;margin-top:16px;transition:.15s}
.drop:hover{border-color:#0f9d6e;background:#f3fbf8}
.btn{background:#0f172a;color:#fff;border:0;padding:11px 20px;border-radius:999px;font-weight:700;cursor:pointer;font-size:13px}
.btn:hover{background:#1e293b}
.btn:disabled{opacity:.5;cursor:wait}
.btn-green{background:#0f9d6e}
.btn-green:hover{background:#0b7d57}
.btn-gold{background:#f59e0b;color:#3b2600}
.btn-gold:hover{background:#fbbf24}
.btn-red{background:#ef4444}
.btn-blue{background:#2563eb}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:20px;padding:18px;margin-top:16px;box-shadow:0 1px 2px rgba(15,23,42,.05),0 10px 28px -18px rgba(15,23,42,.25)}
.table{width:100%;border-collapse:collapse}
.table th{font-size:10px;color:#64748b;text-align:left;padding:10px 8px;border-bottom:1px solid #e2e8f0;text-transform:uppercase;letter-spacing:.06em}
.table td{padding:11px 8px;border-bottom:1px solid #f1f5f9;font-size:12px}
.input{padding:11px 14px;border:1px solid #e2e8f0;border-radius:12px;font-size:13px;background:#fff}
.input:focus{outline:none;border-color:#0f9d6e;box-shadow:0 0 0 3px rgba(15,157,110,.15)}
.drive-box{background:#eff6ff;border:1px solid #bfdbfe;border-radius:16px;padding:16px;margin-top:12px}
.total-box{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px;margin-top:16px}
.total-card{background:#0b1220;color:#fff;padding:18px;border-radius:16px;text-align:center}
.total-card.cliente{background:#fff;color:#0f172a;border:2px solid #0b1220}
.total-card b{font-size:19px;display:block;margin-top:6px}
.modal{position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(15,23,42,0.6);display:none;align-items:center;justify-content:center;z-index:1000;padding:16px}
.modal.active{display:flex}
.modal-content{background:#fff;border-radius:20px;padding:24px;max-width:760px;width:100%;max-height:88vh;overflow:auto}
.vrow{display:flex;gap:10px;align-items:center;padding:10px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;margin-bottom:8px}
.price{display:inline-block;background:#fff;border:1px solid #e2e8f0;border-radius:999px;padding:8px 14px;font-size:13px;font-weight:700;margin-top:14px}
.price b{color:#0b7d57}
.progress{height:14px;background:#e2e8f0;border-radius:999px;overflow:hidden;margin:10px 0}
.progress>div{height:100%;background:#0f9d6e;width:0%;transition:width .2s}
.pill{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:800}
.pill-ok{background:#dcfce7;color:#166534}
.pill-err{background:#fee2e2;color:#991b1b}
.pill-warn{background:#fef3c7;color:#92400e}
.muted{font-size:12px;color:#64748b}
.step{display:none}
.step.on{display:block}
</style></head><body>
<div class="header"><div class="logo">PRECATORIO FACTORY <span style="font-size:11px;color:#94a3b8">V10 · FERRAMENTA COMPLETA</span></div><div style="display:flex;gap:16px;align-items:center"><a class="top-link" href="https://precatorio-factory-demo.diegoferreiratrindade.workers.dev/">Ver demonstração →</a><form method="POST" action="/api/auth/logout" style="margin:0"><button type="submit" style="background:none;border:0;color:#94a3b8;font-size:12px;cursor:pointer">Sair</button></form><div class="badge">ONLINE</div></div></div>
<div class="container">
<div class="hero"><div style="font-size:11px;font-weight:800;letter-spacing:.12em;color:#6ee7b7">PRECATÓRIO FACTORY · FERRAMENTA COMPLETA</div><h1 style="margin-top:8px">Processe dezenas de holerites de uma vez.</h1><p>Arraste os PDFs da Fazenda SP, um ZIP, uma pasta ou cole um link do Google Drive (arquivo ou pasta). O sistema lê o holerite de verdade e apura GAT 04.153, IRRF 70.012 e GAT-AJ 08.358 por competência, por cliente — e entrega a petição pronta.</p><div class="stats"><div><b>Drive · ZIP · Pasta · PDF</b><span>qualquer origem</span></div><div><b>GAT · IRRF · GAT-AJ</b><span>rubricas reais do holerite</span></div><div><b>Por cliente</b><span>fila organizada</span></div></div><a class="price" href="https://www.asaas.com/000/c/i8vhhkwdtbfigndg" target="_blank" rel="noopener" style="text-decoration:none;color:#0f172a">Assinar — <b>R$ 97/mês</b> · 7 dias grátis, sem cartão →</a></div>
<div class="card">
<div style="display:flex;gap:12px;margin-bottom:16px;flex-wrap:wrap;align-items:center">
<input id="clienteGlobal" class="input" placeholder="Nome do Cliente OBRIGATORIO" style="flex:1;min-width:300px;font-weight:600">
<button class="btn btn-red" id="clearBtn" type="button">Limpar Fila</button>
<button class="btn" id="pickFolderBtn" type="button">Pasta com nome</button>
</div>
<div class="drive-box">
<div style="font-size:12px;font-weight:700;color:#1e40af;margin-bottom:8px">GOOGLE DRIVE / ONEDRIVE — ARQUIVO OU PASTA</div>
<div style="display:flex;gap:10px;flex-wrap:wrap">
<input id="driveUrl" class="input" placeholder="Cole o link do Google Drive (arquivo ou pasta)" style="flex:1;min-width:300px">
<button class="btn btn-blue" id="driveBtn" type="button">Baixar e Processar</button>
</div>
<div style="font-size:11px;color:#64748b;margin-top:6px">O arquivo ou a pasta precisa estar público: no Drive, botão direito → Compartilhar → "Qualquer pessoa com o link" → Leitor. Pasta baixa todos os arquivos dentro dela.</div>
<div id="driveResult" style="margin-top:8px;font-size:12px"></div>
</div>
<div id="drop" class="drop">
<div style="font-size:32px">INBOX</div>
<div style="font-weight:800;margin-top:10px">Arraste PDFs da Fazenda SP, ZIP, RAR ou uma pasta inteira</div>
<div class="muted" style="margin-top:6px">Vale ZIP dentro de ZIP, pasta dentro de ZIP, pasta do computador e arquivo do Drive. Arquivos que não são holerite (RG, contrato, planilha) são ignorados e avisados.</div>
<div style="margin-top:16px;display:flex;gap:10px;justify-content:center;flex-wrap:wrap">
<button class="btn" id="pickBtn" type="button">Selecionar arquivos</button>
<button class="btn btn-green" id="pickZipBtn" type="button">Selecionar ZIP/RAR</button>
</div>
</div>
<input type="file" id="fileInput" accept=".pdf,.zip,.rar" multiple style="display:none">
<input type="file" id="zipInput" accept=".zip,.rar" multiple style="display:none">
<input type="file" id="folderInput" webkitdirectory directory multiple style="display:none">
<div id="success" style="margin-top:12px"></div>
<div id="progressPanel" class="card" style="display:none;margin-top:12px">
<div style="font-weight:800" id="progressTitle">Processando...</div>
<div class="progress"><div id="progressBar"></div></div>
<div id="progressText" class="muted">Aguarde...</div>
</div>
</div>
<div style="margin-top:28px">
<h3 style="font-size:16px;margin-bottom:12px">Fila por Cliente</h3>
<div class="card" style="margin-bottom:12px;padding:12px 16px"><label style="font-size:12px;font-weight:700">Rubrica-base dos reflexos <span class="muted">(quais rubricas entram na base do 13º/férias — padrão: GAT 04.153 + GAT-AJ 08.358. A ferramenta verifica antes de gerar: a rubrica precisa existir nos holerites e, no caso do RETP, o 13º não pode já incluí-la)</span></label><input id="baseInput" type="text" placeholder="Ex.: 04.153,08.358" value="04.153,08.358" style="width:100%;margin-top:6px;padding:8px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px"><label style="font-size:12px;font-weight:700">Licença-prêmio indenizada por ano <span class="muted">(opcional — ex.: 2022:1 = 1 licença indenizada em 2022)</span></label><input id="licInput" type="text" placeholder="Ex.: 2022:1" style="width:100%;margin-top:6px;padding:8px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px"><div style="display:flex;gap:8px;margin-top:8px"><div style="flex:1"><label style="font-size:12px;font-weight:700">Período de (mês/ano)</label><input id="deInput" type="text" placeholder="Ex.: 05/2021" style="width:100%;margin-top:4px;padding:8px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px"></div><div style="flex:1"><label style="font-size:12px;font-weight:700">Período até (mês/ano)</label><input id="ateInput" type="text" placeholder="Ex.: 04/2026" style="width:100%;margin-top:4px;padding:8px;border:1px solid #e2e8f0;border-radius:8px;font-size:13px"></div></div><div class="muted" style="margin-top:6px;font-size:11px">O cálculo dos reflexos usa só os meses de pagamento dentro do período. Vazio = todos os meses.</div></div><div id="totaisPorCliente" class="total-box"></div>
<div class="card"><table class="table"><thead><tr><th>Cliente</th><th>Arquivo</th><th>Meses</th><th>Rubricas</th><th>Status</th><th>GAT 04.153</th><th>IRRF 70.012</th><th>GAT-AJ 08.358</th><th>Total base</th><th>Acao</th></tr></thead><tbody id="jobsBody"></tbody></table></div>
</div>
</div>
<div id="validateModal" class="modal"><div class="modal-content">
<div id="stepValidate" class="step on">
<h3>1 · Confirmar o cliente</h3>
<p class="muted">Confira o cliente de cada arquivo. O nome vem da pasta ou do nome do arquivo — corrija se estiver errado.</p>
<div id="validateList" style="margin:16px 0"></div>
<div id="validateIgnored" style="margin:0 0 12px"></div>
<div style="display:flex;gap:10px;justify-content:flex-end">
<button class="btn" id="cancelValidate" type="button" style="background:#fff;color:#0f172a;border:1px solid #e2e8f0">Cancelar</button>
<button class="btn btn-green" id="confirmValidate" type="button">Extrair valores →</button>
</div></div>
<div id="stepExtract" class="step">
<h3>2 · Extraindo os holerites</h3>
<p class="muted">Lendo o texto de cada PDF e buscando as rubricas 04.153, 08.358 e 70.012 por competência. Não feche a página.</p>
<div class="progress"><div id="modalBar"></div></div>
<div id="modalProgressText" class="muted">Preparando...</div>
</div>
<div id="stepResult" class="step">
<h3>3 · Resultado da extração</h3>
<p class="muted">Confira os valores extraídos de verdade do holerite. Só vai para a fila o que foi lido — nada é inventado.</p>
<div id="resultList" style="margin:16px 0"></div>
<div style="display:flex;gap:10px;justify-content:flex-end">
<button class="btn" id="backValidate" type="button" style="background:#fff;color:#0f172a;border:1px solid #e2e8f0">Voltar</button>
<button class="btn btn-green" id="sendQueue" type="button">Enviar para a fila</button>
</div></div>
</div></div>
<script>
var $=function(id){return document.getElementById(id)};
var fmtBR=function(n){return Number(n||0).toLocaleString("pt-BR",{minimumFractionDigits:2,maximumFractionDigits:2})};
var arquivosPendentes=[],mapaClientes={},extracoesPendentes={},ignoradosPendentes=[];

function parseBRL(s){return parseFloat(s.replace(/\\./g,"").replace(",","."))}
function showStep(id){["stepValidate","stepExtract","stepResult"].forEach(function(s){$(s).classList.remove("on")});$(id).classList.add("on")}

function setupButtons(){
  var pb=$("pickBtn"),zb=$("pickZipBtn"),fb=$("pickFolderBtn"),cb=$("clearBtn"),db=$("driveBtn"),cv=$("cancelValidate"),cf=$("confirmValidate"),sq=$("sendQueue"),bv=$("backValidate");
  if(pb)pb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("fileInput").click()});
  if(zb)zb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("zipInput").click()});
  if(fb)fb.addEventListener("click",function(e){e.preventDefault();e.stopPropagation();$("folderInput").click()});
  if(cb)cb.addEventListener("click",async function(){if(confirm("Limpar toda a fila?")){await fetch("/api/clear",{method:"POST"});loadJobs()}});
  if(db)db.addEventListener("click",handleDrive);
  document.addEventListener("click",function(e){var b=e.target.closest?e.target.closest("[data-peticao]"):null;if(b)gerarPeticao(decodeURIComponent(b.dataset.c))});
  if(cv)cv.addEventListener("click",function(){$("validateModal").classList.remove("active")});
  if(cf)cf.addEventListener("click",runExtraction);
  if(sq)sq.addEventListener("click",enviarFila);
  if(bv)bv.addEventListener("click",function(){showStep("stepValidate")});
  var fi=$("fileInput"),zi=$("zipInput"),fo=$("folderInput");
  if(fi)fi.addEventListener("change",function(){coletarArquivos(Array.from(fi.files));fi.value=""});
  if(zi)zi.addEventListener("change",function(){coletarArquivos(Array.from(zi.files));zi.value=""});
  if(fo)fo.addEventListener("change",function(){coletarArquivos(Array.from(fo.files));fo.value=""});
  var dr=$("drop");
  if(dr){
    dr.addEventListener("dragover",function(e){e.preventDefault();dr.style.borderColor="#10b981"});
    dr.addEventListener("dragleave",function(){dr.style.borderColor="#cbd5e1"});
    dr.addEventListener("drop",function(e){e.preventDefault();dr.style.borderColor="#cbd5e1";coletarDrop(e.dataTransfer)});
  }
}

// ---------- coleta: arquivo, ZIP (recursivo), RAR, pasta ----------
async function coletarArquivos(files, extraIgn){
  if(!files||files.length===0){
    var ign0=(extraIgn||[]).slice();
    if(ign0.length){$("success").innerHTML="<span style=color:#ef4444>Nenhum PDF de holerite encontrado. Ignorados: "+ign0.map(function(x){return x.name+" ("+x.reason+")"}).join(", ")+"</span>";}
    return;
  }
  $("success").innerHTML="Coletando arquivos...";
  var pdfs=[],ign=(extraIgn||[]).slice();
  for(var i=0;i<files.length;i++){await coletarUm(files[i],files[i].webkitRelativePath||files[i].name,pdfs,ign,0)}
  $("success").innerHTML="";
  if(pdfs.length===0){
    var msg="Nenhum PDF de holerite encontrado.";
    if(ign.length)msg+=" Ignorados: "+ign.map(function(x){return x.name+" ("+x.reason+")"}).join(", ");
    $("success").innerHTML="<span style=color:#ef4444>"+msg+"</span>";
    return;
  }
  abrirValidacao(pdfs,ign);
}
async function coletarUm(file,path,pdfs,ign,depth){
  var name=(file.name||path||"").toLowerCase();
  if(name.endsWith(".pdf")){pdfs.push({file:file,path:path});return}
  if(name.endsWith(".zip")){
    if(depth>=5){ign.push({name:path,reason:"ZIP muito aninhado"});return}
    try{
      var zip=await JSZip.loadAsync(file);
      var entries=Object.keys(zip.files);
      for(var i=0;i<entries.length;i++){
        var e=zip.files[entries[i]];
        if(e.dir)continue;
        var blob=await e.async("blob");
        var f=new File([blob],entries[i].split("/").pop(),{type:"application/pdf"});
        f._fullPath=entries[i];
        await coletarUm(f,entries[i],pdfs,ign,depth+1);
      }
    }catch(err){ign.push({name:path,reason:"ZIP corrompido ou com senha"})}
    return;
  }
  if(name.endsWith(".rar")){
    var ok=await tentarRar(file,path,pdfs,ign,depth);
    if(!ok)ign.push({name:path,reason:"RAR não abriu no navegador — extraia no PC e arraste a pasta"});
    return;
  }
  ign.push({name:path,reason:"não é PDF/ZIP/RAR"});
}
var _unrarTried=false,_unrarOk=false;
async function tentarRar(file,path,pdfs,ign,depth){
  try{
    if(!_unrarTried){
      _unrarTried=true;
      await new Promise(function(res,rej){var s=document.createElement("script");s.src="https://cdn.jsdelivr.net/npm/node-unrar-js@2.0.2/dist/js/unrar.js";s.onload=res;s.onerror=rej;document.head.appendChild(s)});
      _unrarOk=typeof window.Unrar!=="undefined";
    }
    if(!_unrarOk)return false;
    var buf=new Uint8Array(await file.arrayBuffer());
    var ex=window.Unrar.createExtractorFromData({data:buf});
    var list=ex.getFileList();
    var names=list.fileHeaders.map(function(h){return h.name});
    for(var i=0;i<names.length;i++){
      var r=ex.extract(names[i]);
      if(r&&r.fileData){
        var f=new File([r.fileData],names[i].split("/").pop(),{type:"application/pdf"});
        await coletarUm(f,names[i],pdfs,ign,depth+1);
      }
    }
    return true;
  }catch(e){return false}
}
async function coletarDrop(dt){
  _dropFiles=[];
  var items=dt.items?Array.from(dt.items):[];
  var pend=items.map(function(it){
    var en=it.webkitGetAsEntry?it.webkitGetAsEntry():null;
    if(en)return lerEntry(en,"");
    var f=it.getAsFile?it.getAsFile():null;
    if(f)_dropFiles.push(f);
    return Promise.resolve();
  });
  await Promise.all(pend);
  var files=_dropFiles;
  if(files.length===0&&dt.files)files=Array.from(dt.files);
  coletarArquivos(files);
}
function lerEntry(entry,base){
  return new Promise(function(resolve){
    if(entry.isFile){
      entry.file(function(f){f._fullPath=base+entry.name;resolve(f)},function(){resolve(null)});
    }else if(entry.isDirectory){
      var reader=entry.createReader();
      reader.readEntries(function(entries){
        Promise.all(entries.map(function(e){return lerEntry(e,base+entry.name+"/")})).then(function(fs){
          fs.forEach(function(f){if(f)_dropFiles.push(f)});
          resolve(null);
        });
      },function(){resolve(null)});
    }else resolve(null);
  });
}
var _dropFiles=[];

// ---------- validação de cliente ----------
async function abrirValidacao(pdfs,ign){
  arquivosPendentes=pdfs;mapaClientes={};extracoesPendentes={};ignoradosPendentes=ign||[];
  var clienteGlobal=$("clienteGlobal").value.trim();
  var html="";
  pdfs.forEach(function(p,i){
    var s="";
    var parts=(p.path||p.file.name).split("/").filter(function(x){return x});
    if(parts.length>1)s=parts[0];
    if(!s||/\\.pdf$/i.test(s)||/\\.zip$/i.test(s))s="";
    if(!s){
      var n=p.file.name.toLowerCase();
      if(n.indexOf("celso")>=0)s="Dr. Celso";
      else if(n.indexOf("ricardo")>=0)s="Dr. Ricardo";
      else if(n.indexOf("laiza")>=0)s="Laiza";
      else{
        var b=p.file.name.replace(/\\.[^.]+$/," ").replace(/[0-9._-]+/g," ").trim();
        var w=b.split(/\\s+/).filter(function(x){return x.length>2&&isNaN(x)});
        s=w.slice(0,2).join(" ")||"";
      }
    }
    if(clienteGlobal)s=clienteGlobal;
    mapaClientes[p.file.name+"|"+i]=s;
    html+="<div class=vrow><div style=flex:1;font-size:12px><b>"+p.file.name+"</b><br><span class=muted>"+(p.path||"")+" · "+Math.round(p.file.size/1024)+" KB</span></div><input class=input style=flex:1 id=cli_"+i+" value=\\""+s.replace(/"/g,"")+"\\" placeholder=Cliente></div>";
  });
  $("validateList").innerHTML=html;
  pdfs.forEach(function(p,i){var el=$("cli_"+i);if(el)el.addEventListener("input",function(){mapaClientes[p.file.name+"|"+i]=el.value})});
  $("validateIgnored").innerHTML=ignoradosPendentes.length?("<div class=muted>Ignorados ("+ignoradosPendentes.length+"): "+ignoradosPendentes.slice(0,8).map(function(x){return x.name+" — "+x.reason}).join(" · ")+(ignoradosPendentes.length>8?" · ...":"")+"</div>"):"";
  showStep("stepValidate");
  $("validateModal").classList.add("active");
}

// ---------- extração real do holerite ----------
async function textoPdf(file){
  var buf=await file.arrayBuffer();
  var doc=await pdfjsLib.getDocument({data:new Uint8Array(buf)}).promise;
  var paginas=[];
  for(var p=1;p<=doc.numPages;p++){
    var page=await doc.getPage(p);
    var tc=await page.getTextContent();
    var rows={};
    tc.items.forEach(function(it){
      var y=Math.round(it.transform[5]);
      if(!rows[y])rows[y]=[];
      rows[y].push({x:it.transform[4],s:it.str});
    });
    var ys=Object.keys(rows).map(Number).sort(function(a,b){return b-a});
    var linhas=ys.map(function(y){return rows[y].sort(function(a,b){return a.x-b.x}).map(function(o){return o.s}).join(" ").replace(/\\s+/g," ").trim()}).filter(Boolean);
    paginas.push(linhas.join("\\n"));
  }
  return paginas.join("\\n");
}
// Nomes conhecidos das rubricas da Fazenda SP (para exibir na tela e na petição).
// Códigos desconhecidos aparecem como "rubrica XX.XXX" — nunca inventamos o nome.
var RUBRICA_NOMES={"01.001":"salário base","04.001":"RETP — Regime Especial de Trabalho Policial","04.153":"GAT — Gratificação por Acúmulo de Titularidade","04.239":"bonificação por resultado","08.358":"GAT-AJ — Gratificação Acúmulo Titularidade","09.001":"adicional por tempo de serviço","12.001":"adicional de insalubridade","12.079":"ajuda-custo alimentação de plantão","12.080":"ajuda-custo alimentação de plantão","16.005":"férias 1/3","23.001":"13º salário","70.012":"IRRF","70.013":"IRRF sobre férias","70.014":"IRRF sobre 13º"};
function nomeRubrica(code){return RUBRICA_NOMES[code]||("rubrica "+code)}
// Extrai TODAS as rubricas de um trecho de folha: {codigo: valor com sinal (+ ganho, - desconto)}.
// Mesma regra da versão anterior (código no início da linha, valor no fim seguido de + ou -),
// só que genérica: não depende mais da GAT existir.
function extrairRubricas(seg){
  var out={};
  var linhas=seg.split("\\n");
  for(var i=0;i<linhas.length;i++){
    var m=linhas[i].match(/^(\\d{2}\\.\\d{3})\\b.*?(\\d{1,3}(?:\\.\\d{3})*,\\d{2})\\s*([+-])\\s*$/);
    if(!m)continue;
    var v=parseBRL(m[2])*(m[3]==="-"?-1:1);
    out[m[1]]=(out[m[1]]||0)+v;
  }
  return out;
}
function parseHolerite(text){
  // Segmenta por folha. FOLHA NORMAL e FOLHA SUPLEMENTAR viram competências;
  // a suplementar SOMA na mesma competência (são ajustes — ex.: férias 1/3, bonificação —
  // que não estão na folha normal daquele mês, nunca uma reemissão dela).
  // A folha de 13º salário é registrada à parte (13º pago no ano), não é competência mensal.
  var re=/(FOLHA NORMAL|FOLHA SUPLEMENTAR|13\\. SALARIO)\\s*-\\s*(\\d{2})\\/(\\d{4})/g;
  var starts=[],m;
  while((m=re.exec(text)))starts.push({idx:m.index,tipo:m[1],comp:m[2]+"/"+m[3]});
  if(!starts.length)return{meses:[],found:false,decimoTerceiro:{}};
  var porComp={},ordem=[],decimo={};
  starts.forEach(function(s,i){
    var seg=text.slice(s.idx,i+1<starts.length?starts[i+1].idx:undefined);
    var rub=extrairRubricas(seg);
    if(s.tipo==="13. SALARIO"){
      var ano=s.comp.split("/")[1];
      var v=rub["23.001"]||0;
      if(v>0)decimo[ano]=(decimo[ano]||0)+v;
      return;
    }
    var c=porComp[s.comp];
    if(!c){c={competencia:s.comp,rubricas:{}};porComp[s.comp]=c;ordem.push(c);}
    Object.keys(rub).forEach(function(code){c.rubricas[code]=(c.rubricas[code]||0)+rub[code];});
  });
  var meses=ordem.map(function(c){
    var r=c.rubricas;
    return{competencia:c.competencia,rubricas:r,
      gat:Math.abs(r["04.153"]||0),gatAj:Math.abs(r["08.358"]||0),
      ajudaCusto:Math.abs(r["12.080"]||0),
      irrf:Math.abs(r["70.012"]||0)+Math.abs(r["70.013"]||0)};
  });
  // Vale como holerite se tem ao menos uma competência com ganho (qualquer rubrica positiva)
  // ou uma folha de 13º. Não exige mais GAT: quem não tem GAT (ex.: perito criminal, que
  // recebe RETP) também entra na fila com os cálculos possíveis.
  var found=meses.some(function(x){return Object.keys(x.rubricas).some(function(code){return x.rubricas[code]>0})})||Object.keys(decimo).length>0;
  return{meses:meses,found:found,decimoTerceiro:decimo};
}
async function runExtraction(){
  for(var k in mapaClientes){var c=mapaClientes[k];if(!c||c.trim()===""||c==="NAO IDENTIFICADO"){alert("Cliente vazio para um dos arquivos.");return}}
  showStep("stepExtract");
  var total=arquivosPendentes.length;
  for(var i=0;i<total;i++){
    var p=arquivosPendentes[i];
    var pct=Math.round(i/total*100);
    $("modalBar").style.width=pct+"%";
    $("modalProgressText").innerHTML="Extraindo "+(i+1)+" de "+total+": <b>"+p.file.name+"</b>";
    try{
      var texto=await textoPdf(p.file);
      var r=parseHolerite(texto);
      var tGat=r.meses.reduce(function(s,x){return s+x.gat},0);
      var tIr=r.meses.reduce(function(s,x){return s+x.irrf},0);
      var tAj=r.meses.reduce(function(s,x){return s+x.gatAj},0);
      var tVenc=r.meses.reduce(function(s,x){return s+Object.keys(x.rubricas).reduce(function(a,code){return a+Math.max(0,x.rubricas[code])},0)},0);
      var errTxt="";
      if(!r.found&&texto.trim().length<20)errTxt="Não consegui ler nenhum texto deste PDF — parece ser uma imagem escaneada. O sistema só lê PDFs com texto.";
      extracoesPendentes[p.file.name+"|"+i]={meses:r.meses,found:r.found,totalGat:tGat,totalIr:tIr,totalGatAj:tAj,totalVenc:tVenc,decimoTerceiro:r.decimoTerceiro||{},texto:(""+texto).slice(0,400),erro:errTxt||undefined};
    }catch(e){
      var msg=String(e&&e.message||e);
      if(msg.indexOf("Invalid PDF structure")>=0)msg="O arquivo não é um PDF válido (o download pode ter vindo errado do Drive). Baixe manualmente e arraste aqui.";
      extracoesPendentes[p.file.name+"|"+i]={meses:[],found:false,totalGat:0,totalIr:0,totalGatAj:0,erro:msg};
    }
  }
  $("modalBar").style.width="100%";
  $("modalProgressText").innerHTML="Extração concluída.";
  mostrarResultado();
}
function mostrarResultado(){
  var html="";
  arquivosPendentes.forEach(function(p,i){
    var ex=extracoesPendentes[p.file.name+"|"+i]||{meses:[],found:false};
    var comp=ex.meses.map(function(x){return x.competencia}).join(", ");
    if(ex.found){
      // Resumo das rubricas encontradas (top 3 ganhos) — mostra o que o holerite TEM,
      // mesmo quando não há GAT (ex.: perito criminal recebe RETP, não GAT).
      var totRub={};
      ex.meses.forEach(function(x){Object.keys(x.rubricas||{}).forEach(function(code){var v=x.rubricas[code];if(v>0)totRub[code]=(totRub[code]||0)+v})});
      var tops=Object.keys(totRub).sort(function(a,b){return totRub[b]-totRub[a]}).slice(0,3).map(function(code){return code+" R$ "+fmtBR(totRub[code])}).join(" · ");
      var dec=ex.decimoTerceiro||{};
      var decTxt=Object.keys(dec).map(function(a){return "13º/"+a+" R$ "+fmtBR(dec[a])}).join(" · ");
      var detalhe=ex.meses.length+" competências: "+comp;
      if(tops)detalhe+=" · "+tops;
      if(decTxt)detalhe+=" · "+decTxt;
      html+="<div class=vrow><div style=flex:1;font-size:12px><b>"+p.file.name+"</b> <span class='pill pill-ok'>HOLERITE</span><br><span class=muted>"+detalhe+"</span></div><div style=text-align:right;font-size:12px>Vencimentos <b>R$ "+fmtBR(ex.totalVenc||0)+"</b><br>IRRF R$ "+fmtBR(ex.totalIr)+"</div></div>";
    }else{
      html+="<div class=vrow><div style=flex:1;font-size:12px><b>"+p.file.name+"</b> <span class='pill pill-warn'>SEM RUBRICAS</span><br><span class=muted>"+(ex.erro?("Erro: "+ex.erro):"Não achei nenhuma rubrica de vencimento — confira se é holerite da Fazenda SP.")+"</span></div><div style=text-align:right;font-size:12px\\">Não vai para a fila</div></div>";
    }
  });
  $("resultList").innerHTML=html;
  showStep("stepResult");
}
async function enviarFila(){
  var btn=$("sendQueue");btn.disabled=true;btn.innerHTML="Enviando...";
  var form=new FormData();
  var mapa={};
  var extArr=[];
  var enviados=0;
  arquivosPendentes.forEach(function(p,i){
    var ex=extracoesPendentes[p.file.name+"|"+i];
    if(ex&&ex.found){
      form.append("files",p.file);
      mapa[p.file.name]=mapaClientes[p.file.name+"|"+i];
      extArr.push({meses:ex.meses,totalGat:ex.totalGat,totalIr:ex.totalIr,totalGatAj:ex.totalGatAj,decimoTerceiro:ex.decimoTerceiro||{}});
      enviados++;
    }
  });
  if(enviados===0){alert("Nenhum holerite válido para enviar.");btn.disabled=false;btn.innerHTML="Enviar para a fila";return}
  form.append("clientesMap",JSON.stringify(mapa));
  form.append("clienteGlobal",$("clienteGlobal").value.trim());
  form.append("extracoes",JSON.stringify(extArr));
  $("success").innerHTML="Enviando "+enviados+" arquivo(s) para a fila...";
  try{
    var resp=await fetch("/api/upload",{method:"POST",body:form});
    var data=await resp.json();
    if(!resp.ok){$("success").innerHTML="Erro: "+(data.error||"Falha");$("validateModal").classList.remove("active");btn.disabled=false;btn.innerHTML="Enviar para a fila";return}
    $("validateModal").classList.remove("active");
    $("success").innerHTML="OK: "+data.jobs.length+" arquivo(s) na fila, com valores extraídos do holerite.";
    arquivosPendentes=[];mapaClientes={};extracoesPendentes={};ignoradosPendentes=[];
    loadJobs();
    setTimeout(function(){$("success").innerHTML=""},6000);
  }catch(e){$("success").innerHTML="Erro: "+e.message}
  btn.disabled=false;btn.innerHTML="Enviar para a fila";
}

// ---------- Drive: arquivo e pasta ----------
async function handleDrive(){
  var url=$("driveUrl").value.trim(),cliente=$("clienteGlobal").value.trim(),r=$("driveResult");
  if(!url){r.innerHTML="<span style=color:#ef4444>Cole um link</span>";return}
  if(!cliente){r.innerHTML="<span style=color:#ef4444>Digite o cliente primeiro</span>";return}
  r.innerHTML="<span style=color:#3b82f6>Baixando do Drive...</span>";
  $("driveBtn").disabled=true;
  try{
    var files=[];
    if(url.indexOf("/folders/")>=0){
      var m=url.match(/\\/folders\\/([a-zA-Z0-9-_]+)/);
      if(!m)throw new Error("ID da pasta não encontrado no link.");
      r.innerHTML="<span style=color:#3b82f6>Listando arquivos da pasta...</span>";
      var lr=await fetch("/api/drive-folder?id="+m[1]);
      var ld=await lr.json();
      if(!lr.ok)throw new Error(ld.error||"Não consegui listar a pasta.");
      if(!ld.files||ld.files.length===0)throw new Error("A pasta está vazia ou não consegui listar os arquivos.");
      r.innerHTML="<span style=color:#3b82f6>Baixando "+ld.files.length+" arquivo(s) da pasta...</span>";
      var ignDrive=[];
      for(var i=0;i<ld.files.length;i++){
        r.innerHTML="<span style=color:#3b82f6>Baixando "+(i+1)+" de "+ld.files.length+": "+ld.files[i].name+"...</span>";
        try{
          var blob=await baixarDriveFile(ld.files[i].id);
          files.push(new File([blob],ld.files[i].name||("drive_"+ld.files[i].id+".pdf"),{type:"application/pdf"}));
        }catch(fe){
          // Um arquivo ruim não pode travar a pasta inteira: ignora e segue com os demais.
          ignDrive.push({name:ld.files[i].name||("drive_"+ld.files[i].id+".pdf"),reason:fe.message});
        }
      }
      r.innerHTML="<span style=color:#10b981>"+files.length+" arquivo(s) baixado(s). Coletando...</span>";
      $("driveUrl").value="";
      $("driveBtn").disabled=false;
      await coletarArquivos(files,ignDrive);
      return;
    }else{
      var id=null,mm;
      if((mm=url.match(/\\/file\\/d\\/([a-zA-Z0-9-_]+)/)))id=mm[1];
      else if((mm=url.match(/[?&]id=([a-zA-Z0-9-_]+)/)))id=mm[1];
      if(url.indexOf("1drv.ms")>=0||url.indexOf("onedrive")>=0){
        var orr=await fetch("/api/drive-file?url="+encodeURIComponent(url));
        if(!orr.ok){var od=await orr.json().catch(function(){return{}});throw new Error((od&&od.error)||"OneDrive respondeu "+orr.status)}
        var ob=await orr.blob();
        var oname="onedrive_arquivo.pdf";
        var cd=orr.headers.get("Content-Disposition")||"";
        var fm=cd.match(/filename[^;=\\n]*=["']?([^"';\\n]*)["']?/);
        if(fm)oname=fm[1];
        files.push(new File([ob],oname,{type:"application/pdf"}));
      }else{
        if(!id)throw new Error("ID não encontrado. Verifique o link.");
        var b=await baixarDriveFile(id);
        var fname="gdrive_"+id+".pdf";
        files.push(new File([b],fname,{type:"application/pdf"}));
      }
    }
    r.innerHTML="<span style=color:#10b981>"+files.length+" arquivo(s) baixado(s). Coletando...</span>";
    $("driveUrl").value="";
    $("driveBtn").disabled=false;
    await coletarArquivos(files);
  }catch(e){
    r.innerHTML="<span style=color:#ef4444>"+e.message+"</span>";
    $("driveBtn").disabled=false;
  }
}
async function baixarDriveFile(id){
  var resp=await fetch("/api/drive-file?id="+id);
  if(!resp.ok){
    var d=await resp.json().catch(function(){return{}});
    throw new Error((d&&d.error)||("Drive respondeu "+resp.status));
  }
  return await resp.blob();
}

// ---------- fila ----------
async function loadJobs(){
  try{
    var resp=await fetch("/api/jobs");var jobs=await resp.json();
    if(!jobs||jobs.length==0){$("jobsBody").innerHTML="<tr><td colspan=10 style=text-align:center;color:#94a3b8;padding:32px>Nenhum job — envie holerites acima</td></tr>";$("totaisPorCliente").innerHTML="";return}
    var baseCodes=(function(){try{var v=(document.getElementById("baseInput")||{}).value||"04.153,08.358";return v.split(",").map(function(s){return s.trim()}).filter(function(s){return /^\\d{2}\\.\\d{3}$/.test(s)})}catch(_){return["04.153","08.358"]}})();
    if(!baseCodes.length)baseCodes=["04.153","08.358"];
    function baseDeJob(j){var t=0;(j.meses||[]).forEach(function(mm){var rub=mm.rubricas||{};if(Object.keys(rub).length){baseCodes.forEach(function(c){t+=Math.abs(rub[c]||0)})}else{t+=(mm.gat||0)+(mm.gatAj||0)}});return t}
    function resumoRubricas(j){var tot={};(j.meses||[]).forEach(function(mm){Object.keys(mm.rubricas||{}).forEach(function(code){var v=mm.rubricas[code];if(v>0)tot[code]=(tot[code]||0)+v})});var ks=Object.keys(tot);if(!ks.length)return"<span class=muted>—</span>";return ks.sort(function(a,b){return tot[b]-tot[a]}).slice(0,3).map(function(code){return code+" R$ "+fmtBR(tot[code])}).join("<br>")}
    var pc={};
    jobs.forEach(function(j){if(!pc[j.cliente])pc[j.cliente]={gat:0,ir:0,aj:0,base:0,qtd:0,meses:0};pc[j.cliente].gat+=j.totalGat||0;pc[j.cliente].ir+=j.totalIr||0;pc[j.cliente].aj+=j.totalGatAj||0;pc[j.cliente].base+=baseDeJob(j);pc[j.cliente].qtd++;pc[j.cliente].meses+=(j.meses?j.meses.length:0)});
    var th="";
    Object.keys(pc).forEach(function(c){var d=pc[c];th+="<div class=total-card cliente><span>"+c+" ("+d.qtd+" arq · "+d.meses+" meses)</span><b>R$ "+fmtBR(d.base)+"</b><div class=muted>Base ("+baseCodes.join("+")+") R$ "+fmtBR(d.base)+" · GAT R$ "+fmtBR(d.gat)+" · GAT-AJ R$ "+fmtBR(d.aj)+" · IRRF R$ "+fmtBR(d.ir)+"</div><button class=btn-gold style=margin-top:10px;font-size:11px data-c="+encodeURIComponent(c)+" data-peticao=1>Peticao</button></div>"});
    $("totaisPorCliente").innerHTML=th;
    $("jobsBody").innerHTML=jobs.map(function(j){
      var pill=j.status==="CONCLUIDO"?"<span class='pill pill-ok'>CONCLUÍDO</span>":"<span class='pill pill-err'>ERRO</span>";
      return "<tr><td><b>"+(j.cliente||"-")+"</b></td><td>"+j.filename+"</td><td>"+(j.meses?j.meses.length:0)+"</td><td style=font-size:11px>"+resumoRubricas(j)+"</td><td>"+pill+"</td><td>R$ "+fmtBR(j.totalGat||0)+"</td><td>R$ "+fmtBR(j.totalIr||0)+"</td><td>R$ "+fmtBR(j.totalGatAj||0)+"</td><td><b>R$ "+fmtBR(baseDeJob(j))+"</b></td><td><button class=btn style=font-size:10px;padding:5px data-c="+encodeURIComponent(j.cliente||"")+" data-peticao=1>Peticao</button></td></tr>"}).join("");
  }catch(e){console.error(e)}
}
function gerarPeticao(c){var q="";try{var bi=document.getElementById("baseInput");var li=document.getElementById("licInput");var di=document.getElementById("deInput");var ai=document.getElementById("ateInput");if(bi&&bi.value.trim())q+="&base="+encodeURIComponent(bi.value.trim());if(li&&li.value.trim())q+="&lic="+encodeURIComponent(li.value.trim());if(di&&di.value.trim())q+="&de="+encodeURIComponent(di.value.trim());if(ai&&ai.value.trim())q+="&ate="+encodeURIComponent(ai.value.trim())}catch(_){}window.open("/api/peticao?cliente="+encodeURIComponent(c)+q,"_blank")}
window.gerarPeticao=gerarPeticao;
setupButtons();
if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",setupButtons)}
else{setupButtons()}
document.addEventListener("DOMContentLoaded",function(){setupButtons()});
setTimeout(setupButtons,100);
setTimeout(setupButtons,1000);
loadJobs();
setInterval(loadJobs,10000);
</script>
</body></html>
`;

// ---------- servidor ----------
function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}
function userEmail(req) { return req.headers.get("x-pf-email") || ""; }
function kvJobs(kv, email) { return kv.list({ prefix: "jobs:" + email + ":" }); }

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

async function driveDownload(id) {
  const base = "https://drive.google.com/uc?export=download&id=" + id;
  let r = await fetch(base, { headers: { "User-Agent": UA }, redirect: "follow" });
  let ct = (r.headers.get("Content-Type") || "");
  if (ct.includes("text/html")) {
    const h = await r.text();
    if (h.includes("accounts.google.com") || h.includes("Sign in") || h.includes("identifierId")) {
      return { err: "not_public" };
    }
    if (h.includes("Error 404") || h.includes("404. That’s an error") || h.includes("That’s an error")) {
      return { err: "not_found" };
    }
    const cm = h.match(/confirm=([A-Za-z0-9_\-]+)/);
    const um = h.match(/uuid=([A-Za-z0-9\-]+)/);
    if (cm) {
      const u2 = base + "&confirm=" + cm[1] + (um ? "&uuid=" + um[1] : "");
      r = await fetch(u2, { headers: { "User-Agent": UA }, redirect: "follow" });
      ct = (r.headers.get("Content-Type") || "");
      if (ct.includes("text/html")) {
        r = await fetch("https://drive.usercontent.google.com/download?id=" + id + "&export=download&confirm=t", { headers: { "User-Agent": UA }, redirect: "follow" });
        ct = (r.headers.get("Content-Type") || "");
        if (ct.includes("text/html")) return { err: "confirm" };
      }
    } else {
      r = await fetch("https://drive.usercontent.google.com/download?id=" + id + "&export=download", { headers: { "User-Agent": UA }, redirect: "follow" });
      ct = (r.headers.get("Content-Type") || "");
      if (ct.includes("text/html")) return { err: "confirm" };
    }
  }
  if (!r.ok) return { err: "http_" + r.status };
  // O Google às vezes devolve página de erro com Content-Type não-HTML:
  // só aceita bytes que começam com %PDF-, senão o cliente quebra com "Invalid PDF structure".
  const buf = await r.arrayBuffer();
  const head = new TextDecoder().decode(buf.slice(0, 5));
  if (head !== "%PDF-") return { err: "not_pdf" };
  return { resp: new Response(buf, { headers: { "Content-Type": "application/pdf" } }) };
}

const src_default = {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const kv = env.PRECATORIO_ACCESS;
    const email = userEmail(request);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "Content-Type" } });
    }

    // ---- /api/drive-file: baixa um arquivo do Drive/OneDrive e devolve os bytes ----
    if (url.pathname === "/api/drive-file" && request.method === "GET") {
      try {
        const id = url.searchParams.get("id") || "";
        const direct = url.searchParams.get("url") || "";
        if (direct) {
          let u = direct;
          if (u.includes("1drv.ms") || u.includes("onedrive.live.com")) u = u + (u.includes("?") ? "&" : "?") + "download=1";
          const rr = await fetch(u, { headers: { "User-Agent": UA }, redirect: "follow" });
          if (!rr.ok) return json({ ok: false, error: "OneDrive respondeu " + rr.status }, 502);
          const ct2 = rr.headers.get("Content-Type") || "application/octet-stream";
          if (ct2.includes("text/html")) return json({ ok: false, error: "O link não levou a um arquivo para baixar. Verifique o compartilhamento." }, 502);
          return new Response(rr.body, { headers: { "Content-Type": ct2, "Content-Disposition": rr.headers.get("Content-Disposition") || "", "Cache-Control": "no-store" } });
        }
        if (!id) return json({ ok: false, error: "ID do arquivo não informado." }, 400);
        const d = await driveDownload(id);
        if (d.err === "not_public") return json({ ok: false, error: "Esse arquivo NÃO está público. No Drive: botão direito no arquivo > Compartilhar > 'Qualquer pessoa com o link' > Leitor. Depois tente de novo." }, 403);
        if (d.err === "not_found") return json({ ok: false, error: "Arquivo não encontrado no Drive. Confira o link — o arquivo pode ter sido apagado, movido, ou o link está errado." }, 404);
        if (d.err === "not_pdf") return json({ ok: false, error: "O arquivo baixado do Drive não é um PDF válido. Confira se o link é de um PDF de holerite (não um documento do Google Docs, nem uma pasta)." }, 502);
        if (d.err === "confirm") return json({ ok: false, error: "O Google pediu confirmação de download e não liberou. Baixe o arquivo manualmente no Drive e arraste aqui." }, 502);
        if (d.err) return json({ ok: false, error: "Drive respondeu erro (" + d.err + "). Verifique se o arquivo está público." }, 502);
        const ct = d.resp.headers.get("Content-Type") || "application/octet-stream";
        const cd = d.resp.headers.get("Content-Disposition") || "";
        return new Response(d.resp.body, { headers: { "Content-Type": ct, "Content-Disposition": cd, "Cache-Control": "no-store" } });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---- /api/drive-folder: lista os arquivos de uma pasta pública do Drive ----
    if (url.pathname === "/api/drive-folder" && request.method === "GET") {
      try {
        const id = url.searchParams.get("id") || "";
        if (!id) return json({ ok: false, error: "ID da pasta não informado." }, 400);
        const page = await fetch("https://drive.google.com/embeddedfolderview?id=" + id + "#list", { headers: { "User-Agent": UA }, redirect: "follow" });
        const html = await page.text();
        if (html.includes("accounts.google.com") || html.includes("identifierId")) {
          return json({ ok: false, error: "Essa pasta NÃO está pública. No Drive: botão direito na pasta > Compartilhar > 'Qualquer pessoa com o link' > Leitor." }, 403);
        }
        const seen = {};
        const files = [];
        const re = /\/file\/d\/([a-zA-Z0-9-_]+)/g;
        let m;
        while ((m = re.exec(html))) {
          const fid = m[1];
          if (seen[fid]) continue;
          seen[fid] = true;
          let name = "";
          const nm = html.match(new RegExp('"([^"]{1,120})"\\s*,\\s*"' + fid.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + '"'));
          if (nm) name = nm[1];
          files.push({ id: fid, name: name || ("arquivo_" + fid.slice(0, 8) + ".pdf") });
        }
        if (files.length === 0) return json({ ok: false, error: "Não consegui listar os arquivos da pasta. Confira se ela está pública ('Qualquer pessoa com o link')." }, 502);
        return json({ ok: true, files });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---- /api/clear ----
    if (url.pathname === "/api/clear" && request.method === "POST") {
      const list = await kvJobs(kv, email);
      for (const k of list.keys) await kv.delete(k.name);
      return json({ ok: true });
    }

    // ---- /api/validate: detecta o cliente pelo caminho/nome ----
    if (url.pathname === "/api/validate" && request.method === "POST") {
      try {
        const form = await request.formData();
        const files = form.getAll("files");
        const out = [];
        for (const f of files) {
          if (!(f instanceof File)) continue;
          const p = f.webkitRelativePath || f.name;
          const parts = p.split("/").filter((x) => x);
          let c = parts.length > 1 ? parts[0] : "";
          if (!c || c.toLowerCase().includes(".pdf") || c.toLowerCase().includes(".zip")) c = "";
          if (!c) {
            const n = f.name.toLowerCase();
            if (n.includes("celso")) c = "Dr. Celso";
            else if (n.includes("ricardo")) c = "Dr. Ricardo";
            else if (n.includes("laiza")) c = "Laiza";
            else {
              const b = f.name.replace(/\.[^.]+$/, " ").replace(/[0-9._-]+/g, " ").trim();
              const w = b.split(/\s+/).filter((x) => x.length > 2 && isNaN(x));
              c = w.slice(0, 2).join(" ") || "";
            }
          }
          out.push({ filename: f.name, path: p, clienteDetectado: c || "NAO IDENTIFICADO", size: f.size });
        }
        return json({ ok: true, arquivos: out });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---- /api/upload: grava jobs no KV com os valores EXTRAÍDOS (nunca inventados) ----
    if (url.pathname === "/api/upload" && request.method === "POST") {
      try {
        const form = await request.formData();
        const files = form.getAll("files");
        let clientesMap = {};
        try { if (form.get("clientesMap")) clientesMap = JSON.parse(form.get("clientesMap")); } catch (_) {}
        const clienteGlobal = (form.get("clienteGlobal") || "").trim();
        let extracoes = null;
        try { if (form.get("extracoes")) extracoes = JSON.parse(form.get("extracoes")); } catch (_) {}
        const jobs = [];
        for (let idx = 0; idx < files.length; idx++) {
          const f = files[idx];
          if (!(f instanceof File)) continue;
          let cliente = clientesMap[f.name] || clienteGlobal;
          if (!cliente || cliente === "NAO IDENTIFICADO" || cliente === "Cliente" || cliente === "") {
            const n = f.name.toLowerCase();
            if (n.includes("celso")) cliente = "Dr. Celso";
            else if (n.includes("ricardo")) cliente = "Dr. Ricardo";
            else if (n.includes("laiza")) cliente = "Laiza";
          }
          if (!cliente || cliente === "Cliente" || cliente === "NAO IDENTIFICADO") {
            return json({ ok: false, error: "Cliente nao identificado para " + f.name }, 400);
          }
          let ext = null;
          if (Array.isArray(extracoes)) ext = extracoes[idx] || null;
          else if (extracoes && typeof extracoes === "object") ext = extracoes[f.name] || null;
          const id = crypto.randomUUID();
          const dec = (ext && ext.decimoTerceiro) || {};
          const temDecimo = Object.keys(dec).length > 0;
          const job = {
            id, filename: f.name, size: f.size, cliente,
            status: ((ext && ext.meses && ext.meses.length > 0) || temDecimo) ? "CONCLUIDO" : "ERRO",
            origem: "UPLOAD", createdAt: new Date().toISOString(),
            meses: (ext && ext.meses) || [],
            decimoTerceiro: dec,
            totalGat: (ext && ext.totalGat) || 0,
            totalIr: (ext && ext.totalIr) || 0,
            totalGatAj: (ext && ext.totalGatAj) || 0,
          };
          await kv.put("jobs:" + email + ":" + id, JSON.stringify(job));
          jobs.push(job);
        }
        return json({ ok: true, jobs });
      } catch (e) { return json({ ok: false, error: e.message }, 500); }
    }

    // ---- /api/jobs: lista os jobs do usuário no KV ----
    if (url.pathname === "/api/jobs" && request.method === "GET") {
      const list = await kvJobs(kv, email);
      const jobs = [];
      for (const k of list.keys) {
        const raw = await kv.get(k.name);
        if (raw) { try { jobs.push(JSON.parse(raw)); } catch (_) {} }
      }
      jobs.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
      return json(jobs.slice(0, 200));
    }

    // ---- /api/peticao: tabela por competência + reflexos (13º/férias/1/3/licença) ----
    // A rubrica-base dos reflexos é escolhida por parâmetro (?base=04.153,08.358).
    // Padrão: GAT. Qualquer rubrica pode ser a base (ex.: 04.001 RETP) — o cálculo dos
    // reflexos incrementais (base/12 etc.) é o mesmo; a tese jurídica é do advogado.
    if (url.pathname === "/api/peticao" && request.method === "GET") {
      const cliente = url.searchParams.get("cliente") || "";
      const licRaw = url.searchParams.get("lic") || "";
      const licMap = {};
      licRaw.split(",").forEach((p) => { const m = p.trim().match(/^(\d{4})\s*:\s*(\d+)$/); if (m) licMap[m[1]] = parseInt(m[2], 10); });
      const deRaw = url.searchParams.get("de") || "";
      const ateRaw = url.searchParams.get("ate") || "";
      const baseRaw = (url.searchParams.get("base") || "04.153,08.358").trim();
      let baseCodes = baseRaw.split(",").map((s) => s.trim()).filter((s) => /^\d{2}\.\d{3}$/.test(s));
      if (!baseCodes.length) baseCodes = ["04.153", "08.358"];
      const ehBaseGat = baseCodes.length === 2 && baseCodes.includes("04.153") && baseCodes.includes("08.358");
      const NOMES = { "01.001": "salário base", "04.001": "RETP — Regime Especial de Trabalho Policial", "04.153": "GAT — Gratificação por Acúmulo de Titularidade", "04.239": "bonificação por resultado", "08.358": "GAT-AJ — Gratificação Acúmulo Titularidade", "09.001": "adicional por tempo de serviço", "12.001": "adicional de insalubridade", "12.079": "ajuda-custo alimentação de plantão", "12.080": "ajuda-custo alimentação de plantão", "16.005": "férias 1/3", "23.001": "13º salário", "70.012": "IRRF", "70.013": "IRRF sobre férias", "70.014": "IRRF sobre 13º" };
      const nomeBase = baseCodes.map((c) => c + " (" + (NOMES[c] || "rubrica " + c) + ")").join(" + ");
      function numMes(c) { const p = c.split("/"); return parseInt(p[1], 10) * 12 + parseInt(p[0], 10); }
      const deN = /^\d{2}\/\d{4}$/.test(deRaw) ? numMes(deRaw) : null;
      const ateN = /^\d{2}\/\d{4}$/.test(ateRaw) ? numMes(ateRaw) : null;
      const list = await kvJobs(kv, email);
      const jobs = [];
      for (const k of list.keys) {
        const raw = await kv.get(k.name);
        if (raw) { try { const j = JSON.parse(raw); if (j.status === "CONCLUIDO" && (!cliente || j.cliente === cliente)) jobs.push(j); } catch (_) {} }
      }
      const cn = cliente || ((jobs[0] && jobs[0].cliente) || "AUTOR");
      const fmt = (n) => Number(n || 0).toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
      function paginaErro(titulo, corpo) { return "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>" + titulo + "</title><style>body{font-family:Arial,sans-serif;margin:40px;line-height:1.7;font-size:14px;max-width:760px}h1{font-size:18px}.box{border:2px solid #b91c1c;background:#fef2f2;padding:16px 20px;border-radius:8px}.box p{text-align:left}</style></head><body><h1>" + titulo + "</h1><div class=\"box\">" + corpo + "</div><p><a href=\"/\">Voltar à ferramenta</a></p></body></html>"; }
      const mesesMap = {};
      const decimoPago = {};
      jobs.forEach((j) => {
        Object.keys(j.decimoTerceiro || {}).forEach((a) => { decimoPago[a] = (decimoPago[a] || 0) + (j.decimoTerceiro[a] || 0); });
        (j.meses || []).forEach((mm) => {
          const key = mm.competencia;
          if (!mesesMap[key]) mesesMap[key] = { competencia: key, gat: 0, gatAj: 0, irrf: 0, base: 0, rub: {} };
          const rub = mm.rubricas || {};
          const temRub = Object.keys(rub).length > 0;
          if (temRub) Object.keys(rub).forEach((c) => { mesesMap[key].rub[c] = (mesesMap[key].rub[c] || 0) + rub[c]; });
          const g = temRub ? Math.abs(rub["04.153"] || 0) : (mm.gat || 0);
          const a = temRub ? Math.abs(rub["08.358"] || 0) : (mm.gatAj || 0);
          const ir = temRub ? Math.abs(rub["70.012"] || 0) + Math.abs(rub["70.013"] || 0) : (mm.irrf || 0);
          let b = 0;
          if (temRub) baseCodes.forEach((c) => { b += Math.abs(rub[c] || 0); });
          else if (ehBaseGat) b = (mm.gat || 0) + (mm.gatAj || 0);
          mesesMap[key].gat += g;
          mesesMap[key].gatAj += a;
          mesesMap[key].irrf += ir;
          mesesMap[key].base += b;
        });
      });
      const chaves = Object.keys(mesesMap).sort((a, b) => {
        const pa = a.split("/"); const pb = b.split("/");
        return (pa[1] + pa[0]).localeCompare(pb[1] + pb[0]);
      });
      let tG = 0, tA = 0, tI = 0, tB = 0;
      const linhas = chaves.map((k) => {
        const d = mesesMap[k]; tG += d.gat; tA += d.gatAj; tI += d.irrf; tB += d.base;
        return "<tr><td>" + d.competencia + '</td><td style="text-align:right">R$ ' + fmt(d.gat) + '</td><td style="text-align:right">R$ ' + fmt(d.gatAj) + '</td><td style="text-align:right">R$ ' + fmt(d.irrf) + '</td><td style="text-align:right"><b>R$ ' + fmt(d.base) + "</b></td></tr>";
      }).join("");
      // ---- guarda 1 (lei): sem a rubrica-base na fila, não há tese a pedir ----
      if (!jobs.length || tB === 0) {
        const motivo = !jobs.length
          ? "Não há holerites válidos na fila para este cliente."
          : "Nenhum holerite na fila contém a rubrica-base " + baseCodes.join(", ") + " (" + nomeBase + "). Sem a rubrica nos holerites, não há tese a pedir sobre ela.";
        const extra = ehBaseGat ? " A tese da GAT só se aplica a Delegado de Polícia, que é quem recebe a GAT (04.153). Confira a rubrica-base informada na tela." : " Confira a rubrica-base informada na tela e os holerites enviados.";
        return new Response(paginaErro("Petição não gerada", "<p>" + motivo + extra + "</p><p>A ferramenta calcula apenas o que os holerites provam. Se houver outro fundamento para a ação (outra rubrica ou período), ajuste a rubrica-base e gere novamente.</p>"), { status: 422, headers: { "Content-Type": "text/html; charset=utf-8" } });
      }
      // ---- guarda 2 (lei): RETP já incluído no 13º — não há diferenças a pedir ----
      // Compara o 13º pago (23.001) com o total de vencimentos da folha de dezembro
      // do mesmo ano, menos a ajuda-custo (indenizatória, fora da base do 13º).
      let avisoRetp = "";
      if (baseCodes.includes("04.001")) {
        const verif = [];
        Object.keys(decimoPago).sort().forEach((ano) => {
          const dez = mesesMap["12/" + ano];
          if (!dez || !dez.rub || !Object.keys(dez.rub).length) { verif.push({ ano, estado: "sem dados" }); return; }
          const rub = dez.rub;
          let total = 0, ajuda = 0;
          // Rubricas extraordinárias pagas em folha suplementar (bonificação por
          // resultado 04.239 e terço de férias 16.005) não entram na remuneração
          // de dezembro para fins de 13º — o 13º é calculado sobre a remuneração
          // regular do mês, não sobre ajustes extraordinários.
          const EXTRA = ["04.239", "16.005"];
          Object.keys(rub).forEach((c) => { const v = rub[c]; if (EXTRA.includes(c)) return; if (v > 0) total += v; if ((c === "12.079" || c === "12.080") && v > 0) ajuda += v; });
          const retp = Math.abs(rub["04.001"] || 0);
          const pago = decimoPago[ano];
          const comRetp = total - ajuda;
          const semRetp = total - ajuda - retp;
          if (Math.abs(pago - comRetp) <= 0.05) verif.push({ ano, estado: "incluído", pago, comRetp });
          else if (Math.abs(pago - semRetp) <= 0.05) verif.push({ ano, estado: "excluído", pago, semRetp });
          else verif.push({ ano, estado: "inconclusivo", pago, comRetp, semRetp });
        });
        const verificados = verif.filter((v) => v.estado === "incluído" || v.estado === "excluído");
        if (verificados.length && verificados.every((v) => v.estado === "incluído")) {
          const linhasV = verificados.map((v) => "<tr><td>" + v.ano + "</td><td style=\"text-align:right\">R$ " + fmt(v.pago) + "</td><td style=\"text-align:right\">R$ " + fmt(v.comRetp) + "</td></tr>").join("");
          const corpo = "<p><b>O 13º salário já inclui o RETP em todos os anos verificados.</b> A comparação do 13º pago (rubrica 23.001) com o total de vencimentos da folha de dezembro do mesmo ano, menos a ajuda-custo (indenizatória, fora da base do 13º), prova a inclusão. Não há diferenças de RETP a pedir sobre o 13º, e o mesmo vale para férias e terço, que já são calculados sobre a remuneração que inclui o RETP.</p><table style=\"width:100%;border-collapse:collapse;font-size:12px\"><thead><tr><th>Ano</th><th>13º pago</th><th>Dezembro (base + RETP + demais, menos ajuda-custo)</th></tr></thead><tbody>" + linhasV + "</tbody></table><p>Se houver outro fundamento para a ação (outra rubrica ou período), gere a petição com a rubrica-base correspondente. Confira a tese com o advogado antes de protocolar.</p>";
          return new Response(paginaErro("Petição não gerada — RETP já incluído no 13º", corpo), { status: 422, headers: { "Content-Type": "text/html; charset=utf-8" } });
        }
        if (verificados.some((v) => v.estado === "excluído")) {
          avisoRetp = '<p class="nota"><b>Verificação do RETP:</b> em ' + verificados.filter((v) => v.estado === "excluído").map((v) => v.ano).join(", ") + ' o 13º pago foi menor que a remuneração de dezembro, ou seja, o RETP não estava incluído naqueles anos — há exclusão comprovada. Confira os demais anos com o advogado.</p>';
        } else {
          avisoRetp = '<p class="nota"><b>Verificação do RETP pendente:</b> não foi possível confirmar nos holerites anexados se o 13º inclui o RETP (faltam folhas de 13º ou folhas de dezembro). A tese só existe se o holerite provar a exclusão. Confira as folhas de dezembro com o advogado antes de protocolar.</p>';
        }
      }
      // ---- reflexos: mês de pagamento = folha + 1 mês; base = rubrica(s) escolhida(s) ----
      function proxMes(comp) {
        const p = comp.split("/"); let m = parseInt(p[0], 10) + 1; let y = parseInt(p[1], 10);
        if (m > 12) { m = 1; y += 1; }
        return (m < 10 ? "0" + m : "" + m) + "/" + y;
      }
      const anos = {};
      const pagMeses = new Set();
      chaves.forEach((k) => {
        const pm = proxMes(k);
        if (deN !== null && numMes(pm) < deN) return;
        if (ateN !== null && numMes(pm) > ateN) return;
        pagMeses.add(pm);
        const y = pm.split("/")[1];
        if (!anos[y]) anos[y] = { ano: y, gat: 0, aj: 0, base: 0 };
        anos[y].gat += mesesMap[k].gat;
        anos[y].aj += mesesMap[k].gatAj;
        anos[y].base += mesesMap[k].base;
      });
      const anosOrd = Object.keys(anos).sort();
      const faltas = [];
      if (anosOrd.length) {
        const todas = Array.from(pagMeses).sort((a, b) => (a.split("/")[1] + a.split("/")[0]).localeCompare(b.split("/")[1] + b.split("/")[0]));
        let cur = todas[0]; const fim = todas[todas.length - 1];
        while (cur !== fim) {
          if (!pagMeses.has(cur)) faltas.push(cur);
          cur = proxMes(cur);
        }
      }
      // ---- guarda 3 (lei): prescrição quinquenal — avisa, não corta em silêncio ----
      const hoje = new Date();
      const limitePresc = hoje.getFullYear() * 12 + (hoje.getMonth() + 1) - 60;
      const prescritos = Array.from(pagMeses).filter((pm) => numMes(pm) < limitePresc).sort((a, b) => (a.split("/")[1] + a.split("/")[0]).localeCompare(b.split("/")[1] + b.split("/")[0]));
      const avisoPresc = prescritos.length ? '<p class="nota"><b>Atenção — prescrição quinquenal:</b> os meses de pagamento ' + prescritos.join(", ") + ' estão há mais de 5 anos e podem estar prescritos (Decreto 20.910/1932; Súmula 85/STJ). O cálculo acima inclui esses meses; cabe ao advogado delimitar o período da ação.</p>' : "";
      let causa = 0;
      const linhasDer = anosOrd.map((y) => {
        const a = anos[y];
        const base = a.base;
        const d13 = base / 12, fer = base / 12, terco = fer / 3;
        const nLic = licMap[y] || 0;
        const lic = (base / 12) * nLic;
        const tot = d13 + fer + terco + lic;
        causa += tot;
        return "<tr><td>" + y + '</td><td style="text-align:right">R$ ' + fmt(a.gat) + '</td><td style="text-align:right">R$ ' + fmt(a.aj) + '</td><td style="text-align:right">R$ ' + fmt(base) + '</td><td style="text-align:right">R$ ' + fmt(d13) + '</td><td style="text-align:right">R$ ' + fmt(fer) + '</td><td style="text-align:right">R$ ' + fmt(terco) + '</td><td style="text-align:right">R$ ' + fmt(lic) + (nLic ? " (" + nLic + " licença" + (nLic > 1 ? "s" : "") + ")" : "") + '</td><td style="text-align:right"><b>R$ ' + fmt(tot) + "</b></td></tr>";
      }).join("");
      const avisoFaltas = faltas.length ? '<p class="nota"><b>Atenção — meses de pagamento sem holerite na fila (não entraram no cálculo):</b> ' + faltas.join(", ") + '. Se você tiver esses holerites, envie-os e gere a petição novamente.</p>' : "";
      const periodoTxt = (deRaw || ateRaw) ? (" Período considerado (meses de pagamento): " + (deRaw || "início") + " a " + (ateRaw || "fim") + ".") : "";
      const decimoTxt = Object.keys(decimoPago).sort().length ? '<p class="nota"><b>13º salário já pago, conforme as folhas de 13º anexadas:</b> ' + Object.keys(decimoPago).sort().map((a) => a + ": R$ " + fmt(decimoPago[a])).join("; ") + '. Valores apenas informativos — a causa é o total dos reflexos da rubrica-base.</p>' : "";
      const teseTitulo = ehBaseGat
        ? "Acao de Obrigacao de Fazer cumulada com Pagamento Retroativo - Inclusao da GAT na base de calculo do 13 salario, ferias, 1/3 de ferias e licenca-premio indenizada"
        : "Acao de Obrigacao de Fazer cumulada com Pagamento Retroativo - Inclusao da rubrica " + baseCodes.join(", ") + " na base de calculo do 13 salario, ferias, 1/3 de ferias e licenca-premio indenizada";
      const teseTexto = ehBaseGat
        ? "Pretensão de inclusão da Gratificação por Acúmulo de Titularidade (GAT), rubricas 04.153 e 08.358 (GAT-AJ), na base de cálculo do 13º salário, das férias, do terço constitucional de férias e da licença-prêmio indenizada. O PUIL nº 0000016-85.2022.8.26.9021 reconheceu a natureza remuneratória da GAT (tese fixada sobre a incidência de IRPF); as Turmas Recursais do TJSP estenderam a inclusão à base do 13º, das férias, do terço e da licença-prêmio indenizada. O ARE nº 1.488.554 AgR/SP (STF) é citado pelas Turmas Recursais sobre a natureza remuneratória da GAT para fins de teto — confirme o inteiro teor antes de citar."
        : "Pretensão de inclusão da rubrica " + nomeBase + ", na base de cálculo do 13º salário, das férias, do terço constitucional de férias e da licença-prêmio indenizada. Os reflexos abaixo são calculados sobre a rubrica-base indicada (13º = base/12; férias = base/12; 1/3 = férias/3; licença-prêmio = base/12 por licença indenizada). Confira a tese jurídica aplicável a esta rubrica antes de protocolar.";
      const notaBase = ehBaseGat
        ? "Valores extraídos diretamente dos Demonstrativos de Pagamento (holerites) da Fazenda SP anexados. A base de cada ano é a soma da GAT recebida (04.153 + 08.358) nas folhas pagas naquele ano — a folha de MM/YYYY é paga em MM+1/YYYY." + periodoTxt + " A rubrica 12.080 (ajuda-custo alimentação de plantão) não é IRRF e não entra nesta apuração. Confira os valores antes de protocolar."
        : "Valores extraídos diretamente dos Demonstrativos de Pagamento (holerites) da Fazenda SP anexados. A base de cada ano é a soma da rubrica " + nomeBase + " nas folhas pagas naquele ano — a folha de MM/YYYY é paga em MM+1/YYYY." + periodoTxt + " A rubrica 12.080 (ajuda-custo alimentação de plantão) não é IRRF e não entra nesta apuração. Confira a tese e os valores antes de protocolar.";
      const avisoLegal = '<div style="border:2px solid #92400e;background:#fffbeb;padding:12px 16px;border-radius:8px;margin:16px 0;font-size:12px"><b>Aviso legal:</b> documento gerado por ferramenta de apoio ao advogado. A tese jurídica e os valores devem ser conferidos por advogado antes do protocolo. A ferramenta não substitui a análise jurídica e não protocola ações.</div>';
      const p = "<!DOCTYPE html><html><head><meta charset='UTF-8'><title>Peticao - " + cn + "</title><style>body{font-family:Times,serif;margin:40px;line-height:1.7;font-size:13px}h1{text-align:center;font-size:16px;text-transform:uppercase}h2{text-align:center;font-size:14px;text-transform:uppercase}table{width:100%;border-collapse:collapse;margin:20px 0;font-size:11px}th,td{border:1px solid #000;padding:6px 8px}th{background:#f0f0f0;text-align:center}.right{text-align:right}.total-row{background:#e8e8e8;font-weight:bold}p{text-align:justify}.nota{font-size:11px;color:#444}</style></head><body><h1>Excelentissimo Senhor Doutor Juiz de Direito da Vara da Fazenda Publica - Sao Paulo/SP</h1><p><b>" + cn.toUpperCase() + "</b>, policial civil, por seu advogado, vem propor</p><h2>" + teseTitulo + "</h2>" + avisoLegal + "<p>" + teseTexto + "</p><h2 style=\"text-align:left\">1. Valores recebidos por competência (holerites anexados)</h2><table><thead><tr><th>Competência</th><th>GAT 04.153</th><th>GAT-AJ 08.358</th><th>IRRF 70.012</th><th>Base (" + baseCodes.join("+") + ")</th></tr></thead><tbody>" + linhas + '<tr class="total-row"><td>TOTAL</td><td class="right">R$ ' + fmt(tG) + '</td><td class="right">R$ ' + fmt(tA) + '</td><td class="right">R$ ' + fmt(tI) + '</td><td class="right">R$ ' + fmt(tB) + "</td></tr></tbody></table>" + avisoFaltas + avisoRetp + avisoPresc + "<h2 style=\"text-align:left\">2. Reflexos devidos por ano de pagamento (13º = base/12; férias = base/12; 1/3 = férias/3; licença-prêmio = base/12 por licença indenizada)</h2><table><thead><tr><th>Ano</th><th>GAT 04.153</th><th>GAT-AJ 08.358</th><th>Base total</th><th>13º salário</th><th>Férias</th><th>1/3 de férias</th><th>Licença-prêmio</th><th>Total devido</th></tr></thead><tbody>" + linhasDer + '<tr class="total-row"><td>TOTAL</td><td class="right" colspan="7">Valor da causa</td><td class="right">R$ ' + fmt(causa) + "</td></tr></tbody></table>" + decimoTxt + "<p>Da-se a causa o valor de R$ " + fmt(causa) + '.</p><p class="nota">' + notaBase + "</p><p style=\"text-align:right;margin-top:50px\">Sao Paulo, " + (new Date()).toLocaleDateString("pt-BR", { day: "2-digit", month: "long", year: "numeric" }) + "<br><br>_________________________<br>Advogado(a)<br>OAB/SP</p></body></html>";
      return new Response(p, { headers: { "Content-Type": "text/html; charset=utf-8" } });
    }

    // ---- página principal ----
    if (url.pathname === "/" || url.pathname === "/index.html") {
      return new Response(HTML, { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store, no-cache, must-revalidate" } });
    }
    return new Response("Not found", { status: 404 });
  },
  async queue(batch, env, ctx) { return; },
};

export { PF_AUTH_WORKER as default };
