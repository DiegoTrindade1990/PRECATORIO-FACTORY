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
