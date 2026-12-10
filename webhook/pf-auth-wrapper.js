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
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>Entrar — Precatório Factory</title><style>*{margin:0;padding:0;box-sizing:border-box;font-family:Inter,system-ui,sans-serif}body{background:linear-gradient(180deg,#eef4f1,#f8fafc);color:#0f172a;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:16px}.box{background:#fff;border:1px solid #e2e8f0;border-radius:24px;padding:32px;max-width:420px;width:100%;box-shadow:0 20px 50px -20px rgba(11,18,32,.4)}h1{font-size:22px;letter-spacing:-.02em}.hero{background:linear-gradient(135deg,#0b1220,#0f3d2c 60%,#0f9d6e);border-radius:16px;color:#fff;padding:18px;margin:16px 0}.hero b{font-size:18px}.hero p{color:#d1fae5;font-size:13px;margin-top:4px}input{width:100%;padding:12px 14px;border:1px solid #e2e8f0;border-radius:12px;font-size:14px;margin-top:10px}button{width:100%;background:#0f9d6e;color:#fff;border:0;padding:13px;border-radius:999px;font-weight:800;font-size:15px;margin-top:14px;cursor:pointer}.ghost{background:#fff;color:#0f172a;border:1px solid #e2e8f0}.tab{flex:1;background:#f1f5f9;color:#0f172a;padding:10px;border-radius:999px;font-size:14px}.tab.on{background:#0f172a;color:#fff}.err{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;border-radius:10px;padding:10px;font-size:13px;margin-top:12px}.muted{font-size:12px;color:#64748b;margin-top:12px;text-align:center}.muted a{color:#0b7d57;font-weight:700}</style></head><body><div class="box"><div style="font-weight:800;letter-spacing:.04em">PRECATORIO FACTORY <span style="color:#64748b;font-size:11px">V10</span></div><div class="hero"><b>Processe dezenas de holerites de uma vez.</b><p>Primeira vez aqui? Crie sua conta e use o teste grátis. Já tem conta? Entre com seu e-mail e senha.</p></div>${msg ? `<div class="err">${msg}</div>` : ""}<div style="display:flex;gap:8px"><button type="button" class="tab on" id="tabLogin" onclick="mostrar('login')">Já tenho conta</button><button type="button" class="tab" id="tabRegister" onclick="mostrar('register')">Criar conta</button></div><div id="formLogin"><form method="POST" action="/api/auth/login"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required placeholder="Sua senha" autocomplete="current-password"><button type="submit">Entrar</button></form></div><div id="formRegister" style="display:none"><form method="POST" action="/api/auth/register"><input name="email" type="email" required placeholder="Seu e-mail" autocomplete="email"><input name="password" type="password" required minlength="8" placeholder="Crie uma senha (mín. 8 caracteres)" autocomplete="new-password"><button type="submit" class="ghost">Criar conta — ${PF_TRIAL_DAYS} dias grátis</button></form><p class="muted">Sem cartão. Depois do teste, assine por R$ 97/mês para continuar.</p></div><p class="muted">Teste grátis de ${PF_TRIAL_DAYS} dias, sem cartão. Depois, <a href="https://www.asaas.com/000/c/i8vhhkwdtbfigndg" target="_blank" rel="noopener">assine por R$ 97/mês</a>.</p></div><script>function mostrar(q){document.getElementById("formLogin").style.display=q==="login"?"block":"none";document.getElementById("formRegister").style.display=q==="register"?"block":"none";document.getElementById("tabLogin").classList.toggle("on",q==="login");document.getElementById("tabRegister").classList.toggle("on",q==="register")}</script></body></html>`;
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

    const h2 = new Headers(req.headers);
    h2.set("x-pf-email", email);
    const res = await src_default.fetch(new Request(req, { headers: h2 }), env, ctx);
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
