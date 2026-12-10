// precatorio-factory-webhook — recebe eventos do Asaas e libera/bloqueia acesso
// Worker Cloudflare. KV binding: PRECATORIO_ACCESS (namespace a ligar no deploy).
// Segredo: WEBHOOK_TOKEN (Cloudflare secret, nunca no código nem no GitHub).
// Asaas envia o token no header "asaas-access-token" de cada POST.
// A chave de API do Asaas (ASAAS_API_KEY, Cloudflare secret) serve para
// buscar o e-mail do cliente pelo ID que vem no evento.

const ASAAS_API = "https://api.asaas.com/v3";

function json(status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

async function getCustomerEmail(customerId, apiKey) {
  const res = await fetch(`${ASAAS_API}/customers/${customerId}`, {
    headers: { access_token: apiKey, "Content-Type": "application/json" },
  });
  if (!res.ok) return null;
  const data = await res.json();
  return data.email || null;
}

// Defesa em profundidade contra webhook falsificado: não confia só no
// corpo do evento — busca o pagamento de novo no Asaas e só libera se o
// status for RECEIVED/CONFIRMED e o valor for o preço do plano (97 ou 970).
async function verifyPayment(paymentId, apiKey) {
  const res = await fetch(`${ASAAS_API}/payments/${paymentId}`, {
    headers: { access_token: apiKey, "Content-Type": "application/json" },
  });
  if (!res.ok) return null;
  const d = await res.json();
  if (d.status !== "RECEIVED" && d.status !== "CONFIRMED") return null;
  if (d.value !== 97 && d.value !== 970) return null;
  return d;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return json(200, { ok: true, service: "precatorio-factory-webhook" });
    }

    if (request.method !== "POST" || url.pathname !== "/webhooks/asaas") {
      return json(404, { ok: false, error: "not_found" });
    }

    // 1. Autentica o webhook pelo token configurado no Asaas
    const token = request.headers.get("asaas-access-token");
    if (!env.WEBHOOK_TOKEN || token !== env.WEBHOOK_TOKEN) {
      return json(401, { ok: false, error: "unauthorized" });
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json(400, { ok: false, error: "invalid_json" });
    }

    // 2. Idempotência: não processa o mesmo evento duas vezes
    const eventId = body.id || `${body.event}:${body.payment?.id || "none"}`;
    const seenKey = `event:${eventId}`;
    if (await env.PRECATORIO_ACCESS.get(seenKey)) {
      return json(200, { ok: true, duplicate: true });
    }
    await env.PRECATORIO_ACCESS.put(seenKey, "1", { expirationTtl: 60 * 60 * 24 * 30 });

    const event = body.event;
    const payment = body.payment || {};
    const customerId = payment.customer;

    if (!customerId) {
      return json(200, { ok: true, skipped: "no_customer" });
    }

    // 3. Busca o e-mail do cliente no Asaas (o evento só traz o ID)
    const email = await getCustomerEmail(customerId, env.ASAAS_API_KEY);
    if (!email) {
      return json(200, { ok: true, skipped: "no_email" });
    }
    const key = `access:${email.toLowerCase()}`;

    if (event === "PAYMENT_RECEIVED" || event === "PAYMENT_CONFIRMED") {
      // Revalida o pagamento direto no Asaas antes de liberar qualquer acesso.
      const verified = payment.id ? await verifyPayment(payment.id, env.ASAAS_API_KEY) : null;
      if (!verified) {
        return json(200, { ok: true, skipped: "payment_not_verified" });
      }
      await env.PRECATORIO_ACCESS.put(
        key,
        JSON.stringify({
          status: "active",
          plan: "pro",
          email: email.toLowerCase(),
          paymentId: payment.id || null,
          subscriptionId: payment.subscription || null,
          value: payment.value || null,
          billingType: payment.billingType || null,
          updatedAt: new Date().toISOString(),
        })
      );
      return json(200, { ok: true, action: "activated", email: email.toLowerCase() });
    }

    if (event === "PAYMENT_OVERDUE" || event === "PAYMENT_DELETED") {
      await env.PRECATORIO_ACCESS.put(
        key,
        JSON.stringify({
          status: "past_due",
          plan: "pro",
          email: email.toLowerCase(),
          paymentId: payment.id || null,
          updatedAt: new Date().toISOString(),
        })
      );
      return json(200, { ok: true, action: "blocked", email: email.toLowerCase() });
    }

    return json(200, { ok: true, skipped: event });
  },
};
