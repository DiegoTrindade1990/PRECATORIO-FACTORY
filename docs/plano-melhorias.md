# Plano de melhorias — Precatório Factory

Aprovado por Diego em 2026-12-09. Status em 2026-12-09:

1. **Fechar a venda (prioridade 1)** — EM ANDAMENTO
   - Link de pagamento Asaas (recorrente, mensal, R$ 97) criado por Diego e verificado em 2026-12-09.
   - Botão "Assinar" ligado na landing, na demo e na V10 em 2026-12-09.
   - Teste de 7 dias: primeira cobrança com vencimento em 7 dias, ou acesso liberado após confirmação.
   - Webhook Asaas já existe no repo (Webhook-Asaas.js, Vercel + Supabase) — ainda não implantado.
2. **Medir** — PENDENTE
   - Contar aberturas da demo, cliques em "PDF pronto" e assinaturas. Hoje não há analytics.
3. **Planilha XLSX de verdade** — FEITO NA DEMO em 2026-12-09
   - Botão "Exportar planilha XLSX" na demo, gera apuracao-precatorio.xlsx no navegador (SheetJS).
4. **Bot do WhatsApp** — PRONTO NO PAPEL (docs/fluxo-bot-whatsapp.md), não implementado.
5. **Prova e confiança** — PENDENTE
   - Vídeo de 30s antes/depois + depoimento de quem testou a demo.
6. **Lançamento** — 14/12/2026, plano de 7 dias em docs/plano-divulgacao-7-dias.md.

Link do Asaas: https://www.asaas.com/000/c/i8vhhkwdtbfigndg — verificado em 2026-12-09: "Precatório Factory – Mensal", assinatura mensal, Pix/cartão/boleto, Pix Automático. Botão "Assinar" ligado na landing, demo e V10 em 2026-12-09.

## Liberação automática — andamento 2026-12-10
- KV namespace criado: PRECATORIO_ACCESS, id 851f3b7bced840cebad4816c6ea452c9.
- Código do webhook em webhook/precatorio-factory-webhook.js (valida header asaas-access-token, trata PAYMENT_RECEIVED/CONFIRMED e PAYMENT_OVERDUE, idempotente por evento, busca e-mail do cliente via API Asaas).
- Worker precatorio-factory-webhook implantado e no ar: /health responde 200, token errado/sem token responde 401.
- Chave de API do Asaas validada em 2026-12-10 (conta Diego Ferreira Trindade) e guardada como segredo ASAAS_API_KEY na Cloudflare; WEBHOOK_TOKEN também guardado como segredo. A chave NÃO está salva em arquivo, GitHub ou memória — só como segredo na Cloudflare.
- Webhook registrado no Asaas em 2026-12-10, id 938a7a5f-ca67-42e3-89b6-64b7f3fc77ab, ativo, eventos PAYMENT_RECEIVED, PAYMENT_CONFIRMED, PAYMENT_OVERDUE, URL https://precatorio-factory-webhook.diegoferreiratrindade.workers.dev/webhooks/asaas.
- Falta: página de login na V10 que consulta a allowlist no KV (o acesso ainda é liberado no KV, mas a V10 ainda não bloqueia quem não pagou). O caminho feliz completo (pagamento real -> liberação) ainda não foi testado com uma cobrança de verdade.
