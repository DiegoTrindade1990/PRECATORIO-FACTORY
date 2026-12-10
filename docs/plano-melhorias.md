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

## V10 v2 — extração REAL (2026-12-10, commit 83b071e3)
- **Achado grave corrigido:** a V10 original NÃO lia o holerite. Os valores de GAT/IR/BR eram inventados a partir do nome do arquivo + Math.random(), e a fila nem aparecia porque não havia banco D1/R2 ligado no Worker (/api/jobs quebrava). Nenhuma petição gerada por ela tinha valores reais.
- **Agora a extração é de verdade, no navegador (pdf.js):** lê o texto do holerite da Fazenda SP, separa por competência ("FOLHA NORMAL - MM/YYYY") e apura por mês as rubricas 04.153 (GAT), 08.358 (GAT-AJ), 70.012 + 70.013 (IRRF) e 12.080 (ajuda-custo).
- **Rótulo corrigido:** a petição antiga dizia "IR 12.080" — errado. 12.080 é ajuda-custo alimentação de plantão, NÃO é IRRF. O IRRF de verdade é 70.012 (+70.013 nas férias). A petição agora é "GAT 04.153 + IRRF 70.012", com tabela por competência. "BR" não tinha rubrica definida — a tese real (da inicial do Dr. Celso) é incluir a GAT na base de 13º, férias, 1/3 e licença-prêmio; o cálculo derivado (13º/férias) ainda não está automatizado — a V10 entrega a série real de GAT por mês.
- **Validado com holerites reais do Dr. Celso:** 2024.pdf = 8 meses, GAT R$ 50.862,05; 2021.pdf = 12 meses, GAT R$ 53.201,78; petição somou GAT R$ 104.063,83 + GAT-AJ R$ 6.751,60 = causa R$ 110.815,43. PDFs que não são holerite (RG, contrato) são marcados "SEM RUBRICA GAT" e não vão para a fila.
- **Drive:** link de arquivo e link de pasta agora aceitos (pasta lista e baixa todos os arquivos). Erro claro quando o link não está público. Testado: os links do Diego (arquivo 1eaVUMpKLcUtYzKtGRlC5_u1hKf71IDiU e pasta 1dwg6WVa3QP) estavam PRIVADOS — o Google devolve a tela de login. Precisam ser compartilhados como "Qualquer pessoa com o link".
- **Origens aceitas:** PDF local, ZIP (recursivo: ZIP dentro de ZIP, pasta dentro de ZIP), RAR (tenta abrir no navegador, senão avisa para extrair no PC), pasta do computador, arrastar pasta, Drive arquivo/pasta, OneDrive.
- **Progresso:** modal em 3 passos — 1 confirmar cliente, 2 extrair com barra de progresso por arquivo, 3 resultado + botão "Enviar para a fila". Sem extração real, nada vai para a fila (status ERRO, nunca valor inventado).
- **Jobs no KV por usuário** (o Worker não tem D1/R2): /api/jobs, /api/upload, /api/peticao e /api/clear reescritos para o KV. Login com abas (Já tenho conta / Criar conta) — antes eram dois formulários empilhados.
- **Webhook endurecido (commit 54338ef1):** o cliente liberado/bloqueado agora é sempre o do pagamento confirmado pelo Asaas, nunca o do corpo do evento.
- **Acesso do dono:** diegoferreiratrindade@gmail.com tem acesso permanente (plan owner) no KV — o dono não fica preso ao teste de 7 dias.
- **Contas de teste removidas do KV** (teste@exemplo.com e teste-v2@exemplo.com + jobs de teste).
- **Ainda falta testar:** listagem de pasta pública do Drive (os links do Diego estavam privados); RAR no navegador; pagamento real de ponta a ponta (Asaas -> webhook -> acesso na V10).

## V10 v2.1 — reflexos automáticos na petição (2026-12-10, commit 80736ae3)
- A petição agora calcula sozinha os reflexos, seguindo a lógica da planilha do Dr. Celso (GAT DR CELSO_BASE.xlsx) e da inicial protocolada: por ano de pagamento, 13º = base/12, férias = base/12, 1/3 = férias/3, licença-prêmio = base/12 por licença indenizada. A base é a GAT recebida (04.153 + 08.358) nas folhas pagas naquele ano — a folha de MM/YYYY é paga em MM+1/YYYY.
- O valor da causa agora é o total dos reflexos (não mais a soma bruta da GAT). **Correção importante:** o valor R$ 110.815,43 informado antes era a soma bruta de GAT + GAT-AJ e NÃO é o valor da causa correto para esta tese; a inicial do Dr. Celso dá à causa R$ 70.513,19 (total dos reflexos).
- Validado contra a planilha do autor (60 meses, 05/2021–04/2026): com período 05/2021–04/2026 e licença 2022:1, a V10 calcula R$ 67.821,93. A diferença de R$ 2.691,26 para os R$ 70.513,19 da inicial é explicada por 2 fatos: (1) 3 folhas não estavam nos PDFs enviados (folhas 10/2024, 08/2025 e 11/2025 — a planilha preencheu com o valor mensal padrão, R$ 4.004,07 de reflexos); (2) a planilha do autor NÃO incluiu a GAT-AJ de R$ 6.751,60 da folha 11/2024 (ajuste de outubro/2024, R$ 1.312,81 de reflexos) — a V10 inclui. Diego precisa decidir: enviar as 3 folhas faltantes e dizer se a GAT-AJ de 11/2024 entra ou não na base.
- A petição avisa os meses de pagamento sem holerite na fila e mostra a tabela de reflexos por ano, com GAT e GAT-AJ separados. Na tela há campos para o período (De/Até, mês/ano) e para licenças-prêmio por ano (ex.: 2022:1). Sem período informado, usa todos os meses da fila.
- Contas de teste v2.1 (teste-v21@exemplo.com no Worker de teste e teste-oficial@exemplo.com no oficial) foram removidas do KV após a validação.
