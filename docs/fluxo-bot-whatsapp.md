# Fluxo do bot de WhatsApp — Precatório Factory (autoatendimento)

1. Saudação: "Olá! Sou o bot do Precatório Factory. Posso organizar seus documentos de precatório e gerar o PDF pronto."
2. Triagem: é precatório com pagamento indevido? De qual ano? Quem é o cliente?
3. Coleta: o usuário envia os documentos (PDF/foto) pelo WhatsApp.
4. Confirmação: o bot lista o que recebeu e pede confirmação.
5. Processamento: organiza por data e ano e preenche a planilha de pagamento indevido.
6. Entrega: envia o PDF pronto no WhatsApp.
7. Lembrete: avisa prazos e próximos passos.
8. Oferta: apresenta a assinatura mensal (preço a definir) — sem cobrança automática.
9. Exceção: se o bot não classificar um documento, avisa e guarda numa fila de revisão humana. Não promete resolver tudo sozinho.
