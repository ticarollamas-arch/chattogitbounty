# Provedores e compatibilidade

| Provedor | Estado |
|---|---|
| Groq, Gemini, OpenAI, Anthropic, DeepSeek, OpenRouter | Adaptadores herdados; regressões locais parciais; não revalidados com credenciais reais |
| NVIDIA NIM | Registro novo; endpoint chat confirmado na documentação; transporte OpenAI compatível, listagem `/models` sujeita à disponibilidade do serviço; teste local de configuração |
| Cerebras, SambaNova, Mistral, Hugging Face, GitHub Models | Não implementados nesta candidata |

Documentação oficial consultada em 2026-12-05: [NVIDIA LLM APIs](https://docs.api.nvidia.com/nim/reference/llm-apis), [NVIDIA Quickstart](https://docs.api.nvidia.com/nim/docs/api-quickstart), [Google thought signatures](https://ai.google.dev/gemini-api/docs/thought-signatures). O endpoint NVIDIA é `https://integrate.api.nvidia.com/v1/chat/completions`. O adaptador não define modelo padrão NVIDIA; use o modelo confirmado no catálogo e na conta. O teste de assinatura utiliza fixture sintética para confirmar que uma parte de functionCall existente não perde o campo `thoughtSignature`; não verifica todos os formatos de históricos nativos ou assinatura real. Não são fabricadas assinaturas.

Contas simples e `provedor#n` são aceitas no mapa `providers`; mapa `accounts` também é importado se for dicionário. Formatos legados desconhecidos precisam de inspeção privada e não são garantidos. As chaves permanecem locais; não compartilhe config.json. Não há ranking de modelos, benchmark, detecção de cobrança nem catálogo de gratuidade verificada nesta RC. Não há autenticação viva nesta entrega.
