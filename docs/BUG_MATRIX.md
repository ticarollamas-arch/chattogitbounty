# Matriz de auditoria e limites

| Item | Evidência/estado |
|---|---|
| Config.model | Erro reproduzível por inspeção: atributo não existente no save_session original. Corrigido e testado com erro 401 simulado. |
| NVIDIA | Ausente no catálogo original. Registro novo; configuração numerada e roteador testados localmente. Inferência real não verificada. |
| Contas numeradas | Fixture reproduz groq#1, groq#2, gemini#1 desativada, nvidia#1, conta desconhecida. Migração de todos os formatos reais da usuária não verificada. |
| Gemini thoughtSignature | Parte original preservada no adaptador; teste de serialização simples. Tool calling automático desativado nesta RC; não há validação ponta a ponta de função nativa. |
| HTTP / timeout | Erros simulados, retentativas limitadas, mensagens sanitizadas. Classificação de quotas permanentes, HTTP-date Retry-After e política de cobrança ainda incompletas. |
| Streaming | Detecção básica de terminal ausente e JSON inválido; cobertura real de interrupções e formatos de todos os provedores pendente. |
| Contexto | Evita compactação repetitiva; salva e interrompe quando limite excedido. Não implementa sumarização inteligente. |
| Escopo | JSON recarregado e exclusões prioritárias; wildcard legado inclui domínio base. Não é autorização de rede; validade temporal, path, portas e regras detalhadas pendentes. |
| Credenciais | Config e sessões novas 0600; redação de chaves conhecidas; migração e backups antigos não integralmente auditados. Variáveis de ambiente podem reintroduzir chave. |
| Rich | Progresso transitório e resultado consolidado; não renderiza raciocínio. Teste visual no Kali pendente. |
| Multilinha | /paste implementado; não validado em todos os terminais. |
| GitHub | Módulos preservados; sem publicação e sem verificação de integração real. |
| Evidências/relatórios | Implementações Markdown legadas preservadas. Sem garantia de cadeia de custódia, classificação, CVSS ou exportação completa. |
| Instalação | Script Linux novo; sintaxe e rollback simulado verificados. Sem instalação online real. |
| Arquitetura geral | Alterações incrementais nos módulos originais; não reconstrução integral dos componentes solicitados. |
