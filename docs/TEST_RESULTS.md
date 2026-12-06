# Resultados reais — 2026-12-05

Ambiente: container Linux, Python 3.13; sem chave de API real. Não é Kali da proprietária.

- Base original: 17 aprovados, 1 falha (gdb ausente no ambiente).
- RC1: 36 aprovados. Testes antigos de execução arbitrária e fallback foram alterados para verificar o comportamento restrito e explícito da RC1; teste dependente de gdb foi convertido para mock de subprocess e descoberta. Não se afirma que os antigos comportamentos continuam disponíveis.
- `python -m compileall -q chattogitbounty`: exit 0.
- `bash -n install.sh`: exit 0.
- `python -m chattogitbounty --version`: ChatToGitBounty 3.0.0rc1.
- Regressões novas: contas numeradas, configuração corrompida, erro de sessão 401, redação de chave conhecida, exclusões recarregadas, 10 códigos HTTP, timeout, assinatura simulada, consentimento e rollback simulado.

Pendente: instalação completa, APIs reais, teste em hardware 4 GB, GitHub autenticado, benchmark, auditoria integral, cobertura abrangente das funcionalidades pedidas.
....................................                                     [100%]
36 passed in 3.24s
