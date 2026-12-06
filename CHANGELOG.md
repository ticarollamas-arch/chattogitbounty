# Changelog

## 3.0.0rc1 — 2026-12-05
- Catálogo NVIDIA NIM; contas numeradas no mapa de configuração e seleção explícita.
- Configuração e sessões por escrita atômica privada; correção do atributo Config.model inexistente.
- Erros HTTP sanitizados, limites de tentativas, Retry-After numérico longo interrompe a tentativa em vez de antecipá-la; sem fallback entre contas.
- Gemini usa cabeçalho de chave e preserva a parte functionCall original quando disponível no adaptador. CLI não oferece tool calling automático.
- Escopo recarregado, exclusões prioritárias e escopo inválido não reaproveitado.
- Consentimento explícito, entrada /paste e interface sem exibição de raciocínio privado.
- Instalador com venv por release, backup privado de configuração e rollback por links.
- Regressões locais. Não houve teste real de inferência ou instalação completa no Kali.

### Mudanças incompatíveis
- Execução arbitrária de comandos pelo modelo e via prefixo ! indisponível na CLI RC1. Sem fallback automático entre contas. Compactação remota substituída por preservação de histórico e parada no limite.
- FREE ONLY não tenta adivinhar gratuidade; bloqueia uso até política verificável ser implementada.
