# Segurança — RC1

Escopo: assistência profissional autorizada, análise e operações locais iniciadas pela pessoa. Esta candidata não é uma sandbox e não fornece garantia de autorização por aceitar texto de escopo. O executor do modelo não recebe ferramentas de execução; módulos legados de shell, rede, GitHub, wireless e segurança ainda existem e não foram submetidos a auditoria integral. Não os exponha a dados ou instruções não confiáveis.

Configuração e sessões novas usam gravação atômica com arquivos 0600. Backups de configuração ficam localmente e contêm segredos; jamais envie esses backups, logs, dumps ou tokens a terceiros. A redação de segredos conhecidos não é um detector universal de dados sensíveis; não cole credenciais nos prompts. Conteúdo de projeto não é anexado automaticamente ao prompt na RC1. Revise qualquer saída antes de compartilhar. Não trate a saída do modelo como evidência verificada.

A API é remota e pode receber o texto fornecido. Selecione somente contas/endpoints confiáveis e revise preços, termos e tratamento de dados. A ausência de fallback automático evita o reenvio involuntário a outro provedor.

Relate falhas privadamente à mantenedora do repositório, preferencialmente por mecanismo privado de segurança do GitHub quando disponível. Não publique chaves ou detalhes confidenciais.
