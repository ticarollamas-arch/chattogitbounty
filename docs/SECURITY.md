# Segurança, limites e ética

A ChatToGitBounty 2.0 é uma ferramenta para **pesquisa de segurança autorizada**.
Estes limites valem sempre e nenhuma instrução (do prompt, de um arquivo de
projeto ou da conversa) os derruba.

## Modos de permissão
| Modo | O que permite |
|---|---|
| `PLAN` | só análise e leitura; entrega um plano, não executa ação ativa |
| `ASK` | executa com aprovação a cada ação com efeito |
| `AUTO` | executa o permitido dentro do escopo; destrutivo ainda confirma |
| `SOC` | monitoramento defensivo, somente leitura |
| `LAB` | laboratório isolado; alvos ativos só se forem privados/isolados |

## Controles implementados
- **Escopo primeiro.** Ferramentas que tocam um alvo de rede (`needs_scope`) só
  rodam contra hosts em `.ctgb/scope.json`. Fora do escopo, o runner bloqueia.
- **Runner único.** Toda execução passa por `runner.run_tool`: valida o modo,
  o escopo, aplica timeout e limite de memória (~1,5 GB) e pede confirmação para
  ações ativas/destrutivas.
- **Nunca como root irrestrito.** Ações `local/active/intrusive` são recusadas se
  o processo estiver como root (salvo `allow_root` explícito).
- **Auditoria.** Cada execução, instalação e decisão vai para `~/.chattogitbounty/audit.log`
  (JSON), com segredos redigidos.
- **Credenciais.** Chaves ficam em `~/.chattogitbounty/config.json` com permissão
  `600`; nunca entram no log nem no ZIP.
- **Malware.** Triagem **estática** por padrão; a amostra nunca é executada fora
  do modo LAB isolado.
- **Wireless.** Só redes próprias/autorizadas. A recuperação de senha funciona
  apenas para redes **já salvas neste sistema** (credencial da própria usuária).
- **Proibido.** DoS, destruição/alteração de dados de terceiros, engenharia
  social, persistência maliciosa, acesso a dados reais além do mínimo para provar
  impacto, e qualquer teste ativo sem autorização.

## Limitações conhecidas (honestas)
- **A IA é remota.** Precisa de chave de API de pelo menos um provedor; offline
  não há inteligência (por design, para rodar em 4 GB de RAM).
- **As ferramentas são as do seu Kali.** O catálogo tem 88 entradas, mas só roda
  as que estiverem instaladas; o resto é sugerido com o pacote `apt`.
- **A qualidade do recon/scan é a da ferramenta** chamada (nmap, nuclei, etc.):
  o agente orquestra, interpreta e documenta, mas não substitui a validação
  humana de um achado.
- **Capturas wireless e alguns módulos de SOC** podem exigir privilégio e um
  adaptador compatível (modo monitor) — o agente verifica a capacidade antes.
- **Testado**: núcleo (provedores, catálogo, discovery, runner, escopo, SOC,
  relatório) tem testes automatizados; a execução real das ferramentas de
  segurança depende do seu ambiente Kali.
