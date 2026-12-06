# Memória do projeto — ChatToGitBounty 3.0

O prompt orquestrador (ética, escopo, RAM ≤ 4 GB, autocorreção, relatório
padrão) é NATIVO em `chattogitbounty/prompts.py` — não duplique aqui.

- Guarda de recursos: `chattogitbounty/resources.py` · piso via `Config.min_ram_mb` ou env `CTGB_MIN_RAM_MB` (padrão 450 MB) · execução sequencial (1 ferramenta pesada por vez).
- Sessão de bounty: `.ctgb/bounty.json` — consulte `bounty_status`, registre achados com `bounty_save_finding`, feche com `make_report(incluir_achados=true)`. Dedupe recusa a 3ª repetição idêntica de endpoint/varredura.
- Argumentos contidos: use `safe_recipe(fase)` (recon/enumeracao/varredura/validacao) antes de `run_security_tool`. Timeout>300s vai para segundo plano (monitore `check_background`).
- Diagnóstico de sessão: chame a ferramenta `env_health` no início (RAM, disco, git, ferramentas críticas, updates opcionais).
- Escopo: `examples/scope.json` → importe com `/scope-import`. Nunca rode sem escopo.
- Testes: `python -m pytest -o addopts='' -q` (sem rede; LLM simulado). Falha conhecida de ambiente: `test_soc_integrity_e_report`.
- Instalação leve: `bash install.sh` (venv própria; nunca pip no Python de sistema do Kali).
- Código: altere com teste + CHANGELOG; commits em português, no imperativo.
- Memória baixa: rode `ctgb --auto` com poucos processos abertos; saídas longas para `artifacts/`.
