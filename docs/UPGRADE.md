# Atualização e rollback

1. Feche todas as sessões do CTGB. Confirme `command -v ctgb` e `ctgb --version`.
2. Extraia o pacote para uma pasta própria. Não copie configurações privadas para o repositório. Se a instalação anterior usa CTGB_HOME personalizado, mantenha a mesma variável.
3. Execute `bash install.sh`. A nova versão é instalada em `~/.chattogitbounty/releases/`, o link `current` passa a apontá-la e `previous` guarda a versão anterior, quando conhecida. Não use sudo. Um arquivo executável não-symlink existente em ~/.local/bin é preservado e a instalação para para revisão.
4. Execute `~/.local/bin/ctgb --version` e `/diagnose` dentro da CLI. Inspecione `/keys`; confirme a conta e o modelo antes de enviar dados. Não publique o arquivo de configuração.
5. Se precisar reverter, na pasta extraída execute `bash install.sh --rollback`. Isso alterna os links current/previous e não restaura automaticamente configuração ou sessões. As instalações são retidas. Se a configuração mudou de formato, preserve o arquivo atual e compare privadamente com o backup em `backups/config-*.json`; a versão antiga pode não reconhecer as novas contas. Não restaure credenciais removidas sem intenção explícita.

O teste de rollback usa links e executáveis simulados em uma pasta temporária. A instalação completa com download de dependências e a atualização de um Kali real não foram executadas neste ambiente. O script PowerShell original não foi atualizado; use apenas o instalador Linux nesta candidata.
