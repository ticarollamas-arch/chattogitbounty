# Especializações (agentes) da ChatToGitBounty 2.0

Cada especialização é uma persona: foco, metodologia, ferramentas recomendadas e modo padrão. Ative com `/agent <chave>` ou peça em português ("faça uma análise forense…"). São dados (ver `chattogitbounty/agents.py`) — adicionar uma nova área é acrescentar um item.

| Chave | Área | Modo | Foco |
|---|---|---|---|
| `redteam` | Red Team (autorizado) | ASK | Simulação ofensiva ponta a ponta em ambiente autorizado. |
| `blueteam` | Blue Team | SOC | Defesa, detecção e resposta. |
| `purple` | Purple Team | ASK | Integra ataque autorizado e defesa para medir detecção. |
| `bugbounty` | Bug Bounty | ASK | Pesquisa dentro do escopo de programas públicos. |
| `pentest` | Pentest autorizado | ASK | Teste de intrusão com contrato/autorização por escrito. |
| `wireless` | Segurança wireless | ASK | Diagnóstico e auditoria de redes sem fio próprias. |
| `web` | Segurança de aplicações web | ASK | AppSec / DAST em alvos autorizados. |
| `api` | Segurança de APIs | ASK | OWASP API Top 10 em alvos autorizados. |
| `android` | Segurança Android | ASK | Análise de apps e dispositivos próprios. |
| `reverse` | Engenharia reversa | LAB | Desmontagem e compreensão de binários. |
| `malware` | Análise estática de malware | LAB | Triagem de arquivos suspeitos SEM executá-los. |
| `forensics` | Forense digital | SOC | Preservação e análise de evidências. |
| `incident` | Resposta a incidentes | SOC | Detecção, contenção e recuperação. |
| `osint` | OSINT | PLAN | Coleta em fontes abertas. |
| `threatintel` | Threat Intelligence | PLAN | Correlação de ameaças e IOCs. |
| `netmon` | Monitoramento de redes | SOC | Observação de tráfego autorizado. |
| `logs` | Análise de logs | SOC | Investigação por evidências em logs. |
| `devsecops` | DevSecOps | ASK | Segurança no pipeline e no código. |
| `containers` | Segurança de containers | ASK | Imagens, IaC e runtime. |
| `codeaudit` | Auditoria de código-fonte | ASK | Revisão de segurança de código. |
| `infraaudit` | Auditoria de infraestrutura | ASK | Avaliação de postura de infraestrutura. |
| `hardening` | Hardening Linux | ASK | Fortalecimento do próprio sistema. |

## Ferramentas recomendadas por especialização

- **Red Team (autorizado)** (`redteam`): nmap, httpx, nuclei, ffuf, sqlmap
- **Blue Team** (`blueteam`): journalctl, ss, suricata, zeek, aide, rkhunter
- **Purple Team** (`purple`): nmap, suricata, zeek, journalctl
- **Bug Bounty** (`bugbounty`): subfinder, httpx, nuclei, ffuf, sqlmap, wafw00f
- **Pentest autorizado** (`pentest`): nmap, nikto, nuclei, gobuster, sqlmap
- **Segurança wireless** (`wireless`): iw, nmcli, wavemon, airmon-ng, airodump-ng
- **Segurança de aplicações web** (`web`): httpx, whatweb, nuclei, ffuf, zaproxy, sqlmap
- **Segurança de APIs** (`api`): kiterunner, arjun, httpx, nuclei
- **Segurança Android** (`android`): apktool, jadx, mobsf, adb
- **Engenharia reversa** (`reverse`): file, strings, radare2, objdump, readelf, ghidra
- **Análise estática de malware** (`malware`): file, yara, clamscan, capa, floss, binwalk
- **Forense digital** (`forensics`): volatility3, sleuthkit, autopsy, exiftool, foremost, bulk_extractor
- **Resposta a incidentes** (`incident`): journalctl, ss, rkhunter, chkrootkit, aide
- **OSINT** (`osint`): theharvester, subfinder, amass, whatweb, waybackurls
- **Threat Intelligence** (`threatintel`): yara, capa
- **Monitoramento de redes** (`netmon`): tcpdump, tshark, zeek, ss, suricata
- **Análise de logs** (`logs`): journalctl, ausearch
- **DevSecOps** (`devsecops`): semgrep, bandit, gitleaks, trivy, checkov, hadolint
- **Segurança de containers** (`containers`): trivy, grype, hadolint, checkov
- **Auditoria de código-fonte** (`codeaudit`): semgrep, bandit, gitleaks
- **Auditoria de infraestrutura** (`infraaudit`): nmap, openssl, sslscan, lynis, trivy
- **Hardening Linux** (`hardening`): lynis, tiger, aide, rkhunter
