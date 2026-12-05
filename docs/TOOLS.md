# Catálogo de ferramentas

88 ferramentas em 17 categorias. O catálogo é extensível (`chattogitbounty/catalog.py` ou `catalog.register(...)`). A IA descobre quais estão instaladas com `/tools` e lê os parâmetros reais com `tool_help`.

Risco: **read** (leitura local) · **local** (age na máquina) · **active** (toca alvo de rede, exige escopo) · **intrusive** (ativo e potencialmente disruptivo).

## Recon / OSINT

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `amass` | active | sim | `amass` | Mapeamento de superfície e subdomínios (OWASP). |
| `assetfinder` | active | sim | `assetfinder` | Descobre domínios/subdomínios relacionados. |
| `dnsrecon` | active | sim | `dnsrecon` | Enumeração e recon de DNS. |
| `dnsx` | active | sim | `dnsx` | Resolução e sondagem DNS em massa. |
| `gau` | active | sim | `gau` | URLs conhecidas de várias fontes (getallurls). |
| `httpx` | active | sim | `httpx-toolkit` | Sonda hosts HTTP vivos, títulos, status, tech. |
| `subfinder` | active | sim | `subfinder` | Enumeração passiva de subdomínios. |
| `sublist3r` | active | sim | `sublist3r` | Enumeração de subdomínios por buscadores. |
| `theharvester` | active | sim | `theharvester` | OSINT de e-mails, hosts e subdomínios. |
| `waybackurls` | active | sim | `waybackurls` | URLs históricas do Wayback Machine. |
| `whatweb` | active | sim | `whatweb` | Fingerprint de tecnologias web. |

## Rede / Sniffing

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `arp-scan` | active | sim | `arp-scan` | Descoberta de hosts na rede local via ARP. |
| `masscan` | intrusive | sim | `masscan` | Scanner de portas em altíssima velocidade. |
| `netstat` | read | — | `net-tools` | Conexões e estatísticas de rede (legado). |
| `nmap` | active | sim | `nmap` | Scanner de portas, serviços, versões e NSE. |
| `ss` | read | — | `iproute2` | Conexões, sockets e portas em escuta. |
| `tcpdump` | local | — | `tcpdump` | Captura e inspeção de pacotes na interface. |
| `termshark` | local | — | `termshark` | Interface de terminal para pcap (estilo Wireshark). |
| `tshark` | local | — | `tshark` | Wireshark em linha de comando (análise de pcap). |
| `wireshark` | local | — | `wireshark` | Analisador gráfico de protocolos. |

## Aplicações Web (DAST)

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `feroxbuster` | active | sim | `feroxbuster` | Descoberta recursiva de conteúdo web. |
| `ffuf` | active | sim | `ffuf` | Fuzzing de diretórios, arquivos e parâmetros. |
| `gobuster` | active | sim | `gobuster` | Brute force de diretórios/DNS/vhosts. |
| `nikto` | active | sim | `nikto` | Scanner de problemas conhecidos em servidores web. |
| `nuclei` | active | sim | `nuclei` | Scanner por templates (CVEs, exposições, misconfigs). |
| `sqlmap` | intrusive | sim | `sqlmap` | Detecção e exploração de SQL injection. |
| `wafw00f` | active | sim | `wafw00f` | Detecta e identifica WAFs. |
| `wpscan` | active | sim | `wpscan` | Varredura de segurança para WordPress. |
| `zaproxy` | active | sim | `zaproxy` | OWASP ZAP — proxy e scanner web. |

## APIs

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `arjun` | active | sim | `arjun` | Descoberta de parâmetros HTTP ocultos. |
| `kiterunner` | active | sim | `kiterunner` | Descoberta de rotas e endpoints de API. |

## Varredura de vulnerabilidades

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `openvas` | active | sim | `openvas` | Scanner de vulnerabilidades (Greenbone). |

## Wireless

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `aircrack-ng` | local | — | `aircrack-ng` | Analisa capturas WPA/WPA2 (handshakes próprios). |
| `airmon-ng` | local | — | `aircrack-ng` | Coloca o adaptador em modo monitor. |
| `airodump-ng` | active | sim | `aircrack-ng` | Captura de tráfego 802.11 (redes autorizadas). |
| `iw` | read | — | `iw` | Configuração e capacidades de rádios Wi-Fi. |
| `iwconfig` | read | — | `wireless-tools` | Configuração wireless (legado). |
| `kismet` | active | sim | `kismet` | Detector/sniffer de redes sem fio. |
| `nmcli` | read | — | `network-manager` | Controle do NetworkManager (redes salvas próprias). |
| `wavemon` | read | — | `wavemon` | Monitor de sinal wireless em tempo real. |

## Análise estática / código

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `bandit` | read | — | `bandit` | SAST para Python. |
| `semgrep` | read | — | `semgrep` | Análise estática por regras (SAST) multi-linguagem. |

## Segredos

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `gitleaks` | read | — | `gitleaks` | Procura segredos/credenciais em repositórios. |
| `trufflehog` | read | — | `trufflehog` | Caça segredos verificados em repos e FS. |

## Contêineres / IaC

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `checkov` | read | — | `checkov` | Análise de IaC (Terraform, k8s, Dockerfile). |
| `grype` | read | — | `grype` | Scanner de vulnerabilidades em imagens/SBOM. |
| `hadolint` | read | — | `hadolint` | Linter de segurança para Dockerfile. |
| `trivy` | read | — | `trivy` | Vulns e segredos em imagens, FS e repositórios. |

## Análise de malware (estática)

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `capa` | read | — | `capa` | Identifica capacidades de executáveis (estático). |
| `clamdscan` | read | — | `clamav-daemon` | Varredura via daemon do ClamAV. |
| `clamscan` | read | — | `clamav` | Antivírus ClamAV (varredura sob demanda). |
| `floss` | read | — | `floss` | Extrai strings ofuscadas de binários. |
| `yara` | read | — | `yara` | Casa amostras com regras YARA (sem executar). |

## Forense digital

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `autopsy` | read | — | `autopsy` | Plataforma gráfica de forense de disco. |
| `binwalk` | read | — | `binwalk` | Analisa e extrai firmware/arquivos embutidos. |
| `bulk_extractor` | read | — | `bulk-extractor` | Extrai e-mails, cartões, URLs de imagens forenses. |
| `exiftool` | read | — | `libimage-exiftool-perl` | Lê metadados de arquivos/imagens. |
| `foremost` | read | — | `foremost` | Recuperação de arquivos por assinatura (carving). |
| `sleuthkit` | read | — | `sleuthkit` | The Sleuth Kit — análise de sistemas de arquivos. |
| `volatility3` | read | — | `volatility3` | Análise de memória RAM (dumps). |

## Engenharia reversa

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `file` | read | — | `file` | Identifica o tipo de um arquivo. |
| `gdb` | local | — | `gdb` | Depurador GNU. |
| `ghidra` | read | — | `ghidra` | Suíte de engenharia reversa (NSA). |
| `objdump` | read | — | `binutils` | Desmontagem e inspeção de binários. |
| `radare2` | read | — | `radare2` | Framework de engenharia reversa. |
| `readelf` | read | — | `binutils` | Informações de arquivos ELF. |
| `strings` | read | — | `binutils` | Extrai strings legíveis de binários. |

## Blue Team / SOC / IDS

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `aide` | local | — | `aide` | Verificação de integridade de arquivos. |
| `ausearch` | read | — | `auditd` | Consulta o log de auditoria do kernel (auditd). |
| `chkrootkit` | local | — | `chkrootkit` | Procura rootkits conhecidos. |
| `fail2ban-client` | read | — | `fail2ban` | Estado das jails do fail2ban. |
| `journalctl` | read | — | `systemd` | Lê os logs do systemd (auth, serviços, kernel). |
| `rkhunter` | local | — | `rkhunter` | Caça rootkits, backdoors e exploits locais. |
| `suricata` | local | — | `suricata` | IDS/IPS e análise de tráfego por regras. |
| `zeek` | local | — | `zeek` | Monitor de segurança de rede (ex-Bro). |

## Hardening / Auditoria

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `lynis` | local | — | `lynis` | Auditoria de hardening de sistemas Linux. |
| `tiger` | local | — | `tiger` | Auditoria de segurança do sistema. |

## Criptografia

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `hashid` | read | — | `hashid` | Identifica o tipo de um hash. |
| `openssl` | read | — | `openssl` | Toolkit de TLS/criptografia e inspeção de certificados. |
| `sslscan` | active | sim | `sslscan` | Enumera cifras e protocolos TLS de um alvo. |
| `testssl.sh` | active | sim | `testssl.sh` | Auditoria completa de configuração TLS. |

## Android

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `adb` | local | — | `adb` | Android Debug Bridge (dispositivos próprios). |
| `apktool` | read | — | `apktool` | Desmonta e remonta APKs. |
| `jadx` | read | — | `jadx` | Decompila APK/DEX para Java. |
| `mobsf` | read | — | `mobsf` | Mobile Security Framework (análise de apps). |

## Sistema / utilitários

| Ferramenta | Risco | Escopo | Pacote | Descrição |
|---|---|---|---|---|
| `curl` | read | — | `curl` | Cliente HTTP de linha de comando. |
| `git` | read | — | `git` | Controle de versão (necessário para várias análises). |
| `jq` | read | — | `jq` | Processa JSON na linha de comando. |

