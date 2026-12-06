"""Catálogo extensível de ferramentas de segurança do Kali Linux.

Cada entrada é apenas METADADOS — não há uma classe por ferramenta. O agente
usa esses dados para saber: a que categoria a ferramenta serve, qual o nível de
risco, se precisa de alvo em escopo, como descobrir a versão, qual pacote
instala e exemplos de uso. Para adicionar uma ferramenta nova basta acrescentar
um dicionário aqui (ou registrar em tempo de execução com ``register``).

Níveis de risco:
  read      – leitura/inspeção local, sem tocar em alvo externo
  local     – age na própria máquina (pode exigir privilégio), sem rede de alvo
  active    – envia tráfego a um alvo (exige alvo em escopo autorizado)
  intrusive – ativo e potencialmente disruptivo (exige escopo + confirmação)
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ToolSpec:
    name: str                         # nome do binário
    category: str
    risk: str                         # read | local | active | intrusive
    desc: str
    install: str = ""                 # pacote apt que fornece o binário
    version_args: list = field(default_factory=lambda: ["--version"])
    help_args: list = field(default_factory=lambda: ["--help"])
    needs_scope: bool = False         # recebe alvo de rede → exige escopo
    examples: list = field(default_factory=list)
    aliases: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "category": self.category, "risk": self.risk,
                "desc": self.desc, "install": self.install, "needs_scope": self.needs_scope,
                "examples": self.examples}


# categoria -> rótulo legível
CATEGORIES = {
    "recon": "Recon / OSINT",
    "network": "Rede / Sniffing",
    "web": "Aplicações Web (DAST)",
    "api": "APIs",
    "vuln": "Varredura de vulnerabilidades",
    "wireless": "Wireless",
    "sast": "Análise estática / código",
    "secrets": "Segredos",
    "container": "Contêineres / IaC",
    "malware": "Análise de malware (estática)",
    "forensics": "Forense digital",
    "reverse": "Engenharia reversa",
    "blue": "Blue Team / SOC / IDS",
    "hardening": "Hardening / Auditoria",
    "crypto": "Criptografia",
    "android": "Android",
    "system": "Sistema / utilitários",
}


def _t(*a, **k):
    return ToolSpec(*a, **k)


# Catálogo base. Extensível — não é uma lista fechada.
_BASE = [
    # ---- recon / osint ----
    _t("subfinder", "recon", "active", "Enumeração passiva de subdomínios.", "subfinder", needs_scope=True,
       examples=["subfinder -d exemplo.com -silent"]),
    _t("amass", "recon", "active", "Mapeamento de superfície e subdomínios (OWASP).", "amass", needs_scope=True,
       version_args=["-version"], examples=["amass enum -passive -d exemplo.com"]),
    _t("assetfinder", "recon", "active", "Descobre domínios/subdomínios relacionados.", "assetfinder", needs_scope=True),
    _t("dnsx", "recon", "active", "Resolução e sondagem DNS em massa.", "dnsx", needs_scope=True),
    _t("httpx", "recon", "active", "Sonda hosts HTTP vivos, títulos, status, tech.", "httpx-toolkit", version_args=["-version"], needs_scope=True,
       examples=["httpx -l hosts.txt -title -status-code -tech-detect"]),
    _t("theharvester", "recon", "active", "OSINT de e-mails, hosts e subdomínios.", "theharvester", needs_scope=True,
       help_args=["-h"]),
    _t("whatweb", "recon", "active", "Fingerprint de tecnologias web.", "whatweb", needs_scope=True),
    _t("waybackurls", "recon", "active", "URLs históricas do Wayback Machine.", "waybackurls", needs_scope=True),
    _t("gau", "recon", "active", "URLs conhecidas de várias fontes (getallurls).", "gau", needs_scope=True),
    _t("dnsrecon", "recon", "active", "Enumeração e recon de DNS.", "dnsrecon", needs_scope=True),
    _t("sublist3r", "recon", "active", "Enumeração de subdomínios por buscadores.", "sublist3r", needs_scope=True),
    # ---- rede ----
    _t("nmap", "network", "active", "Scanner de portas, serviços, versões e NSE.", "nmap", needs_scope=True,
       examples=["nmap -sV -Pn -p- alvo", "nmap -sC -sV -oN scan.txt alvo"]),
    _t("masscan", "network", "intrusive", "Scanner de portas em altíssima velocidade.", "masscan", needs_scope=True),
    _t("tcpdump", "network", "local", "Captura e inspeção de pacotes na interface.", "tcpdump",
       version_args=["--version"], examples=["tcpdump -i eth0 -c 100 -w cap.pcap"]),
    _t("tshark", "network", "local", "Wireshark em linha de comando (análise de pcap).", "tshark",
       examples=["tshark -r cap.pcap -q -z io,phs"]),
    _t("wireshark", "network", "local", "Analisador gráfico de protocolos.", "wireshark"),
    _t("termshark", "network", "local", "Interface de terminal para pcap (estilo Wireshark).", "termshark"),
    _t("ss", "network", "read", "Conexões, sockets e portas em escuta.", "iproute2", version_args=["--version"],
       examples=["ss -tulpn", "ss -tanp"]),
    _t("netstat", "network", "read", "Conexões e estatísticas de rede (legado).", "net-tools"),
    _t("arp-scan", "network", "active", "Descoberta de hosts na rede local via ARP.", "arp-scan", needs_scope=True),
    # ---- web / dast ----
    _t("nuclei", "web", "active", "Scanner por templates (CVEs, exposições, misconfigs).", "nuclei", needs_scope=True,
       examples=["nuclei -u https://alvo -severity high,critical"]),
    _t("nikto", "web", "active", "Scanner de problemas conhecidos em servidores web.", "nikto", needs_scope=True,
       version_args=["-Version"], help_args=["-Help"]),
    _t("ffuf", "web", "active", "Fuzzing de diretórios, arquivos e parâmetros.", "ffuf", needs_scope=True,
       examples=["ffuf -u https://alvo/FUZZ -w lista.txt -mc 200,301"]),
    _t("gobuster", "web", "active", "Brute force de diretórios/DNS/vhosts.", "gobuster", needs_scope=True),
    _t("feroxbuster", "web", "active", "Descoberta recursiva de conteúdo web.", "feroxbuster", needs_scope=True),
    _t("wpscan", "web", "active", "Varredura de segurança para WordPress.", "wpscan", needs_scope=True),
    _t("sqlmap", "web", "intrusive", "Detecção e exploração de SQL injection.", "sqlmap", needs_scope=True,
       examples=["sqlmap -u 'https://alvo?id=1' --batch --level 2"]),
    _t("zaproxy", "web", "active", "OWASP ZAP — proxy e scanner web.", "zaproxy", needs_scope=True,
       aliases=["zap", "owasp-zap"], version_args=["-version"]),
    _t("wafw00f", "web", "active", "Detecta e identifica WAFs.", "wafw00f", needs_scope=True),
    # ---- api ----
    _t("kiterunner", "api", "active", "Descoberta de rotas e endpoints de API.", "kiterunner", needs_scope=True),
    _t("arjun", "api", "active", "Descoberta de parâmetros HTTP ocultos.", "arjun", needs_scope=True),
    # ---- vuln ----
    _t("openvas", "vuln", "active", "Scanner de vulnerabilidades (Greenbone).", "openvas", needs_scope=True),
    _t("trivy", "container", "read", "Vulns e segredos em imagens, FS e repositórios.", "trivy",
       examples=["trivy fs .", "trivy image python:3.12"]),
    _t("grype", "container", "read", "Scanner de vulnerabilidades em imagens/SBOM.", "grype"),
    # ---- sast / código ----
    _t("semgrep", "sast", "read", "Análise estática por regras (SAST) multi-linguagem.", "semgrep",
       examples=["semgrep --config auto ."]),
    _t("bandit", "sast", "read", "SAST para Python.", "bandit", examples=["bandit -r ."]),
    # ---- secrets ----
    _t("gitleaks", "secrets", "read", "Procura segredos/credenciais em repositórios.", "gitleaks",
       examples=["gitleaks detect --source . -v"]),
    _t("trufflehog", "secrets", "read", "Caça segredos verificados em repos e FS.", "trufflehog"),
    # ---- container / iac ----
    _t("checkov", "container", "read", "Análise de IaC (Terraform, k8s, Dockerfile).", "checkov"),
    _t("hadolint", "container", "read", "Linter de segurança para Dockerfile.", "hadolint"),
    # ---- malware (estático) ----
    _t("yara", "malware", "read", "Casa amostras com regras YARA (sem executar).", "yara",
       examples=["yara regras.yar arquivo_suspeito"]),
    _t("clamscan", "malware", "read", "Antivírus ClamAV (varredura sob demanda).", "clamav",
       aliases=["clamav"], examples=["clamscan -r --infected pasta/"]),
    _t("clamdscan", "malware", "read", "Varredura via daemon do ClamAV.", "clamav-daemon"),
    _t("capa", "malware", "read", "Identifica capacidades de executáveis (estático).", "capa"),
    _t("floss", "malware", "read", "Extrai strings ofuscadas de binários.", "floss"),
    # ---- forense ----
    _t("volatility3", "forensics", "read", "Análise de memória RAM (dumps).", "volatility3",
       aliases=["vol", "volatility"], examples=["vol -f mem.raw windows.pslist"]),
    _t("autopsy", "forensics", "read", "Plataforma gráfica de forense de disco.", "autopsy"),
    _t("sleuthkit", "forensics", "read", "The Sleuth Kit — análise de sistemas de arquivos.", "sleuthkit",
       aliases=["fls", "mmls", "tsk_recover"]),
    _t("binwalk", "forensics", "read", "Analisa e extrai firmware/arquivos embutidos.", "binwalk", version_args=["-h"],
       examples=["binwalk -e firmware.bin"]),
    _t("foremost", "forensics", "read", "Recuperação de arquivos por assinatura (carving).", "foremost"),
    _t("exiftool", "forensics", "read", "Lê metadados de arquivos/imagens.", "libimage-exiftool-perl"),
    _t("bulk_extractor", "forensics", "read", "Extrai e-mails, cartões, URLs de imagens forenses.", "bulk-extractor"),
    # ---- reversa ----
    _t("radare2", "reverse", "read", "Framework de engenharia reversa.", "radare2",
       aliases=["r2"], examples=["r2 -A binario"]),
    _t("ghidra", "reverse", "read", "Suíte de engenharia reversa (NSA).", "ghidra"),
    _t("objdump", "reverse", "read", "Desmontagem e inspeção de binários.", "binutils"),
    _t("readelf", "reverse", "read", "Informações de arquivos ELF.", "binutils"),
    _t("strings", "reverse", "read", "Extrai strings legíveis de binários.", "binutils"),
    _t("file", "reverse", "read", "Identifica o tipo de um arquivo.", "file"),
    _t("gdb", "reverse", "local", "Depurador GNU.", "gdb"),
    # ---- blue / soc / ids ----
    _t("suricata", "blue", "local", "IDS/IPS e análise de tráfego por regras.", "suricata",
       examples=["suricata -r cap.pcap -l ./log"]),
    _t("zeek", "blue", "local", "Monitor de segurança de rede (ex-Bro).", "zeek", aliases=["bro"]),
    _t("journalctl", "blue", "read", "Lê os logs do systemd (auth, serviços, kernel).", "systemd",
       version_args=["--version"], examples=["journalctl -u ssh --since today"]),
    _t("ausearch", "blue", "read", "Consulta o log de auditoria do kernel (auditd).", "auditd"),
    _t("fail2ban-client", "blue", "read", "Estado das jails do fail2ban.", "fail2ban"),
    _t("chkrootkit", "blue", "local", "Procura rootkits conhecidos.", "chkrootkit"),
    _t("rkhunter", "blue", "local", "Caça rootkits, backdoors e exploits locais.", "rkhunter"),
    _t("aide", "blue", "local", "Verificação de integridade de arquivos.", "aide"),
    # ---- hardening / auditoria ----
    _t("lynis", "hardening", "local", "Auditoria de hardening de sistemas Linux.", "lynis",
       examples=["lynis audit system"]),
    _t("tiger", "hardening", "local", "Auditoria de segurança do sistema.", "tiger"),
    # ---- cripto ----
    _t("openssl", "crypto", "read", "Toolkit de TLS/criptografia e inspeção de certificados.", "openssl",
       version_args=["version"], help_args=["help"],
       examples=["openssl s_client -connect host:443 -servername host"]),
    _t("sslscan", "crypto", "active", "Enumera cifras e protocolos TLS de um alvo.", "sslscan", needs_scope=True),
    _t("testssl.sh", "crypto", "active", "Auditoria completa de configuração TLS.", "testssl.sh",
       aliases=["testssl"], needs_scope=True),
    _t("hashid", "crypto", "read", "Identifica o tipo de um hash.", "hashid"),
    # ---- wireless ----
    _t("iw", "wireless", "read", "Configuração e capacidades de rádios Wi-Fi.", "iw",
       examples=["iw list", "iw dev"]),
    _t("iwconfig", "wireless", "read", "Configuração wireless (legado).", "wireless-tools"),
    _t("nmcli", "wireless", "read", "Controle do NetworkManager (redes salvas próprias).", "network-manager",
       examples=["nmcli -f SSID,SIGNAL,SECURITY dev wifi"]),
    _t("airmon-ng", "wireless", "local", "Coloca o adaptador em modo monitor.", "aircrack-ng"),
    _t("airodump-ng", "wireless", "active", "Captura de tráfego 802.11 (redes autorizadas).", "aircrack-ng",
       needs_scope=True),
    _t("aircrack-ng", "wireless", "local", "Analisa capturas WPA/WPA2 (handshakes próprios).", "aircrack-ng"),
    _t("kismet", "wireless", "active", "Detector/sniffer de redes sem fio.", "kismet", needs_scope=True),
    _t("wavemon", "wireless", "read", "Monitor de sinal wireless em tempo real.", "wavemon"),
    # ---- android ----
    _t("adb", "android", "local", "Android Debug Bridge (dispositivos próprios).", "adb",
       aliases=["android-sdk-platform-tools"], examples=["adb devices", "adb logcat"]),
    _t("apktool", "android", "read", "Desmonta e remonta APKs.", "apktool"),
    _t("jadx", "android", "read", "Decompila APK/DEX para Java.", "jadx"),
    _t("mobsf", "android", "read", "Mobile Security Framework (análise de apps).", "mobsf"),
    # ---- sistema ----
    _t("git", "system", "read", "Controle de versão (necessário para várias análises).", "git"),
    _t("curl", "system", "read", "Cliente HTTP de linha de comando.", "curl"),
    _t("jq", "system", "read", "Processa JSON na linha de comando.", "jq"),
]

REGISTRY: dict[str, ToolSpec] = {t.name: t for t in _BASE}
_ALIAS = {a: t.name for t in _BASE for a in t.aliases}


def register(spec: ToolSpec) -> None:
    """Adiciona ou substitui uma ferramenta no catálogo em tempo de execução."""
    REGISTRY[spec.name] = spec
    for a in spec.aliases:
        _ALIAS[a] = spec.name


def get(name: str) -> ToolSpec | None:
    if name in REGISTRY:
        return REGISTRY[name]
    return REGISTRY.get(_ALIAS.get(name, ""))


def names() -> list[str]:
    return sorted(REGISTRY)


def by_category() -> dict[str, list[ToolSpec]]:
    out: dict[str, list[ToolSpec]] = {}
    for t in REGISTRY.values():
        out.setdefault(t.category, []).append(t)
    for v in out.values():
        v.sort(key=lambda s: s.name)
    return out


def for_category(cat: str) -> list[ToolSpec]:
    return sorted((t for t in REGISTRY.values() if t.category == cat), key=lambda s: s.name)


# Receitas seguras por fase: argumentos contidos (threads/rate limit baixos) que o
# agente usa como ponto de partida em run_security_tool — evita rajadas e erro de
# sintaxe. Consulte com a ferramenta safe_recipe(fase).
SAFE_RECIPES = {
    "recon": [
        {"tool": "subfinder", "args": ["-d", "<dominio>", "-all", "-silent"]},
        {"tool": "amass", "args": ["enum", "-passive", "-d", "<dominio>"]},
        {"tool": "httpx", "args": ["-l", "subs.txt", "-silent", "-title", "-tech-detect", "-rate-limit", "15"]},
        {"tool": "whatweb", "args": ["-q", "--no-errors", "<alvo>"]},
        {"tool": "waybackurls", "args": ["<dominio>"]},
    ],
    "enumeracao": [
        {"tool": "ffuf", "args": ["-u", "<alvo>/FUZZ", "-w", "/usr/share/seclists/discovery/web-content/common.txt",
                                  "-t", "10", "-rate", "20", "-mc", "200,301,403"]},
        {"tool": "arjun", "args": ["-u", "<alvo>", "-t", "2"]},
        {"tool": "dnsx", "args": ["-l", "subs.txt", "-silent"]},
    ],
    "varredura": [
        {"tool": "nuclei", "args": ["-l", "vivos.txt", "-severity", "high,critical", "-c", "10", "-rl", "15", "-silent"]},
        {"tool": "nmap", "args": ["-sV", "-sC", "-T3", "--max-parallelism", "10", "<alvo>"]},
        {"tool": "nikto", "args": ["-h", "<alvo>", "-Tuning", "1,2,3,5,7b"]},
    ],
    "validacao": [
        {"tool": "sqlmap", "args": ["-u", "<url-com-parametro>", "--batch", "--threads=2", "--level=1", "--risk=1"]},
        {"tool": "httpx", "args": ["-u", "<alvo>", "-status-code", "-content-length", "-rate-limit", "10"]},
    ],
}
