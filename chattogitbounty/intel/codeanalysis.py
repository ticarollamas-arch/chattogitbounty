"""Source Code Analyzer — análise estática real, com arquivo:linha e trecho.

Não é grep de palavra-chave solta: cada regra tem padrão, exclusões (para não
confundir placeholder com segredo), severidade, explicação de impacto e
recomendação. Além disso há análise **estrutural** — comparação entre rotas do
mesmo arquivo para achar inconsistência de autorização, e detecção de guarda
global que pode refutar o indício.

Tudo é leitura local, sem rede, com limites explícitos de arquivos e bytes.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .evidence import Finding
from .targets import _MANIFESTS, _SKIP_DIRS, _TEXT_EXT

MAX_FILES = 2500
MAX_FILE_BYTES = 400_000
MAX_TOTAL_BYTES = 24_000_000
MAX_MATCHES_PER_RULE = 25
MAX_FINDINGS = 250


def _c(pattern: str, flags: int = 0):
    return re.compile(pattern, flags)


# ---------------------------------------------------------------- regras
_RULES = [
    {"id": "SEC001", "category": "segredos", "severity": "alta",
     "title": "Possível credencial embutida no código",
     "patterns": [_c(r"(?i)[A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|token|password|passwd|pwd)\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"),
                  _c(r"\bAKIA[0-9A-Z]{16}\b"),
                  _c(r"\bglpat-[A-Za-z0-9\-_]{20,}\b"),
                  _c(r"\bsk-[A-Za-z0-9]{20,}\b")],
     "excludes": [_c(r"(?i)(os\.environ|getenv|process\.env|System\.getenv|your[_-]|example|"
                    r"changeme|placeholder|xxxx+|dummy|test|sample|redacted|\$\{|\{\{|<[^>]+>|"
                    r"NotImplemented|None|''|\"\"|args\.|kwargs\.|self\.)")],
     "impact": "credencial válida em código pode dar acesso direto a serviço interno ou de terceiros",
     "recommendation": "rotacionar a credencial, removê-la do histórico git e carregá-la por cofre/variável de ambiente",
     "confidence": 0.55},
    {"id": "SEC002", "category": "segredos", "severity": "critica",
     "title": "Chave privada presente no material analisado",
     "patterns": [_c(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")],
     "excludes": [_c(r"(?i)(test|fake|sample|example)")],
     "impact": "chave privada exposta permite impersonação ou descriptografia de tráfego",
     "recommendation": "revogar a chave, gerar nova e remover do histórico",
     "confidence": 0.9},
    {"id": "SEC003", "category": "execucao", "severity": "alta",
     "title": "Avaliação dinâmica de código (eval/exec)",
     "patterns": [_c(r"(?<![\w.])eval\s*\("), _c(r"(?<![\w.])exec\s*\("),
                  _c(r"\bnew\s+Function\s*\(")],
     "excludes": [_c(r"(?i)(literal_eval|safe_eval|#.*eval|def eval|//.*eval|"
                    r"\beval\s*\(\s*['\"][^'\"]*['\"]\s*\))")],
     "impact": "execução de código arbitrário se a entrada não for estritamente controlada",
     "recommendation": "eliminar avaliação dinâmica; usar parser/whitelist explícita",
     "confidence": 0.45},
    {"id": "SEC004", "category": "execucao", "severity": "alta",
     "title": "Chamada de processo com shell habilitado",
     "patterns": [_c(r"subprocess\.(?:run|call|Popen|check_output)\s*\([^\n]*shell\s*=\s*True"),
                  _c(r"os\.(?:system|popen)\s*\(")],
     "excludes": [_c(r"(?i)(subprocess\.\w+\(\s*\[\s*['\"])")],
     "impact": "injeção de comando se qualquer parte da string vier de entrada",
     "recommendation": "usar lista de argumentos sem shell e validar cada parâmetro",
     "confidence": 0.5},
    {"id": "SEC005", "category": "deserializacao", "severity": "alta",
     "title": "Desserialização insegura",
     "patterns": [_c(r"\bpickle\.loads?\s*\("), _c(r"(?<!safe_)(?<!safe)\byaml\.load\s*\("),
                  _c(r"\bmarshal\.loads\s*\("), _c(r"\btorch\.load\s*\(")],
     "excludes": [_c(r"(?i)(SafeLoader|CSafeLoader|safe_load|#.*load)")],
     "impact": "objeto controlado pelo atacante pode executar código durante a desserialização",
     "recommendation": "usar formato de dados seguro (JSON) com validação de esquema",
     "confidence": 0.5},
    {"id": "SEC006", "category": "injection", "severity": "alta",
     "title": "Consulta SQL construída por interpolação",
     "patterns": [_c(r"(?:execute|executemany|query|raw)\s*\(\s*f['\"]"),
                  _c(r"(?:execute|executemany|query|raw)\s*\([^\n)]*(?:\+\s*(?:str\(|request|req|user|input|id|param|name)|\.format\s*\()"),
                  _c(r"(?:execute|executemany|query|raw)\s*\([^\n)]*['\"]\s*%\s*\(?\s*\w")],
     "excludes": [_c(r"(?i)(#.*execute|parameterized|placeholder)")],
     "impact": "injeção de SQL com leitura/alteração de dados conforme privilégio da conexão",
     "recommendation": "usar consulta parametrizada; nunca concatenar entrada em SQL",
     "confidence": 0.5},
    {"id": "SEC008", "category": "tls", "severity": "media",
     "title": "Verificação de certificado TLS desativada",
     "patterns": [_c(r"(?i)verify\s*=\s*False"), _c(r"rejectUnauthorized\s*:\s*false"),
                  _c(r"InsecureSkipVerify\s*:\s*true"), _c(r"ssl\._create_unverified_context"),
                  _c(r"verify_mode\s*=\s*ssl\.CERT_NONE")],
     "excludes": [],
     "impact": "possibilita interceptação de tráfego (MITM) entre o serviço e o destino",
     "recommendation": "reativar verificação e usar CA confiável",
     "confidence": 0.6},
    {"id": "SEC009", "category": "configuracao", "severity": "baixa",
     "title": "Modo de depuração habilitado",
     "patterns": [_c(r"(?i)\bdebug\s*[=:]\s*True"), _c(r"(?i)\bapp\.run\([^)]*debug\s*=\s*True"),
                  _c(r"(?i)\bDEBUG\s*=\s*True")],
     "excludes": [_c(r"(?i)(test|example)")],
     "impact": "debug expõe stack traces, console interativo e detalhes internos",
     "recommendation": "desativar em produção e controlar por variável de ambiente",
     "confidence": 0.55},
    {"id": "SEC011", "category": "xss", "severity": "media",
     "title": "Escrita de HTML sem sanitização",
     "patterns": [_c(r"dangerouslySetInnerHTML"), _c(r"\.innerHTML\s*="),
                  _c(r"document\.write\s*\(")],
     "excludes": [_c(r"(?i)(DOMPurify|sanitize|escapeHtml)")],
     "impact": "XSS no navegador de quem visualiza o conteúdo",
     "recommendation": "renderizar como texto ou sanitizar com biblioteca dedicada",
     "confidence": 0.4},
    {"id": "SEC012", "category": "autenticacao", "severity": "alta",
     "title": "Decodificação de JWT sem verificação de assinatura",
     "patterns": [_c(r"jwt\.decode\s*\([^\n]*(?:verify\s*=\s*False|verify_signature['\"]?\s*:\s*False)"),
                  _c(r"jwt\.decode\s*\([^\n]*options\s*=\s*\{[^}]*verify")],
     "excludes": [_c(r"(?i)verify\s*=\s*True")],
     "impact": "token forjado pode ser aceito como identidade válida",
     "recommendation": "verificar assinatura, algoritmo permitido e claims (exp/iss/aud)",
     "confidence": 0.6},
    {"id": "SEC014", "category": "criptografia", "severity": "media",
     "title": "Uso de primitiva criptográfica fraca",
     "patterns": [_c(r"hashlib\.(?:md5|sha1)\s*\("), _c(r"\bDES\b(?!\w)"),
                  _c(r"modes\.ECB|AES/ECB")],
     "excludes": [_c(r"(?i)(#.*|test)")],
     "impact": "hashes/colisões viáveis permitem quebra de integridade ou recuperação de senha",
     "recommendation": "usar SHA-256+/bcrypt/argon2 e modo de cifra autenticado",
     "confidence": 0.4},
    {"id": "SEC015", "category": "logica", "severity": "alta",
     "title": "Decisão de negócio controlada por entrada do cliente",
     "patterns": [_c(r"(?i)\b(?:is_admin|isadmin|role|permission|approved|discount|price|amount|total|balance|status)\b\s*[:=]\s*(?:request|req)\."),
                  _c(r"(?i)\b(?:is_admin|role|price|amount|approved)\b\s*[:=]\s*(?:data|body|payload|params)\s*[\[\.]")],
     "excludes": [_c(r"(?i)(validate|allowed|whitelist|enum|choices)")],
     "impact": "usuário pode alterar decisão que deveria ser do servidor (escalada de privilégio, fraude)",
     "recommendation": "derivar a decisão no servidor a partir de fonte confiável e ignorar o campo do cliente",
     "confidence": 0.4},
    {"id": "SEC016", "category": "path", "severity": "media",
     "title": "Caminho de arquivo derivado de entrada",
     "patterns": [_c(r"open\s*\(\s*(?:os\.path\.join\s*\(\s*[^)]*(?:request|req|args|params|input))"),
                  _c(r"(?:send_file|sendfile|readFile|File\()\s*\([^\n]*(?:request|req)\.(?:args|query|params|body)")],
     "excludes": [_c(r"(?i)(secure_filename|basename|realpath|normpath)")],
     "impact": "leitura/escrita fora do diretório previsto (path traversal)",
     "recommendation": "resolver caminho e validar contra diretório-base permitido",
     "confidence": 0.4},
    {"id": "SEC017", "category": "logica", "severity": "alta",
     "title": "Atribuição em massa com dados do cliente",
     "patterns": [_c(r"\.(?:create|update|filter|objects\.create)\s*\(\s*\*\*\s*(?:request|req)\."),
                  _c(r"\b\w+\.objects\.create\s*\(\s*\*\*")],
     "excludes": [_c(r"(?i)(serializer|schema|clean\(|whitelist)")],
     "impact": "campos não previstos (ex.: is_admin) podem ser gravados pelo cliente",
     "recommendation": "mapear campos permitidos explicitamente",
     "confidence": 0.4},
    {"id": "SEC018", "category": "ssrf", "severity": "alta",
     "title": "Requisição a URL derivada de entrada",
     "patterns": [_c(r"requests?\.(?:get|post|put)\s*\(\s*(?:request|req|f['\"][^'\"]*\{(?:url|target|host|next))"),
                  _c(r"(?:urllib|httpx)\.(?:get|post)\s*\(\s*(?:url|target|next)")],
     "excludes": [_c(r"(?i)(allowlist|whitelist|validate_url|#)")],
     "impact": "SSRF: acesso a serviços internos a partir do servidor",
     "recommendation": "validar destino contra allowlist e bloquear faixas internas",
     "confidence": 0.35},
]

_ROUTE_RE = _c(r"^\s*@(?:app|router|bp|blueprint|api)\.(?:route|get|post|put|patch|delete)\s*\("
               r"|\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\("
               r"|^\s*@(?:Get|Post|Put|Patch|Delete|Request)Mapping", re.M)
_GUARD_RE = _c(r"(?i)(login_required|jwt_required|requires?_auth|require_auth|Depends\s*\(|"
               r"Authorize|has_permission|permission_required|requireAuth|verify_token|"
               r"auth_required|get_current_user|CurrentUser|is_authenticated|authenticate)")
_GLOBAL_GUARD_RE = _c(r"(?i)(before_request|@app\.middleware|app\.use\s*\(|add_middleware|"
                      r"LoginRequiredMiddleware|AuthenticationMiddleware|"
                      r"middleware\s*=\s*\[|APPEND_SLASH.*middleware|include_router\([^)]*dependencies)")
_INPUT_RE = _c(r"(?i)request\.(?:args|form|json|values|GET|POST|params|query|body)|req\.(?:body|query|params)")
_VALIDATION_RE = _c(r"(?i)(validate|schema|pydantic|serializer|clean_data|is_valid|"
                    r"if\s+not\s+\w+|raise\s+(?:Value|HTTP)\w*Error|zod|joi|express-validator)")

_TRAVERSAL_SAFE = ("..",)


def _is_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def collect_files(root: Path) -> tuple[list[dict], list[str]]:
    """Lista arquivos analisáveis. Devolve (arquivos, motivos_de_exclusão)."""
    files: list[dict] = []
    skipped: list[str] = []
    root = Path(root)
    if root.is_file():
        files.append({"rel": root.name, "abs": str(root), "size": root.stat().st_size})
        return files, skipped
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            try:
                size = path.stat().st_size
            except OSError:
                continue
            ext = path.suffix.lower()
            if not (ext in _TEXT_EXT or name in _MANIFESTS or name.startswith(".env")
                    or name in (".gitignore", "Dockerfile")):
                skipped.append(rel)
                continue
            if size > MAX_FILE_BYTES:
                skipped.append(f"{rel} (acima do limite de {MAX_FILE_BYTES} bytes)")
                continue
            files.append({"rel": rel, "abs": str(path), "size": size})
            if len(files) >= MAX_FILES:
                skipped.append(f"limite de {MAX_FILES} arquivos atingido")
                return files, skipped
    return files, skipped


def _read(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            sample = fh.read(4096)
            if _is_binary(sample):
                return None
            fh.seek(0)
            data = fh.read(MAX_FILE_BYTES)
        return data.decode("utf-8", errors="replace")
    except OSError:
        return None


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet_of(text: str, pos: int, max_len: int = 220) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end == -1 else end
    line = text[start:end].strip()
    return line[:max_len] + ("…" if len(line) > max_len else "")


def _match_rule(rule: dict, rel: str, text: str, out: list[Finding]) -> int:
    found = 0
    seen_lines: set[int] = set()
    for pattern in rule["patterns"]:
        for m in pattern.finditer(text):
            if found >= MAX_MATCHES_PER_RULE:
                return found
            line_no = _line_of(text, m.start())
            if line_no in seen_lines:
                continue
            snippet = _snippet_of(text, m.start())
            if any(ex.search(snippet) for ex in rule.get("excludes", [])):
                continue
            seen_lines.add(line_no)
            found += 1
            out.append(Finding(
                rule=rule["id"], title=rule["title"], component=rel, line=line_no,
                snippet=snippet, method="análise estática por padrão sintático",
                category=rule["category"], severity=rule["severity"],
                state="indicio", confidence=rule["confidence"],
                impact=rule["impact"], recommendation=rule["recommendation"],
                limitations="padrão estático: alcance real e explorabilidade não verificados"))
    return found


def _analyze_routes(files: list[tuple[str, str]], out: list[Finding]) -> tuple[list[dict], list[str]]:
    """Estrutural: compara rotas do mesmo arquivo para achar inconsistência de autorização."""
    routes_report: list[dict] = []
    guards: list[str] = []
    for rel, text in files:
        global_guard = bool(_GLOBAL_GUARD_RE.search(text))
        if global_guard:
            g = _GLOBAL_GUARD_RE.search(text)
            guards.append(f"{rel}: {_snippet_of(text, g.start(), 120)}")
        matches = list(_ROUTE_RE.finditer(text))
        if not matches:
            continue
        blocks = []
        for i, m in enumerate(matches):
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else min(len(text), start + 1200)
            window = text[start:end]
            guarded = bool(_GUARD_RE.search(window))
            blocks.append({"line": _line_of(text, start), "guarded": guarded,
                           "snippet": _snippet_of(text, start)})
        guarded_count = sum(1 for b in blocks if b["guarded"])
        unguarded = [b for b in blocks if not b["guarded"]]
        routes_report.append({"component": rel, "routes": len(blocks),
                              "guarded": guarded_count, "unguarded": len(unguarded),
                              "global_guard": global_guard})
        if not unguarded:
            continue
        if guarded_count == 0:
            first = unguarded[0]
            extra = ("guarda global detectada no arquivo; cobertura e ordem de execução não "
                     "verificadas" if global_guard else
                     "nenhuma guarda global detectada no arquivo")
            out.append(Finding(
                rule="SEC010", title="Rotas sem controle de autorização explícito",
                component=rel, line=first["line"], snippet=first["snippet"],
                method="análise estrutural de decoradores de rota e guards no mesmo bloco",
                category="autorizacao", severity="media", state="hipotese",
                confidence=0.25 if global_guard else 0.35,
                impact=("sem guarda explícita, qualquer verificação depende de middleware global "
                        "ou de a rota ser pública por projeto"),
                recommendation="declarar autenticação/autorização por rota e testar acesso por objeto",
                limitations=f"{len(unguarded)} rota(s) sem guarda explícita; {extra}"))
        else:
            for b in unguarded[:5]:
                out.append(Finding(
                    rule="SEC010", title="Rota sem guarda em arquivo que protege outras rotas",
                    component=rel, line=b["line"], snippet=b["snippet"],
                    method="comparação entre rotas do mesmo arquivo (inconsistência estrutural)",
                    category="autorizacao", severity="alta", state="indicio", confidence=0.5,
                    impact=("no mesmo arquivo há rotas protegidas e rotas sem guarda: possível "
                            "omissão de controle em fluxo específico"),
                    recommendation="aplicar o mesmo controle nas rotas irmãs e revisar intenção",
                    limitations="assimetria estática; a rota pode ser pública por design"))
    return routes_report, guards


def _analyze_env(files: dict[str, str], out: list[Finding]) -> None:
    env_files = [rel for rel in files if Path(rel).name.startswith(".env")]
    if not env_files:
        return
    gitignore = files.get(".gitignore", "")
    ignored = any(line.strip().rstrip("/") in (".env", ".env*", "*.env")
                  for line in gitignore.splitlines())
    if not ignored:
        out.append(Finding(
            rule="SEC013", title="Arquivo .env presente sem regra de exclusão no .gitignore",
            component=".gitignore", line=1,
            snippet=".gitignore não exclui .env",
            method="verificação de política de versionamento entre .env e .gitignore",
            category="segredos", severity="alta", state="indicio", confidence=0.6,
            impact="variáveis de ambiente com segredos podem ser versionadas",
            recommendation="adicionar .env ao .gitignore e verificar o histórico",
            limitations="a presença no disco não prova que o arquivo foi versionado"))


def _analyze_input_validation(files: list[tuple[str, str]], out: list[Finding]) -> None:
    for rel, text in files:
        if not _INPUT_RE.search(text):
            continue
        if _VALIDATION_RE.search(text):
            continue
        m = _INPUT_RE.search(text)
        out.append(Finding(
            rule="SEC007", title="Entrada de requisição usada sem validação visível",
            component=rel, line=_line_of(text, m.start()), snippet=_snippet_of(text, m.start()),
            method="verificação de presença de entrada HTTP e ausência de rotina de validação",
            category="validacao", severity="media", state="hipotese", confidence=0.3,
            impact="dados não validados podem alcançar sinks (SQL, shell, arquivo, template)",
            recommendation="validar a entrada com esquema explícito na borda",
            limitations="ausência de validação no arquivo não prova ausência de validação no fluxo"))


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.rule, f.component, f.line)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def analyze(root: Path, corpus=None) -> dict:
    """Executa a análise estática completa do material local.

    Recebe o `Corpus` já carregado pela investigação (uma única varredura por
    sessão). Sem corpus, carrega um — nunca relê arquivos que outro analisador
    acabou de ler.
    """
    root = Path(root)
    if corpus is None:
        from .corpus import Corpus
        corpus = Corpus.load(root)
    files = [{"rel": f.rel, "abs": f.abs, "size": f.size} for f in corpus.files]
    skipped = list(corpus.skipped)
    texts: list[tuple[str, str]] = [(f.rel, f.text) for f in corpus.files]
    text_map: dict[str, str] = {f.rel: f.text for f in corpus.files}
    total = corpus.total_bytes
    read = len(texts)

    findings: list[Finding] = []
    rule_hits: dict[str, int] = {}
    for rule in _RULES:
        hits = 0
        for rel, text in texts:
            if len(findings) >= MAX_FINDINGS:
                break
            hits += _match_rule(rule, rel, text, findings)
        if hits:
            rule_hits[rule["id"]] = hits

    routes, guards = _analyze_routes(texts, findings)
    _analyze_env(text_map, findings)
    _analyze_input_validation(texts, findings)
    findings = _dedupe(findings)[:MAX_FINDINGS]

    languages: dict[str, int] = {}
    manifests: list[str] = []
    for rel, _ in texts:
        p = Path(rel)
        languages[p.suffix.lstrip(".") or p.name] = languages.get(p.suffix.lstrip(".") or p.name, 0) + 1
        if p.name in _MANIFESTS and p.name not in manifests:
            manifests.append(p.name)

    inventory = {
        "root": str(root),
        "files": len(files) + len(skipped),
        "text_files": len(texts),
        "skipped_total": len(skipped),
        "bytes": total,
        "languages": dict(sorted(languages.items(), key=lambda kv: -kv[1])),
        "manifests": manifests,
        "global_guards": guards,
        "routes": routes,
        "not_analyzed": skipped[:100],
        "analyzed_files": [rel for rel, _ in texts][:300],
    }
    return {"inventory": inventory, "findings": findings, "rule_hits": rule_hits,
            "files_read": read, "skipped": skipped}
