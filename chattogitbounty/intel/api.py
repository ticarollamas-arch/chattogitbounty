"""API Intelligence — superfície HTTP declarada e riscos específicos de API.

Lê o corpus já carregado pela investigação (uma única varredura, sem rede e sem
executar o alvo). Reconhece rotas declaradas em Flask/FastAPI, Django e Express,
monta o inventário de superfície e levanta hipóteses *específicas de API* que a
análise genérica de código não cobre: método que altera estado sem indício de
proteção CSRF, identificador do cliente usado direto em consulta (IDOR),
atribuição em massa a partir do corpo da requisição e download com caminho
controlado pelo cliente.

Não repete o que `codeanalysis` já faz (rota sem guarda continua sendo SEC005).
Cada hipótese declara método, trecho, arquivo:linha, limite e confiança.
"""
from __future__ import annotations

import re

from .evidence import Finding

MAX_ENDPOINTS = 400
MAX_FINDINGS = 60

_ROUTE_DECL = re.compile(
    r"@(?:\w+\.)?(route|get|post|put|patch|delete)\(\s*['\"]([^'\"\n]+)['\"]([^)\n]*)", re.I)
_DJANGO_DECL = re.compile(r"\b(?:path|re_path)\(\s*['\"]([^'\"\n]+)['\"]\s*,\s*([\w.]+)")
_EXPRESS_DECL = re.compile(
    r"^[ \t]*(?:app|router)\.(get|post|put|patch|delete|all)\(\s*['\"]([^'\"\n]+)['\"]"
    r"\s*([^\n;]{0,240})", re.M)
_FLASK_METHODS = re.compile(r"methods\s*=\s*\[([^\]]*)\]", re.I)
_HANDLER = re.compile(r"\n\s*(?:async\s+)?def\s+(\w+)\s*\(", re.M)
_GUARD = re.compile(
    r"(?:@login_required|@requires?_auth|@jwt_required|@permission_required|authenticated|"
    r"verify_token|authorize|current_user|request\.user|req\.user|Depends\()", re.I)
_GLOBAL_GUARD = re.compile(
    r"@\w+\.before_request|app\.use\(\s*\w*(?:auth|jwt|session)|middleware.*auth", re.I)
_CSRF = re.compile(r"(?:csrf|xsrf|same_?site|samesite)", re.I)
_CLIENT_INPUT = re.compile(
    r"(?:request\.(?:args|form|json|values|get_json|GET|POST|files)|req\.(?:query|body|params))",
    re.I)
_SENSITIVE_PARAM = re.compile(
    r"['\"](?:id|uid|user_id|account_id|order_id|invoice|tenant|file|filename|path)['\"]", re.I)
_DB_QUERY = re.compile(
    r"(?:\.execute\(|\.query\(|findOne|findById|SELECT\s|UPDATE\s|DELETE\s)", re.I)
_MASS_ASSIGN = re.compile(
    r"(?:\*\*\s*(?:request\.(?:json|form|get_json\(\))|\w+_data)|"
    r"Object\.assign\(\s*\w+\s*,\s*(?:req\.body|request\.json)|"
    r"(?:\.create|\.save|\.insert|\.update)\(\s*(?:req\.body|request\.json|request\.get_json\(\))|"
    r"setattr\(\s*\w+\s*,\s*(?:request|req)\b)", re.I)
_PATH_SINK = re.compile(
    r"(?:send_file|send_from_directory|open|readFile|download|FileResponse)\s*\(", re.I)
_STATE_CHANGING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def analyze(corpus) -> dict:
    """Inventaria a superfície HTTP e levanta hipóteses específicas de API."""
    endpoints: list[dict] = []
    findings: list[Finding] = []
    files_with_routes = 0
    for cf in corpus.files:
        rel, text = cf.rel, cf.text
        rotas = _routes_in(text)
        if not rotas:
            continue
        files_with_routes += 1
        global_guard = bool(_GLOBAL_GUARD.search(text))
        csrf_no_arquivo = bool(_CSRF.search(text))
        for rota in rotas:
            rota.update({"file": rel, "global_guard": global_guard})
            guarded = rota["guarded"] or global_guard
            rota["guarded"] = guarded
            endpoints.append(rota)
            if len(endpoints) >= MAX_ENDPOINTS:
                break
            if len(findings) >= MAX_FINDINGS:
                continue
            findings.extend(_api_risks(rel, text, rota, csrf_no_arquivo))
        if len(endpoints) >= MAX_ENDPOINTS:
            break

    inventario = [{"method": e["method"], "path": e["path"], "file": e["file"],
                   "line": e["line"], "guarded": e["guarded"],
                   "handler": e["handler"]} for e in endpoints[:MAX_ENDPOINTS]]
    return {
        "endpoints": inventario,
        "findings": _dedupe(findings),
        "files_with_routes": files_with_routes,
        "truncated": len(endpoints) >= MAX_ENDPOINTS,
        "limits": [
            "rotas são reconhecidas por declaração estática; roteamento dinâmico não aparece",
            "a presença de guarda/CSRF é textual: middleware não resolvido pode gerar falso "
            "positivo ou falso negativo",
            "nenhuma requisição foi enviada ao alvo; nada foi reproduzido",
        ],
    }


def _routes_in(text: str) -> list[dict]:
    rotas: list[dict] = []
    for m in _ROUTE_DECL.finditer(text):
        kind = m.group(1).lower()
        metodos = ["ROUTE"] if kind == "route" else [kind.upper()]
        extra = m.group(3) or ""
        if kind == "route":
            declared = _FLASK_METHODS.search(extra)
            if declared:
                metodos = [p.strip(" '\"").upper() for p in declared.group(1).split(",") if p.strip()]
        handler = _handler_after(text, m.end())
        linha = _line_of(text, m.start())
        rotas.append({"method": "/".join(metodos), "path": m.group(2), "handler": handler,
                      "line": linha, "guarded": _guarded_near(text, linha, handler),
                      "framework": "flask/fastapi"})
    for m in _EXPRESS_DECL.finditer(text):
        metodos = ["ROUTE"] if m.group(1).lower() == "all" else [m.group(1).upper()]
        rotas.append({"method": "/".join(metodos), "path": m.group(2),
                      "handler": _handler_name_express(m.group(3) or ""),
                      "line": _line_of(text, m.start()),
                      "guarded": bool(_GUARD.search(m.group(3) or "")) or _guarded_near(
                          text, _line_of(text, m.start()), ""),
                      "framework": "express"})
    for m in _DJANGO_DECL.finditer(text):
        rotas.append({"method": "ROUTE", "path": m.group(1), "handler": m.group(2).split(".")[-1],
                      "line": _line_of(text, m.start()),
                      "guarded": _guarded_near(text, _line_of(text, m.start()), ""),
                      "framework": "django"})
    return rotas


def _handler_after(text: str, pos: int) -> str:
    m = _HANDLER.search(text, pos)
    if not m or m.start() - pos > 600:
        return ""
    return m.group(1)


def _handler_name_express(args: str) -> str:
    nomes = re.findall(r"\b([A-Za-z_]\w*)\s*(?:,|\))", args)
    return nomes[-1] if nomes else ""


def _guarded_near(text: str, line_no: int, handler: str) -> bool:
    """Olha apenas a cadeia de decoradores da rota e o corpo do próprio handler."""
    linhas = text.splitlines()
    decoradores: list[str] = []
    i = line_no                          # linha seguinte à declaração (0-based)
    while i < len(linhas):
        atual = linhas[i].strip()
        if not atual:
            i += 1
            continue
        if not atual.startswith("@"):
            break
        decoradores.append(atual)
        i += 1
    if any(_GUARD.search(d) for d in decoradores):
        return True
    if handler:
        corpo = _handler_body(text, handler)
        if corpo and _GUARD.search(corpo):
            return True
    return False


def _handler_body(text: str, handler: str) -> str:
    """Corpo do handler até a próxima declaração de topo (sem invadir outra rota)."""
    if not handler:
        return ""
    m = re.search(rf"(?:async\s+)?def\s+{re.escape(handler)}\s*\(", text)
    if not m:
        return ""
    resto = text[m.start():]
    fim = re.search(r"\n(?=(?:@|def |async def |class |app\.|router\.))", resto[1:])
    corpo = resto[: fim.start() + 1] if fim else resto[:1500]
    return corpo[:1800]


def _api_risks(rel: str, text: str, rota: dict, csrf_no_arquivo: bool) -> list[Finding]:
    out: list[Finding] = []
    metodo = rota["method"]
    linha = rota["line"]
    snippet = _snippet(text, linha)
    if any(m in metodo.split("/") for m in _STATE_CHANGING_METHODS) and not csrf_no_arquivo:
        out.append(Finding(
            rule="API001", title="Rota que altera estado sem indício de proteção CSRF",
            component=f"{rel}:{linha}", line=linha, snippet=snippet,
            method="inventário de rotas + busca textual de CSRF/same-site no arquivo",
            category="api", severity="media", state="hipotese", confidence=0.3,
            impact="requisição forjada por outro site pode executar a ação autenticada",
            recommendation="exigir token CSRF ou usar cookie SameSite estrito na rota",
            limitations="frameworks podem aplicar CSRF globalmente; ausência textual não prova falta"))
    bloco = _handler_body(text, rota["handler"]) if rota["handler"] else ""
    if not bloco:
        bloco = _bloco_apos_linha(text, linha, 12)
    if _CLIENT_INPUT.search(bloco) and _SENSITIVE_PARAM.search(bloco) and _DB_QUERY.search(bloco):
        out.append(Finding(
            rule="API002", title="Identificador controlado pelo cliente usado em consulta ao banco",
            component=f"{rel}:{linha}", line=linha,
            snippet=_snippet_relevante(bloco, _CLIENT_INPUT) or _snippet_de_bloco(bloco),
            method="correlação entre parâmetro de requisição, consulta e rota",
            category="api", severity="alta", state="hipotese", confidence=0.4,
            impact="troca de identificador pode expor dados de outro usuário (IDOR)",
            recommendation="autorizar o objeto no servidor e filtrar a consulta pelo dono do recurso",
            limitations="consulta parametrizada com verificação em camada não visível pode refutar"))
    if _MASS_ASSIGN.search(bloco):
        out.append(Finding(
            rule="API003", title="Corpo da requisição aplicado diretamente ao modelo",
            component=f"{rel}:{linha}", line=linha,
            snippet=_snippet_relevante(bloco, _MASS_ASSIGN) or _snippet_de_bloco(bloco),
            method="busca de atribuição em massa a partir do corpo da requisição",
            category="api", severity="alta", state="hipotese", confidence=0.45,
            impact="campos privilegiados (papel, dono, preço) podem ser definidos pelo cliente",
            recommendation="usar lista explícita de campos permitidos por operação",
            limitations="serializador com whitelist invisível no arquivo pode refutar"))
    if _PATH_SINK.search(bloco) and _CLIENT_INPUT.search(bloco) and _SENSITIVE_PARAM.search(bloco):
        out.append(Finding(
            rule="API004", title="Caminho de arquivo vindo do cliente alcança leitura/entrega",
            component=f"{rel}:{linha}", line=linha,
            snippet=_snippet_relevante(bloco, _PATH_SINK) or _snippet_de_bloco(bloco),
            method="correlação entre parâmetro de caminho e sink de arquivo",
            category="api", severity="alta", state="hipotese", confidence=0.35,
            impact="leitura de arquivos fora do diretório previsto (path traversal)",
            recommendation="resolver o caminho, restringir à raiz permitida e negar '..'",
            limitations="sanitização em função auxiliar não visível pode refutar"))
    return out


def _bloco_apos_linha(text: str, linha: int, n: int) -> str:
    """Trecho após a declaração, interrompido na próxima rota/handler."""
    linhas = text.splitlines()
    trecho = linhas[linha - 1: linha - 1 + n]
    corte: list[str] = []
    for i, linha_texto in enumerate(trecho):
        if i and re.match(r"\s*(?:@|app\.|router\.|path\(|def |async def |class )",
                          linha_texto):
            break
        corte.append(linha_texto)
    return "\n".join(corte)


def _snippet_relevante(bloco: str, padrao) -> str:
    """Primeira linha do bloco que casa com o padrão que motivou a hipótese."""
    for linha in bloco.splitlines():
        if padrao.search(linha):
            return linha.strip()[:240]
    return ""


def _snippet_de_bloco(bloco: str) -> str:
    for linha in bloco.splitlines():
        if linha.strip():
            return linha.strip()[:240]
    return ""


def _snippet(text: str, linha: int) -> str:
    linhas = text.splitlines()
    if 0 < linha <= len(linhas):
        return linhas[linha - 1].strip()[:240]
    return ""


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _dedupe(findings: list[Finding]) -> list[Finding]:
    vistos, out = set(), []
    for f in findings:
        chave = (f.rule, f.component, f.line)
        if chave in vistos:
            continue
        vistos.add(chave)
        out.append(f)
    return out
