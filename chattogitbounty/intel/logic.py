"""Business Logic Intelligence — decisões de negócio inferidas do código local.

O motor não "adivinha" a regra de negócio: ele localiza pontos onde o código
decide dinheiro, papel de usuário, estoque ou cupom, e verifica se a decisão
depende de dado controlado pelo cliente ou de leitura seguida de escrita sem
proteção de concorrência. Cada achado é hipótese com trecho, arquivo:linha,
limite declarado e recomendação — nada aqui é explorado ou reproduzido.
"""
from __future__ import annotations

import re

from .evidence import Finding

MAX_FINDINGS = 40

_FLOW_CUES = {
    "pagamento": re.compile(r"\b(?:pagamento|payment|checkout|charge|invoice|boleto|pix)\b", re.I),
    "cupom/desconto": re.compile(r"\b(?:cupom|coupon|desconto|discount|promo)\b", re.I),
    "estoque": re.compile(r"\b(?:estoque|stock|inventory|quantidade|quantity)\b", re.I),
    "papel/permissão": re.compile(r"\b(?:papel|role|permission|admin|is_admin|owner)\b", re.I),
    "saldo/crédito": re.compile(r"\b(?:saldo|balance|credit|credito|wallet|withdraw|saque)\b", re.I),
}

_MONEY_FROM_CLIENT = re.compile(
    r"\b(?:price|preco|preço|amount|valor|total|quantity|quantidade|qty|discount|desconto)\b"
    r"\s*=\s*(?:float|int|Decimal|parseFloat|Number)?\s*\(?\s*"
    r"(?:request\.(?:args|form|json|get_json\(\)|GET|POST)|req\.(?:query|body|params))", re.I)
_ROLE_FROM_CLIENT = re.compile(
    r"\b(?:role|papel|is_admin|admin|permission|perfil)\b\s*=\s*"
    r"(?:request\.(?:args|form|json|get_json\(\)|GET|POST)|req\.(?:query|body|params))", re.I)
_READ_MODIFY_WRITE = re.compile(
    r"if\s+\w*(?:stock|estoque|balance|saldo|quantity|quantidade)\w*\s*(?:>|>=)\s*[^:\n]+:", re.I)
_WRITE_SAME = re.compile(
    r"\b(stock|estoque|balance|saldo|quantity|quantidade)\w*\s*[-+]=", re.I)
_CONCURRENCY_GUARD = re.compile(
    r"(?:lock|transaction|atomic|FOR\s+UPDATE|select_for_update|with_for_update|"
    r"compare_and_set|BEGIN\s+IMMEDIATE)", re.I)
_COUPON_USE = re.compile(r"\b(?:coupon|cupom|promo)\w*\.(?:used|usado|redeem|resgatar)\b|"
                         r"\b(?:used|usado)\s*=\s*True", re.I)
_PAYMENT_CALL = re.compile(r"\b(?:charge|pay|payment|capture|transfer)\w*\s*\(", re.I)
_IDEMPOTENCY = re.compile(r"idempotenc|idempotency_key|request_id|Idempotency-Key", re.I)


def analyze(corpus) -> dict:
    findings: list[Finding] = []
    flows: list[dict] = []
    for cf in corpus.files:
        rel, text = cf.rel, cf.text
        presentes = [nome for nome, regex in _FLOW_CUES.items() if regex.search(text)]
        if not presentes:
            continue
        flows.append({"file": rel, "flows": presentes})
        if len(findings) >= MAX_FINDINGS:
            continue
        findings.extend(_logic_risks(rel, text))
    return {
        "flows": flows,
        "findings": _dedupe(findings),
        "limits": [
            "a regra de negócio é inferida por nomes e estrutura; semântica real depende de "
            "requisitos e de camadas não presentes no material",
            "nenhum fluxo foi executado: os achados permanecem em hipótese",
        ],
    }


def _logic_risks(rel: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    for m in _MONEY_FROM_CLIENT.finditer(text):
        out.append(Finding(
            rule="LOGIC001", title="Valor financeiro ou quantidade definido pelo cliente",
            component=rel, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
            method="busca de valor monetário/quantidade atribuído a partir da requisição",
            category="logica", severity="alta", state="hipotese", confidence=0.4,
            impact="cliente pode definir preço, desconto ou quantidade sem decisão do servidor",
            recommendation="recalcular o valor no servidor a partir de preço e regra persistidos",
            limitations="pode existir validação de regra em camada não visível"))
    for m in _ROLE_FROM_CLIENT.finditer(text):
        out.append(Finding(
            rule="LOGIC002", title="Papel ou permissão definido por dado do cliente",
            component=rel, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
            method="busca de papel/permissão atribuído a partir da requisição",
            category="logica", severity="critica", state="hipotese", confidence=0.45,
            impact="elevação de privilégio se o campo chegar ao modelo sem whitelist",
            recommendation="derivar papel do cadastro do usuário autenticado, nunca do corpo",
            limitations="whitelist de serialização não visível pode refutar"))
    for m in _READ_MODIFY_WRITE.finditer(text):
        janela = text[max(0, m.start() - 250): m.end() + 500]
        if _WRITE_SAME.search(janela) and not _CONCURRENCY_GUARD.search(janela):
            out.append(Finding(
                rule="LOGIC003", title="Leitura seguida de escrita sem proteção de concorrência",
                component=rel, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
                method="busca de padrão check-then-act em estoque/saldo",
                category="logica", severity="media", state="hipotese", confidence=0.3,
                impact="duas requisições simultâneas podem consumir o mesmo saldo/estoque",
                recommendation="usar atualização atômica condicional ou transação com lock",
                limitations="concorrência não é observável estaticamente; hipótese a validar"))
    if re.search(r"\b(?:coupon|cupom|promo)\b", text, re.I) and not _COUPON_USE.search(text):
        m = re.search(r"\b(?:coupon|cupom|promo)\w*", text, re.I)
        out.append(Finding(
            rule="LOGIC004", title="Cupom/desconto aplicado sem marca de uso único",
            component=rel, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
            method="presença de cupom sem registro de resgate/uso único no mesmo arquivo",
            category="logica", severity="media", state="hipotese", confidence=0.25,
            impact="reenvio do mesmo cupom pode multiplicar o desconto",
            recommendation="registrar o resgate de forma atômica e vinculada ao pedido",
            limitations="controle de uso pode estar em outro arquivo; hipótese fraca e declarada"))
    if _PAYMENT_CALL.search(text) and not _IDEMPOTENCY.search(text):
        m = _PAYMENT_CALL.search(text)
        out.append(Finding(
            rule="LOGIC005", title="Chamada de pagamento sem chave de idempotência visível",
            component=rel, line=_line_of(text, m.start()), snippet=_snippet(text, m.start()),
            method="busca de chamada de cobrança sem referência de idempotência no arquivo",
            category="logica", severity="media", state="hipotese", confidence=0.2,
            impact="retentativa pode gerar cobrança duplicada",
            recommendation="enviar chave de idempotência por operação e deduplicar no servidor",
            limitations="idempotência pode ser garantida pelo provedor/cliente externo"))
    return out


def _snippet(text: str, pos: int) -> str:
    linha = _line_of(text, pos)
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
