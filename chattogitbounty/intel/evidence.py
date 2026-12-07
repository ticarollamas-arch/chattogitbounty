"""Evidence Intelligence — indícios formalizados e correlação entre componentes.

Cada achado carrega identidade própria, sessão/alvo de origem, componente,
método, trecho original e **estado de validação**. Estados possíveis:

    hipotese     — padrão observado, alcance desconhecido
    indicio      — presença confirmada no código, impacto a verificar
    reproduzido  — comportamento observado em ambiente de teste autorizado
    confirmado   — vulnerabilidade comprovada com evidência suficiente

Nesta versão o motor é **estático**: ele chega no máximo a `indicio`. Promover
para `reproduzido`/`confirmado` exige validação dinâmica em ambiente
autorizado, que não é executada aqui — e o relatório diz isso.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

STATES = ("hipotese", "indicio", "reproduzido", "confirmado")
_STATE_ORDER = {s: i for i, s in enumerate(STATES)}
SEVERITIES = ("baixa", "media", "alta", "critica")


@dataclass
class Finding:
    rule: str
    title: str
    component: str
    line: int
    snippet: str
    method: str
    category: str = ""
    severity: str = "media"
    state: str = "indicio"
    confidence: float = 0.4
    impact: str = ""
    limitations: str = ""
    recommendation: str = ""
    evidence_refs: list = field(default_factory=list)
    refuted_by: str = ""
    correlated_from: list = field(default_factory=list)
    id: str = ""
    session_id: str = ""
    target_id: str = ""

    def __post_init__(self):
        if self.state not in STATES:
            self.state = "hipotese"
        if self.severity not in SEVERITIES:
            self.severity = "media"
        self.confidence = max(0.0, min(1.0, float(self.confidence)))

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Finding":
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    def downgrade(self, reason: str, state: str = "hipotese", factor: float = 0.6) -> None:
        self.refuted_by = reason
        self.state = state
        self.confidence = round(self.confidence * factor, 3)
        self.limitations = (self.limitations + " | refutação parcial: " + reason).strip(" |")

    def promote(self, state: str, reason: str, confidence: float | None = None) -> None:
        if _STATE_ORDER.get(state, 0) >= _STATE_ORDER.get(self.state, 0):
            self.state = state
        if confidence is not None:
            self.confidence = max(self.confidence, min(1.0, confidence))
        if reason:
            self.impact = (self.impact + " | " + reason).strip(" |")


@dataclass
class Evidence:
    evidence_id: str
    label: str
    file: str
    line: int
    method: str
    snippet: str
    captured_at: str
    session_id: str = ""
    target_id: str = ""
    finding_id: str = ""
    validation_state: str = "indicio"
    limitations: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


# ---------------------------------------------------------------- correlação
_CHAIN_RULES = (
    {
        "key": "secret_reachable",
        "requires": ("SEC001", "SEC002"),
        "title": "Credencial em código com possível alcance por componente exposto",
        "impact": ("segredo versionado em componente servidor; se o repositório for acessível, "
                   "a credencial deve ser considerada comprometida"),
        "recommendation": ("rotacionar a credencial, remover do histórico e carregar por "
                           "variável de ambiente/cofre"),
        "reason": "configuração exposta combinada com componente de servidor.",
    },
    {
        "key": "authz_and_input",
        "requires": ("SEC010", "SEC007"),
        "title": "Rota exposta sem controle de autorização e com entrada não validada",
        "impact": ("combinação entre ausência de guarda de autorização e uso direto de entrada "
                   "pode permitir acesso indevido a operações de outro usuário"),
        "recommendation": ("aplicar verificação de autorização por objeto (não só autenticação) "
                           "e validar a entrada com esquema explícito antes do uso"),
        "reason": "a mesma superfície de rota concentra os dois indícios.",
    },
    {
        "key": "deserialization_boundary",
        "requires": ("SEC005",),
        "title": "Desserialização insegura em componente que também expõe rotas",
        "impact": ("desserialização de dados influenciados pelo cliente pode levar a execução "
                   "de código; o alcance depende de a rota receber o objeto"),
        "recommendation": "trocar por formato seguro e validação de tipo/esquema",
        "reason": "componente é simultaneamente superfície de rede e sink de desserialização.",
    },
)


def correlate(findings: list, inventory: dict | None = None,
              dependency_findings: list | None = None) -> list[dict]:
    """Gera cadeias de risco explicáveis a partir dos indícios existentes.

    Não cria achado novo do nada: cada cadeia aponta os IDs que a sustentam e
    por que, em conjunto, eles significam mais do que isoladamente.
    """
    chains: list[dict] = []
    rules = [f for f in findings if not f.refuted_by or f.state != "hipotese"]
    by_rule: dict[str, list] = {}
    for f in rules:
        by_rule.setdefault(f.rule, []).append(f)

    components: dict[str, set] = {}
    for f in rules:
        components.setdefault(f.component, set()).add(f.rule)

    for spec in _CHAIN_RULES:
        keys = spec["requires"]
        if not all(k in by_rule for k in keys):
            continue
        if len(keys) == 2:
            # exige o mesmo componente ou proximidade de diretório
            pairs = []
            for a in by_rule[keys[0]]:
                for b in by_rule[keys[1]]:
                    if a.component == b.component or a.component.split("/")[0] == b.component.split("/")[0]:
                        pairs.append((a, b))
            if not pairs:
                continue
            basis = [p for pair in pairs for p in pair]
        else:
            basis = list(by_rule[keys[0]])
        ids = sorted({f.id for f in basis if f.id})
        chains.append({
            "key": spec["key"],
            "title": spec["title"],
            "component": basis[0].component,
            "basis": ids,
            "impact": spec["impact"],
            "recommendation": spec["recommendation"],
            "reason": spec["reason"],
            "confidence": round(min(0.75, max(f.confidence for f in basis)), 3),
            "state": "hipotese",
            "alternative_explanation": _alternative(spec["key"], inventory or {}),
        })

    # cadeias vindas de dependências
    for f in (dependency_findings or []):
        chains.append({
            "key": "dependency_exposure",
            "title": f"Componente vulnerável declarado: {f.title}",
            "component": f.component,
            "basis": [f.id] if f.id else [],
            "impact": f.impact,
            "recommendation": f.recommendation,
            "reason": "dependência declarada em manifesto, não verificação de exploração.",
            "confidence": f.confidence,
            "state": "hipotese",
            "alternative_explanation": "uso efetivo da função vulnerável precisa ser verificado no código.",
        })
    return chains


def _alternative(key: str, inventory: dict) -> str:
    guards = inventory.get("global_guards") or []
    if key in ("authz_and_input", "deserialization_boundary") and guards:
        return ("existe controle global declarado (" + "; ".join(guards[:3]) +
                "); a ordem de execução e a cobertura precisam ser verificadas antes de "
                "qualquer conclusão")
    if key == "secret_reachable":
        return ("a credencial pode já estar revogada ou ser de ambiente de teste; "
                "confirmar validade sem usá-la contra sistemas de terceiros")
    return "hipótese alternativa não identificada automaticamente; revisão humana necessária"


def refute(findings: list, inventory: dict) -> list[dict]:
    """Tenta derrubar cada indício procurando mitigação real no material."""
    guards = [g.lower() for g in (inventory.get("global_guards") or [])]
    notes = []
    test_files_marker = ("/test", "test_", "_test.", "spec.", "/tests/", "/fixtures/")
    for f in findings:
        comp = f.component.lower()
        if any(marker in comp for marker in test_files_marker):
            f.downgrade("arquivo de teste/fixture: não representa caminho de produção", "hipotese", 0.5)
            notes.append({"finding": f.id, "action": "rebaixado", "why": "arquivo de teste"})
            continue
        if f.rule == "SEC010" and guards:
            f.downgrade("existe controle de autorização global declarado; ordem de execução "
                        "não verificada", "hipotese", 0.55)
            notes.append({"finding": f.id, "action": "rebaixado", "why": "guard global"})
            continue
        if f.rule in ("SEC001", "SEC002", "SEC003", "SEC004", "SEC005") and \
                "sample" in comp or "example" in comp:
            f.downgrade("material de exemplo/documentação", "hipotese", 0.4)
            notes.append({"finding": f.id, "action": "rebaixado", "why": "exemplo/documentação"})
    return notes


def coverage(inventory: dict, analyzed: int) -> dict:
    total = int(inventory.get("text_files") or 0)
    pulados = int(inventory.get("skipped_total") or 0)
    nao_analisados = max(0, total - analyzed, pulados)
    base = analyzed + nao_analisados
    return {"text_files": total, "analyzed": analyzed,
            "not_analyzed": nao_analisados,
            "percent": round(100.0 * analyzed / base, 1) if base else 0.0,
            "limits": ["análise estática por padrões: não há execução nem prova de alcance",
                       "arquivos binários, gerados e acima do limite de tamanho não foram lidos",
                       "ausência de indício não é prova de segurança"]}
