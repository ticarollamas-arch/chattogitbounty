"""Research Planner — plano finito derivado do alvo e do material disponível.

O plano não é decorativo: cada etapa declara qual motor a executa e qual
material ela exige. Se o material não existe (domínio sem código, repositório
sem histórico git), a etapa é registrada como **não aplicável** em vez de ser
executada de mentira. Nenhuma etapa é criada para "prolongar" a investigação.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .targets import KIND_DOMAIN, KIND_REPO, Target


@dataclass
class Stage:
    index: int
    key: str
    cycle: int
    title: str
    objective: str
    method: str
    handler: str
    applicable: bool = True
    reason: str = ""
    requires: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


CYCLE_TITLES = {
    1: "Ciclo 1 — Reconhecimento e descoberta",
    2: "Ciclo 2 — Inteligência e análise estrutural",
    3: "Ciclo 3 — Investigação de vulnerabilidades",
    4: "Ciclo 4 — Validação e reprodução controlada",
    5: "Ciclo 5 — Correlação e inteligência",
    6: "Ciclo 6 — Correção e relatório final",
}


def build_plan(target: Target, scope, inventory: dict | None = None) -> list[Stage]:
    meta = target.meta or {}
    material = target.has_local_material
    manifests = list(meta.get("manifests") or [])
    has_git = bool(meta.get("git_head"))
    if inventory:
        material = bool(inventory.get("files")) or material
        manifests = inventory.get("manifests") or manifests
        has_git = has_git or bool(inventory.get("git_head"))

    if target.kind == KIND_DOMAIN:
        razao_sem_material = ("alvo de rede: esta versão do motor faz análise estática/local; "
                              "reconhecimento ativo continua sujeito às ferramentas e ao escopo")
    elif target.kind == KIND_REPO:
        razao_sem_material = "repositório declarado sem clone local; material-fonte não disponível"
    else:
        razao_sem_material = "nenhum arquivo analisável encontrado no material fornecido"

    stages: list[Stage] = [
        Stage(1, "inventory", 1, "Reconhecimento e descoberta",
              "Inventariar o material do alvo e delimitar o que está disponível.",
              "observação local de arquivos, linguagens, manifestos e metadados git; "
              "nenhuma requisição de rede",
              "inventory", applicable=True, requires=[]),
        Stage(2, "architecture", 2, "Inteligência e análise estrutural",
              "Mapear pontos de entrada, autenticação, autorização e configuração.",
              "leitura guiada de rotas, middlewares, decoradores de autenticação e "
              "arquivos de configuração",
              "architecture", applicable=material,
              reason="" if material else razao_sem_material,
              requires=["inventory"]),
        Stage(3, "static_rules", 3, "Investigação de vulnerabilidades",
              "Aplicar regras estáticas de segurança sobre o código disponível.",
              "regras sintáticas com arquivo:linha (segredos, sinks perigosos, TLS, CORS, "
              "deserialização, SQL dinâmico, XSS, JWT)",
              "rules", applicable=material,
              reason="" if material else razao_sem_material,
              requires=["inventory"]),
        Stage(4, "dependencies", 3, "Análise de dependências",
              "Inventariar dependências declaradas e sinais de risco de cadeia de suprimentos.",
              "leitura de manifestos (requirements/pyproject/package.json/go.mod/Gemfile/pom) "
              "com tabela local de avisos conhecidos",
              "dependencies", applicable=material and bool(manifests),
              reason="" if (material and manifests) else "nenhum manifesto de dependências encontrado",
              requires=["inventory"]),
        Stage(5, "patch_review", 3, "Análise de patches e histórico",
              "Comparar alterações recentes e procurar correções incompletas ou regressões.",
              "git log/diff limitado ao material local; foco em autenticação, validação e "
              "sanitização",
              "patch", applicable=material and has_git,
              reason="" if (material and has_git) else "sem repositório git com histórico disponível",
              requires=["inventory"]),
        Stage(6, "refutation", 4, "Validação e refutação",
              "Tentar refutar cada indício verificando controles existentes.",
              "busca de mitigação global (middleware, dependência de autenticação, "
              "configuração) e rebaixamento de confiança",
              "refutation", applicable=material,
              reason="" if material else razao_sem_material,
              requires=["static_rules"]),
        Stage(7, "correlation", 5, "Correlação e inteligência",
              "Relacionar indícios de componentes diferentes e explicar o risco conjunto.",
              "regras de correlação sobre achados + inventário + dependências, com "
              "explicações alternativas",
              "correlation", applicable=material,
              reason="" if material else razao_sem_material,
              requires=["static_rules"]),
        Stage(8, "final_report", 6, "Correção e relatório final",
              "Consolidar resultados, limitações, cobertura e recomendações.",
              "geração de relatório final com vínculo de evidência e plano de validação",
              "final", applicable=True, requires=[]),
    ]
    return stages


def plan_summary(stages: list[Stage]) -> list[str]:
    linhas = []
    for st in stages:
        marca = "●" if st.applicable else "○"
        extra = "" if st.applicable else f" — não aplicável: {st.reason}"
        linhas.append(f"{marca} {st.index:02d}. {CYCLE_TITLES[st.cycle]} · {st.title}{extra}")
    return linhas
