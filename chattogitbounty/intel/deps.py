"""Dependency Analyzer — inventário real de dependências e sinais de risco.

Limite declarado: a tabela de avisos é **local e embutida**. Não há consulta a
OSV/GitHub Advisory nesta execução; por isso cada indício sai como `hipotese`,
nunca como vulnerabilidade confirmada. Versões não interpretáveis não são
adivinhadas.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .evidence import Finding

ADVISORY_SOURCE = ("tabela local embutida do ChatToGitBounty; não substitui consulta a "
                   "OSV/GitHub Advisory/NVD nem confirma exploração")

# (pacote, versão corrigida, severidade, cve, descrição, recomendação)
_KNOWN = {
    "pyyaml": ("5.4", "critica", "CVE-2020-14343",
               "yaml.load com Loader completo permite construção de objetos arbitrários",
               "atualizar PyYAML e usar safe_load"),
    "requests": ("2.31.0", "media", "CVE-2023-32681",
                 "vazamento de cabeçalho Proxy-Authorization em redirecionamento",
                 "atualizar requests"),
    "urllib3": ("1.26.18", "media", "CVE-2023-45803",
                "corpo de requisição não é removido em redirecionamento 303, podendo vazar dados",
                "atualizar urllib3"),
    "flask": ("2.2.5", "alta", "CVE-2023-30861",
              "cookie de sessão pode ser enviado a domínio incorreto em cenário de proxy",
              "atualizar Flask e revisar configuração de sessão"),
    "django": ("4.2.14", "media", "CVE-2024-38875",
               "negação de serviço por processamento de entrada em campos específicos",
               "atualizar Django para versão suportada"),
    "jinja2": ("3.1.3", "media", "CVE-2024-22195",
               "escape incompleto de atributos em templates (XSS)",
               "atualizar Jinja2"),
    "cryptography": ("41.0.6", "media", "CVE-2023-49083",
                     "falha em carregamento de certificados PKCS7 pode causar crash",
                     "atualizar cryptography"),
    "pillow": ("10.0.1", "media", "CVE-2023-44271",
               "negação de serviço com imagem especialmente construída",
               "atualizar Pillow"),
    "lodash": ("4.17.21", "alta", "CVE-2021-23337",
               "injeção de comando via template do lodash",
               "atualizar lodash"),
    "axios": ("1.6.0", "media", "CVE-2023-45857",
              "vazamento de token CSRF em requisições cross-origin",
              "atualizar axios"),
    "express": ("4.19.2", "media", "CVE-2024-29041",
                "redirecionamento aberto em req.location",
                "atualizar express"),
    "numpy": ("1.22.0", "baixa", "CVE-2021-41496",
              "estouro de buffer em conversão de entrada",
              "atualizar numpy"),
    "tornado": ("6.3.3", "media", "CVE-2023-28370",
                "redirecionamento aberto via StaticFileHandler",
                "atualizar tornado"),
}

_VERSION_OP = re.compile(r"^(?:==|===|~=|>=|<=|>|<|!)?\s*([0-9][0-9A-Za-z.\-+]*)")


def _parse_version(raw: str) -> tuple[int, ...] | None:
    m = _VERSION_OP.match((raw or "").strip())
    if not m:
        return None
    parts = re.split(r"[.\-+]", m.group(1))
    nums = []
    for p in parts:
        if not p.isdigit():
            break
        nums.append(int(p))
    return tuple(nums) if nums else None


def _lower(version: str, floor: str) -> bool | None:
    a, b = _parse_version(version), _parse_version(floor)
    if a is None or b is None:
        return None
    n = max(len(a), len(b))
    a = a + (0,) * (n - len(a))
    b = b + (0,) * (n - len(b))
    return a < b


def _parse_requirements(text: str) -> list[tuple[str, str, int]]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        raw = line.split("#", 1)[0].strip()
        if not raw or raw.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(\[[^\]]*\])?\s*([=<>!~].*)?$", raw)
        if not m:
            continue
        out.append((m.group(1).lower(), (m.group(3) or "").strip(), i))
    return out


def _parse_pyproject(text: str) -> list[tuple[str, str, int]]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.match(r'^\s*["\']([A-Za-z0-9_.\-]+)\s*([=<>!~][^"\']*)?["\']\s*,?\s*$', line)
        if m:
            out.append((m.group(1).lower(), (m.group(2) or "").strip(), i))
            continue
        m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*=\s*[\"']([^\"']+)[\"']", line)
        if m and not line.strip().startswith("#"):
            out.append((m.group(1).lower(), m.group(2), i))
    return out


def _parse_package_json(text: str) -> list[tuple[str, str, int]]:
    out = []
    try:
        data = json.loads(text)
    except ValueError:
        return out
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        for name, ver in (data.get(section) or {}).items() if isinstance(data.get(section), dict) else []:
            out.append((str(name).lower(), str(ver), 0))
    return out


def _parse_generic(text: str, prefix: str) -> list[tuple[str, str, int]]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = re.search(prefix, line)
        if m:
            out.append((m.group(1).lower(), m.group(2), i))
    return out


def parse_manifests(root: Path) -> dict:
    root = Path(root)
    deps: list[dict] = []
    manifests: list[str] = []
    unparsed: list[str] = []
    parsers = {
        "requirements.txt": ("pip", _parse_requirements),
        "requirements-dev.txt": ("pip", _parse_requirements),
        "pyproject.toml": ("python", _parse_pyproject),
        "Pipfile": ("pipenv", lambda t: _parse_generic(t, r'^\s*([A-Za-z0-9_.\-]+)\s*=\s*"([^"]*)"')),
        "package.json": ("npm", _parse_package_json),
        "go.mod": ("go", lambda t: _parse_generic(t, r"^\s*(?:require\s+)?([A-Za-z0-9_.\-/]+)\s+v([0-9][^\s]*)")),
        "Gemfile": ("bundler", lambda t: _parse_generic(t, r"""gem\s+['"]([^'"]+)['"]\s*,?\s*['"]?([^'"\n]*)""")),
        "composer.json": ("composer", _parse_package_json),
        "Cargo.toml": ("cargo", lambda t: _parse_generic(t, r'^\s*([A-Za-z0-9_\-]+)\s*=\s*"([^"]*)"')),
        "pom.xml": ("maven", lambda t: _parse_generic(t, r"<artifactId>([^<]+)</artifactId>\s*<version>([^<]+)</version>")),
    }
    if root.is_file():
        candidates = [root] if root.name in parsers else []
    else:
        candidates = [root / name for name in parsers if (root / name).is_file()]
    for path in candidates:
        kind, parser = parsers[path.name]
        try:
            text = path.read_text("utf-8", errors="replace")[:500_000]
        except OSError:
            unparsed.append(path.name)
            continue
        try:
            items = parser(text)
        except Exception:  # noqa: BLE001 — manifesto estranho não derruba a análise
            unparsed.append(path.name)
            continue
        manifests.append(path.name)
        for name, version, line in items:
            if not name or len(name) > 120:
                continue
            deps.append({"package": name, "version": version, "manifest": path.name,
                         "line": line, "ecosystem": kind})
    return {"dependencies": deps, "manifests": manifests, "unparsed": unparsed}


def analyze(root: Path) -> dict:
    parsed = parse_manifests(Path(root))
    findings: list[Finding] = []
    for dep in parsed["dependencies"]:
        name = dep["package"].split("/")[-1].lower()
        base = re.split(r"[\[<>=!~\s]", dep["package"])[0].lower()
        key = next((k for k in _KNOWN if base == k or name == k), None)
        if key:
            floor, severity, cve, desc, rec = _KNOWN[key]
            older = _lower(dep["version"], floor) if dep["version"] else None
            if older is None and dep["version"]:
                continue        # versão não interpretável: não adivinhar
            if older:
                findings.append(Finding(
                    rule="DEP001", title=f"{key} {dep['version']} abaixo da versão corrigida {floor} ({cve})",
                    component=dep["manifest"], line=dep["line"],
                    snippet=f"{dep['package']} {dep['version']}",
                    method="comparação entre versão declarada e versão corrigida da tabela local",
                    category="dependencia", severity=severity, state="hipotese", confidence=0.55,
                    impact=desc,
                    recommendation=f"{rec}; alternativa: avaliar substituição do componente",
                    limitations=("versão declarada, não a resolvida em produção; uso efetivo da "
                                 "função vulnerável não verificado; aviso da tabela local")))
            elif dep["version"] == "":
                findings.append(Finding(
                    rule="DEP002", title=f"Dependência sem versão fixada: {key}",
                    component=dep["manifest"], line=dep["line"], snippet=dep["package"],
                    method="verificação de fixação de versão no manifesto",
                    category="dependencia", severity="baixa", state="indicio", confidence=0.4,
                    impact="builds não reprodutíveis e entrada silenciosa de versão vulnerável",
                    recommendation="fixar versão e usar lockfile",
                    limitations="não é vulnerabilidade por si só; é risco de cadeia de suprimentos"))
    return {**parsed, "findings": findings, "advisory_source": ADVISORY_SOURCE,
            "known_table_size": len(_KNOWN)}
