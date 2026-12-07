"""Patch Analysis Engine — histórico git como fonte de inteligência temporal.

Perguntas que este módulo responde com evidência real:
  * quais arquivos sensíveis mudaram recentemente?
  * alguma verificação de segurança foi **removida**?
  * a correção foi aplicada em todos os pontos ou só em um?
  * entrou padrão perigoso novo (regressão)?

Sem repositório git, não há inferência: o módulo declara `no_git`.
"""
from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .evidence import Finding

SENSITIVE = re.compile(
    r"(?i)(auth|login|session|token|jwt|oauth|permission|acl|role|admin|crypto|"
    r"sanitiz|escape|validat|filter|sql|query|upload|download|shell|exec|"
    r"middleware|security|policy|\.env|secret)")

DANGEROUS = [
    ("SEC003", re.compile(r"(?<![\w.])eval\s*\("), "eval reintroduzido"),
    ("SEC004", re.compile(r"shell\s*=\s*True|os\.system\s*\("), "execução de shell"),
    ("SEC005", re.compile(r"pickle\.loads?\s*\(|yaml\.load\s*\("), "desserialização insegura"),
    ("SEC008", re.compile(r"verify\s*=\s*False"), "verificação TLS desativada"),
    ("SEC006", re.compile(r"(?:execute|query)\s*\(\s*f['\"]"), "SQL interpolado"),
]

GUARD_RE = re.compile(r"(?i)(login_required|jwt_required|requires?_auth|require_auth|"
                      r"Depends\s*\(|Authorize|has_permission|permission_required|"
                      r"verify_token|is_authenticated|sanitiz|escape|validate|allowlist)")


def _git(root: Path, *args: str, timeout: int = 25) -> tuple[int, str]:
    try:
        p = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                           text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (OSError, subprocess.SubprocessError) as exc:
        return 1, str(exc)


def analyze(root: Path, max_commits: int = 25, max_files_in_diff: int = 40) -> dict:
    root = Path(root)
    if not (root / ".git").exists() and not str(root).endswith(".git"):
        return {"status": "no_git", "commits": [], "findings": [],
                "reason": "material sem repositório git: análise temporal não aplicável"}

    rc, log = _git(root, "log", f"-{max_commits}", "--date=short",
                   "--pretty=format:%h|%ad|%s")
    if rc != 0 or not log.strip():
        return {"status": "error", "commits": [], "findings": [],
                "reason": f"git log indisponível ({log.strip()[:200]})"}

    commits = []
    for line in log.splitlines():
        parts = line.split("|", 2)
        if len(parts) == 3:
            commits.append({"hash": parts[0], "date": parts[1], "subject": parts[2][:200]})

    rc, names = _git(root, "log", f"-{max_commits}", "--name-only", "--pretty=format:")
    changed = [n for n in names.splitlines() if n.strip()]
    sensitive = sorted({n for n in changed if SENSITIVE.search(n)})[:max_files_in_diff]
    # o diff precisa cobrir todos os arquivos de código alterados: um controle pode
    # estar em arquivo de nome neutro (app/main.py) e mesmo assim ser removido.
    diff_targets = sorted({n for n in changed
                           if n.endswith((".py", ".js", ".ts", ".go", ".rb", ".php",
                                          ".java", ".yml", ".yaml", ".json", ".env", ".conf"))}
                          | set(sensitive))[:max_files_in_diff]

    findings: list[Finding] = []
    # 1) guards removidos em commits recentes
    since = f"-{max_commits}"
    rc, diff = _git(root, "log", since, "-p", "--unified=0",
                    "--pretty=format:commit %h", "--", *diff_targets) if diff_targets else (0, "")
    if rc == 0 and diff:
        current_file = ""
        current_commit = ""
        skip_new_file = False
        flagged: set[tuple[str, str, str]] = set()
        for line in diff.splitlines():
            if line.startswith("commit "):
                current_commit = line.split()[1] if len(line.split()) > 1 else ""
                current_file = ""
                skip_new_file = False
                continue
            if line.startswith("diff --git"):
                skip_new_file = False
                continue
            if line.startswith("new file mode"):
                skip_new_file = True      # criação de arquivo não é regressão
                continue
            if line.startswith("+++ b/"):
                current_file = line[6:].strip()
                continue
            if not current_file or skip_new_file:
                continue
            if line.startswith("-") and not line.startswith("---") and GUARD_RE.search(line):
                key = ("PAT001", current_commit, current_file)
                if key in flagged:
                    continue
                flagged.add(key)
                findings.append(Finding(
                    rule="PAT001", title="Verificação de segurança removida em alteração recente",
                    component=current_file, line=0, snippet=line[:220].strip(),
                    method=f"git log -p (commit {current_commit or '?'}) com foco em remoção de guards",
                    category="patch", severity="alta", state="hipotese", confidence=0.45,
                    impact=("remoção de checagem pode abrir caminho de bypass ou regressão de "
                            "controle de acesso"),
                    recommendation="revisar o commit e restaurar/justificar o controle removido",
                    limitations="linha removida pode ter sido substituída por controle equivalente"))
            elif line.startswith("+") and not line.startswith("+++"):
                for rule_id, pattern, label in DANGEROUS:
                    if pattern.search(line):
                        key = ("PAT002", current_commit, current_file + label)
                        if key in flagged:
                            break
                        flagged.add(key)
                        findings.append(Finding(
                            rule="PAT002", title=f"Alteração recente introduz padrão perigoso: {label}",
                            component=current_file, line=0, snippet=line[:220].strip(),
                            method=f"git log -p (commit {current_commit or '?'}) com foco em "
                                   "introdução de padrões inseguros",
                            category="patch", severity="alta", state="indicio", confidence=0.5,
                            impact="novo caminho potencialmente vulnerável entrou no histórico",
                            recommendation="revisar a alteração e aplicar o controle correspondente",
                            limitations="diff de commits recentes; alcance não verificado"))
                        break

    # 2) correção incompleta: guard removido num arquivo, mas padrão equivalente segue no código
    code_files = [p for p in root.rglob("*.py") if ".git" not in p.parts][:200]
    if findings and code_files:
        removed_snippets = [f.snippet for f in findings if f.rule == "PAT001"][:5]
        for snippet in removed_snippets:
            token = re.sub(r"\W+", " ", snippet).strip().split()
            if not token:
                continue
            needle = token[0]
            occurrences = []
            for path in code_files:
                try:
                    text = path.read_text("utf-8", errors="replace")
                except OSError:
                    continue
                if needle and needle in text and GUARD_RE.search(text):
                    occurrences.append(path.relative_to(root).as_posix())
            if occurrences:
                findings.append(Finding(
                    rule="PAT003", title="Correção possivelmente aplicada em apenas parte dos pontos",
                    component=occurrences[0], line=0, snippet=needle,
                    method="comparação entre remoção no histórico e ocorrências no código atual",
                    category="patch", severity="media", state="hipotese", confidence=0.35,
                    impact="se a correção é parcial, o caminho não corrigido mantém o risco",
                    recommendation="verificar se todos os pontos de execução aplicam a mesma verificação",
                    limitations="comparação textual; não prova que os pontos sejam equivalentes"))

    touched_sensitive = sorted({f.component for f in findings} | set(sensitive))
    return {"status": "ok", "commits": commits, "sensitive_files": touched_sensitive,
            "changed_files": len(set(changed)), "diff_targets": diff_targets,
            "findings": findings,
            "scope": f"últimos {len(commits)} commits; {len(diff_targets)} arquivo(s) no diff"}
