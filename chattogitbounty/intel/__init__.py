"""CyberHunt Intelligence Engine — núcleo de investigação do ChatToGitBounty.

Este pacote implementa a camada que faltava no projeto original: alvo, escopo,
sessão isolada, decisão em linguagem natural, controle de execução, análise
estática real, correlação de evidências, relatórios por etapa e interrogação.

Princípio central: **nada aqui inventa resultado**. Cada afirmação produzida
pelos motores aponta para um registro concreto na sessão (arquivo, linha,
trecho, ferramenta, decisão). O que não foi executado é declarado como não
executado.

Módulos:
    targets      Target Manager
    scoping      Scope Validator
    decisions    Intelligent Decision Parser (+ AuthorizationGate)
    sessions     Session Manager (persistência isolada por sessão)
    isolation    Context Isolation Engine
    planner      Research Planner
    codeanalysis Source Code Analyzer
    deps         Dependency Analyzer
    patch        Patch Analysis Engine
    evidence     Evidence Correlation Engine
    control      Execution Controller
    reports      Report Generator / Final Report Engine
    interrogation Session Interrogation Engine
    auditlog     Audit Logger por sessão
    engine       Orquestrador da investigação
    intake       Fluxo obrigatório: alvo → autorização → escopo → revisão
"""
from __future__ import annotations

from .targets import Target, TargetError, build_target
from .scoping import ScopeSpec, parse_scope, validate_scope, scope_covers
from .decisions import AuthorizationGate, Decision, Operation, parse_decision
from .sessions import Session, SessionStore
from .isolation import ContextIsolationEngine, ContextLeak
from .planner import Stage, build_plan
from .control import Budget, Cancelled, ExecutionController, Paused, StageTimeout
from .evidence import Evidence, Finding, correlate
from .reports import final_report, stage_document, stage_terminal
from .interrogation import answer_question
from .engine import Investigation, StageResult

__all__ = [
    "Target", "TargetError", "build_target",
    "ScopeSpec", "parse_scope", "validate_scope", "scope_covers",
    "Decision", "Operation", "AuthorizationGate", "parse_decision",
    "Session", "SessionStore",
    "ContextIsolationEngine", "ContextLeak",
    "Stage", "build_plan",
    "Budget", "ExecutionController", "Cancelled", "Paused", "StageTimeout",
    "Finding", "Evidence", "correlate",
    "stage_document", "stage_terminal", "final_report",
    "answer_question",
    "Investigation", "StageResult",
]
