"""Guarda de recursos para hardware modesto (≤ 4 GB RAM, NetHunter/Termux).

- `mem_available_mb()`: leitura direta de /proc/meminfo (Linux/Termux), sem
  dependências externas (o projeto não exige psutil).
- `min_ram_mb()`: piso de RAM configurável — Config.min_ram_mb ou a variável
  de ambiente CTGB_MIN_RAM_MB.
- Slot sequencial: no máximo UMA ferramenta pesada em execução por vez; o
  runner recusa a segunda com orientação em vez de derrubar a máquina.
"""
from __future__ import annotations

import os
import threading

# Uma ferramenta pesada por vez (modo ultra-leve).
_SLOT = threading.Semaphore(1)


def mem_available_mb() -> int | None:
    """RAM disponível em MB, ou None se o sistema não expõe a informação."""
    try:
        with open("/proc/meminfo", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def min_ram_mb(default: int = 450) -> int:
    raw = os.environ.get("CTGB_MIN_RAM_MB", "")
    try:
        return max(0, int(raw)) if raw.strip() else int(default)
    except (TypeError, ValueError):
        return default


# Reserva de varredura longa em segundo plano (1 por vez, liberada em check_background).
_BG_LOCK = threading.Lock()
_BG_ACTIVE = 0


def bg_start() -> bool:
    global _BG_ACTIVE
    with _BG_LOCK:
        if _BG_ACTIVE:
            return False
        _BG_ACTIVE = 1
        return True


def bg_done() -> None:
    global _BG_ACTIVE
    with _BG_LOCK:
        _BG_ACTIVE = 0


def bg_active() -> int:
    with _BG_LOCK:
        return _BG_ACTIVE


def ram_guard(minimum: int | None = None) -> tuple[bool, str]:
    """(ok, motivo) — False quando a RAM livre está abaixo do piso configurado."""
    avail = mem_available_mb()
    if avail is None:
        return True, ""
    lim = min_ram_mb() if minimum is None else max(0, int(minimum))
    if lim and avail < lim:
        return False, (f"RAM disponível ({avail} MB) abaixo do piso ({lim} MB). "
                       "Feche processos pesados, limpe /tmp e artifacts/ antigos "
                       "ou escolha uma ferramenta mais leve; depois tente de novo.")
    return True, ""


def try_acquire_slot() -> bool:
    """Tenta reservar o slot de execução (não bloqueia). False = ocupado."""
    return _SLOT.acquire(blocking=False)


def release_slot() -> None:
    try:
        _SLOT.release()
    except ValueError:
        pass
