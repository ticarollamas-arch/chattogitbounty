"""Configuração comum dos testes: CTGB_HOME temporário e caminho de import."""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("CTGB_HOME", tempfile.mkdtemp(prefix="ctgb-tests-"))
sys.path.insert(0, str(Path(__file__).parent))
