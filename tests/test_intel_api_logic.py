"""Inteligência de API e de lógica de negócio — Fase D.

Os testes usam material local sintético e verificam o que o analisador encontrou
(rota, linha, trecho, hipótese), não a mera existência de funções.
"""
from __future__ import annotations

from chattogitbounty.intel import api, logic
from chattogitbounty.intel.contracts import STATES
from chattogitbounty.intel.corpus import Corpus
from chattogitbounty.intel.engine import Investigation
from chattogitbounty.intel.sessions import SessionStore

from intel_helpers import make_alpha, new_session, write_tree

API_FILES = {
    "web.py": (
        "from flask import Flask, request, jsonify, send_file\n"
        "from flask_login import login_required\n"
        "import sqlite3\n\n"
        "app = Flask(__name__)\n\n"
        "@app.route('/admin')\n"
        "@login_required\n"
        "def admin():\n"
        "    return jsonify({'ok': True})\n\n"
        "@app.get('/report')\n"
        "def report():\n"
        "    rid = request.args.get('id')\n"
        "    db = sqlite3.connect('app.db')\n"
        "    return jsonify(db.execute('SELECT * FROM r WHERE id=%s' % rid).fetchall())\n\n"
        "@app.post('/upload')\n"
        "def upload():\n"
        "    nome = request.form.get('file')\n"
        "    return send_file(nome)\n"
    ),
}

LOGIC_FILES = {
    "loja.py": (
        "from flask import request\n\n"
        "def total_do_pedido():\n"
        "    price = float(request.args.get('price'))\n"
        "    role = request.json.get('role')\n"
        "    coupon = request.args.get('coupon')\n"
        "    if stock > 0:\n"
        "        stock -= 1\n"
        "    return price\n\n"
        "def cobrar():\n"
        "    charge(valor)\n"
    ),
}


def _corpus(tmp_path, files, nome="app"):
    raiz = tmp_path / nome
    write_tree(raiz, files)
    return Corpus.load(raiz)


def test_inventario_de_rotas_com_guarda(tmp_path):
    dados = api.analyze(_corpus(tmp_path, API_FILES))
    rotas = {e["path"]: e for e in dados["endpoints"]}
    assert set(rotas) == {"/admin", "/report", "/upload"}
    assert rotas["/admin"]["guarded"] is True
    assert rotas["/report"]["guarded"] is False
    assert rotas["/report"]["handler"] == "report"
    assert rotas["/admin"]["file"] == "web.py" and rotas["/admin"]["line"] == 7
    assert dados["files_with_routes"] == 1


def test_idor_identificador_do_cliente_em_consulta(tmp_path):
    dados = api.analyze(_corpus(tmp_path, API_FILES))
    idor = [f for f in dados["findings"] if f.rule == "API002"]
    assert len(idor) == 1
    achado = idor[0]
    assert achado.component == "web.py:12"
    assert "request.args.get('id')" in achado.snippet
    assert achado.state in STATES and achado.state == "hipotese"
    assert achado.limitations, "hipótese sem limite declarado é apresentada como certeza"


def test_download_com_caminho_controlado_pelo_cliente(tmp_path):
    dados = api.analyze(_corpus(tmp_path, API_FILES))
    trav = [f for f in dados["findings"] if f.rule == "API004"]
    assert len(trav) == 1 and "send_file" in trav[0].snippet


def test_rota_post_sem_csrf_e_atribuicao_em_massa(tmp_path):
    files = {"svc.js": (
        "const express = require('express');\n"
        "const app = express();\n"
        "app.post('/users', (req, res) => {\n"
        "  return User.create(req.body);\n"
        "});\n"
        "app.get('/users/:id', (req, res) => {\n"
        "  return db.query('SELECT * FROM u WHERE id=' + req.query.id);\n"
        "});\n"
    )}
    dados = api.analyze(_corpus(tmp_path, files, "js"))
    regras = {f.rule for f in dados["findings"]}
    assert "API001" in regras and "API003" in regras
    assert {e["method"] for e in dados["endpoints"]} == {"POST", "GET"}


def test_arquivo_sem_api_nao_inventa_rota(tmp_path):
    dados = api.analyze(_corpus(tmp_path, {"lib.py": "def soma(a, b):\n    return a + b\n"}, "puro"))
    assert dados["endpoints"] == [] and dados["findings"] == []
    assert dados["files_with_routes"] == 0


def test_logica_de_negocio_identifica_decisoes(tmp_path):
    dados = logic.analyze(_corpus(tmp_path, LOGIC_FILES))
    regras = {(f.rule, f.line) for f in dados["findings"]}
    assert ("LOGIC001", 4) in regras      # preço vindo do cliente
    assert ("LOGIC002", 5) in regras      # papel vindo do cliente
    assert ("LOGIC003", 7) in regras      # estoque: leitura seguida de escrita
    assert ("LOGIC004", 6) in regras      # cupom sem marca de uso
    assert ("LOGIC005", 12) in regras     # cobrança sem idempotência
    assert dados["flows"] == [{"file": "loja.py",
                              "flows": ["pagamento", "cupom/desconto", "estoque",
                                        "papel/permissão"]}]
    assert all(f.state == "hipotese" for f in dados["findings"])


def test_logica_nao_alerta_quando_ha_protecao(tmp_path):
    files = {"seguro.py": (
        "def executar():\n"
        "    price = buscar_preco_no_banco()\n"
        "    with transaction.atomic():\n"
        "        if stock > 0:\n"
        "            stock -= 1\n"
        "    return price\n"
    )}
    dados = logic.analyze(_corpus(tmp_path, files, "seguro"))
    regras = {f.rule for f in dados["findings"]}
    assert "LOGIC001" not in regras and "LOGIC003" not in regras


def test_engine_registra_superficie_e_fluxos_na_sessao(tmp_path):
    store = SessionStore(tmp_path / "inv")
    sess = new_session(store, make_alpha(tmp_path), "alpha")
    Investigation(sess).run()
    assert sess.data["api_surface"]["count"] >= 1
    assert sess.data["business_logic"]["count"] >= 1
    regras = {f["rule"] for f in sess.findings}
    assert regras & {"API001", "API002", "API003", "API004", "LOGIC001", "LOGIC004"}
    ids = {f["id"] for f in sess.findings}
    for ev in sess.evidence:
        if ev["finding_id"]:
            assert ev["finding_id"] in ids
    estagio = sess.stage("static_rules")
    assert any("rota(s) inventariada(s)" in linha for linha in estagio["did"])
