"""Regressões RC1, sem chaves reais nem acesso a serviços externos."""
import io
import json
import os
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest
import requests
from rich.console import Console
from chattogitbounty import config, providers, agent as agentmod
from chattogitbounty.scope import Scope


def test_numbered_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(config, 'CONFIG_FILE', tmp_path / 'config.json')
    monkeypatch.setattr(config, 'APP_DIR', tmp_path)
    config.CONFIG_FILE.write_text(json.dumps({'active_provider':'nvidia#1','providers':{
        'groq#1':{'api_key':'fake-groq'},'groq#2':{'api_key':'fake-second'},
        'gemini#1':{'api_key':'fake-gemini','enabled':False},
        'nvidia#1':{'api_key':'fake-nvidia'},'unknown#1':{'api_key':'fake-other'}}}))
    c = config.Config.load()
    assert set(c.configured_providers()) == {'groq#1','groq#2','nvidia#1'}
    r = c.build_router()
    assert r.active.account_id == 'nvidia#1' and r.active.name == 'nvidia'
    c.save()
    assert json.loads(config.CONFIG_FILE.read_text())['providers']['unknown#1']['api_key'] == 'fake-other'
    assert config.CONFIG_FILE.stat().st_mode & 0o777 == 0o600
    c.free_only = True
    assert c.configured_providers() == []


def test_config_corrupt_preserved(tmp_path, monkeypatch):
    p = tmp_path/'config.json'; p.write_text('{broken')
    monkeypatch.setattr(config, 'CONFIG_FILE', p)
    with pytest.raises(ValueError): config.Config.load()
    assert p.read_text() == '{broken'


def test_session_after_api_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(agentmod, 'SESSIONS_DIR', tmp_path)
    c = config.Config(providers={'groq':{'api_key':'test-secret-key'}})
    a = agentmod.Agent(c, Console(file=io.StringIO()), tmp_path)
    def fail(): raise providers.AuthError('HTTP 401')
    monkeypatch.setattr(a, '_call_llm', fail)
    a.run('diagnóstico test-secret-key')
    p = tmp_path / (a.session_id+'.json')
    assert p.exists() and p.stat().st_mode & 0o777 == 0o600
    d = json.loads(p.read_text())
    assert d['state'] == 'aguardando API' and d['provider'] == 'groq'
    assert 'test-secret-key' not in p.read_text()
    assert 'test-secret-key' not in json.dumps(a._payload_messages())
    assert not a.load_session('../config')
    assert a.load_session(a.session_id)


def test_scope_reload(tmp_path):
    s = Scope(tmp_path); s.path = tmp_path/'scope.json'
    s.data['in_scope'] = ['api.example.com']; s.save()
    assert s.check('api.example.com')[0]
    s.path.write_text(json.dumps({'in_scope':['api.example.com'],'out_of_scope':['api.example.com']}))
    assert not s.check('api.example.com')[0]
    s.path.unlink()
    assert not s.check('api.example.com')[0]


@pytest.mark.parametrize('status,error', [(400,providers.RequestRejected),(401,providers.AuthError),
    (403,providers.AuthError),(404,providers.RequestRejected),(408,providers.LLMError),
    (413,providers.ContextTooLarge),(422,providers.RequestRejected),(429,providers.LLMError),
    (500,providers.LLMError),(503,providers.LLMError)])
def test_http_errors(status,error):
    p = providers.Provider('groq','fake',max_retries=0)
    r = requests.Response(); r.status_code=status; r._content=b'{"error":{"message":"fake-secret"}}'; r._content_consumed=True
    p.session.request = Mock(return_value=r)
    with pytest.raises(error) as e: p._retry('GET','https://example.invalid',headers={})
    assert 'fake-secret' not in str(e.value)
    assert p.session.request.call_count == 1


def test_timeout():
    p = providers.Provider('groq','fake',max_retries=0)
    p.session.request = Mock(side_effect=requests.Timeout('secret-url'))
    with pytest.raises(providers.LLMError) as e: p._retry('GET','https://example.invalid',headers={})
    assert 'secret-url' not in str(e.value)


def test_signature_roundtrip():
    part = {'functionCall':{'name':'local_inventory','args':{}},'thoughtSignature':'opaque-fixture'}
    m = [{'role':'assistant','content':'','tool_calls':[{'id':'x','type':'function',
        'function':{'name':'local_inventory','arguments':'{}'},'gemini_part':part}]}]
    _, history, _ = providers.to_gemini(m,None)
    assert history[0]['parts'][0] == part


def test_confirmation(tmp_path, monkeypatch):
    a=agentmod.Agent(config.Config(mode='auto'),Console(file=io.StringIO()),tmp_path)
    monkeypatch.setattr('builtins.input',lambda _: '')
    assert not a._confirm('x','y')
    monkeypatch.setattr('builtins.input',lambda _: 'sim')
    assert a._confirm('x','y')


def test_rollback_links(tmp_path):
    root=tmp_path/'home'; root.mkdir()
    for version in ('old','new'):
        binpath=root/version/'bin'; binpath.mkdir(parents=True)
        f=binpath/'ctgb'; f.write_text('#!/bin/sh\necho fixture\n'); f.chmod(0o700)
    (root/'current').symlink_to(root/'new'); (root/'previous').symlink_to(root/'old')
    env={**os.environ,'CTGB_HOME':str(root),'CTGB_BIN':str(tmp_path/'bin')}
    subprocess.run(['bash','install.sh','--rollback'],env=env,check=True,capture_output=True)
    assert (root/'current').resolve()==root/'old' and (root/'previous').resolve()==root/'new'
