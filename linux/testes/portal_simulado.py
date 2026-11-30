# -*- coding: utf-8 -*-
"""
Portal simulado para os testes do agente Linux: responde como o app.controlpaper.com.br
(/api/config, /api/agent-login, /api/agente-servidor/*) e como o Supabase REST
(/rest/v1/..., /auth/v1/token). Guarda tudo o que recebeu em ESTADO para os testes conferirem.

Controle pelo próprio teste (HTTP): POST /__teste/estado (troca regras), GET /__teste/estado (lê).
"""
import os
import json
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SEGREDO = os.environ.get("CP_SEGREDO_TESTE", "segredo-de-teste-linux-0123456789abcdef")
ESTADO = {
    "usuarios": {"ana@empresa.com": {"senha": "Senha#Forte1", "id": "11111111-1111-1111-1111-111111111111", "papel": "editor"},
                 "gestor@empresa.com": {"senha": "Gestor#Forte1", "id": "22222222-2222-2222-2222-222222222222", "papel": "cliente"}},
    "saldo": {"11111111-1111-1111-1111-111111111111": 50, "22222222-2222-2222-2222-222222222222": 500},
    "politica": {"permite_pb": True, "permite_cor": True, "usuario_bloqueado": False, "maquina_bloqueada": False,
                 "cota_cor_limite": None},
    "print_logs": [], "bloqueios": [], "instalacoes": [], "incrementos": [], "sinais": [],
    "servidor": {"registros": [], "logs": [], "bloqueios_srv": [], "autorizacoes": [], "decisao": "liberar",
                 "usuarios": [{"id": "33333333-3333-3333-3333-333333333333", "email": "joao@empresa.com",
                               "logins": ["joao"], "reserva": 30, "saldo": 30, "permite_cor": True, "permite_pb": True}]},
    "versao_linux": None,
}
TRAVA = threading.Lock()


def _token(id_perfil):
    import base64, time
    carga = base64.urlsafe_b64encode(json.dumps({"sub": id_perfil, "exp": int(time.time()) + 3600}).encode()).decode().rstrip("=")
    return f"cabecalho.{carga}.assinatura"


class Tratador(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, codigo, corpo):
        dados = json.dumps(corpo).encode()
        self.send_response(codigo)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _corpo(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return {}

    def _perfil_do_token(self):
        aut = self.headers.get("Authorization", "")
        import base64
        try:
            carga = aut.split(".")[1]
            carga += "=" * (-len(carga) % 4)
            return json.loads(base64.urlsafe_b64decode(carga))["sub"]
        except Exception:
            return None

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/__teste/estado":
            with TRAVA:
                return self._json(200, ESTADO)
        if u.path == "/api/config":
            if self.headers.get("x-agent-secret") != SEGREDO:
                return self._json(401, {"error": "Não autorizado."})
            return self._json(200, {"SUPABASE_URL": f"http://127.0.0.1:{self.server.server_port}", "SUPABASE_ANON_KEY": "anon-teste"})
        id_perfil = self._perfil_do_token()
        if u.path.startswith("/rest/v1/") and not id_perfil:
            return self._json(401, {"message": "JWT"})
        if u.path == "/rest/v1/perfis":
            with TRAVA:
                usadas = max(500 - ESTADO["saldo"].get(id_perfil, 0), 0)   # grupo de 500 páginas
            return self._json(200, [{"print_tracker": True, "ativo": True, "qtde_impressoes": usadas,
                                     "id_empresa": "empresa-1", "id_grupo": "grupo-1"}])
        if u.path == "/rest/v1/licenca_impressao":
            return self._json(200, [{"id_licenca": "licenca-1", "chave_licenca": "CP-TESTE"}])
        if u.path == "/rest/v1/licenca_instalacoes":
            with TRAVA:
                achou = [i for i in ESTADO["instalacoes"] if f"eq.{i['id_hd']}" == q.get("id_hd")]
            return self._json(200, [{"id_instalacao": "inst-1"}] if achou else [])
        if u.path == "/rest/v1/view_agente_cotas":
            with TRAVA:
                saldo = ESTADO["saldo"].get(id_perfil, 0)
            return self._json(200, [{"bloqueado_por_cota": saldo <= 0, "limite_paginas": 500, "saldo_cota": saldo}])
        if u.path == "/rest/v1/impressoras":
            return self._json(200, [])
        if u.path == "/rest/v1/versoes_agente_linux":
            return self._json(200, [ESTADO["versao_linux"]] if ESTADO["versao_linux"] else [])
        return self._json(404, {"message": "nao existe"})

    def do_POST(self):
        u = urlparse(self.path)
        corpo = self._corpo()
        if u.path == "/__teste/estado":
            with TRAVA:
                for k, v in corpo.items():
                    if isinstance(v, dict) and isinstance(ESTADO.get(k), dict):
                        ESTADO[k].update(v)
                    else:
                        ESTADO[k] = v
            return self._json(200, {"ok": True})
        if u.path == "/api/agent-login":
            if self.headers.get("x-agent-secret") != SEGREDO:
                return self._json(401, {"error": "Não autorizado."})
            usuario = ESTADO["usuarios"].get(corpo.get("email"))
            if not usuario or usuario["senha"] != corpo.get("password"):
                return self._json(401, {"error": "Credenciais inválidas"})
            return self._json(200, {"user": {"id": usuario["id"], "papel": usuario["papel"]},
                                    "access_token": _token(usuario["id"]), "refresh_token": "refresh-" + uuid.uuid4().hex})
        if u.path == "/auth/v1/token":
            # refresh: devolve token novo do mesmo perfil do refresh (simples: primeiro usuário com saldo)
            return self._json(200, {"access_token": _token("11111111-1111-1111-1111-111111111111"),
                                    "refresh_token": "refresh-" + uuid.uuid4().hex})
        # ---------------- Supabase REST
        id_perfil = self._perfil_do_token()
        if u.path.startswith("/rest/v1/"):
            if not id_perfil:
                return self._json(401, {"message": "JWT"})
            if u.path == "/rest/v1/licenca_instalacoes":
                with TRAVA:
                    ESTADO["instalacoes"].append(corpo)
                return self._json(201, {})
            if u.path == "/rest/v1/print_logs":
                with TRAVA:
                    if any(l.get("id") == corpo.get("id") for l in ESTADO["print_logs"]):
                        return self._json(409, {"message": "duplicado"})
                    ESTADO["print_logs"].append(corpo)
                return self._json(201, {})
            if u.path == "/rest/v1/rpc/incrementar_qtde_impressoes":
                with TRAVA:
                    ESTADO["incrementos"].append(corpo)
                    ESTADO["saldo"][corpo["p_id_perfil"]] = ESTADO["saldo"].get(corpo["p_id_perfil"], 0) - int(corpo["p_paginas"])
                    return self._json(200, ESTADO["saldo"][corpo["p_id_perfil"]])
            if u.path == "/rest/v1/rpc/cp_politica_impressao":
                with TRAVA:
                    return self._json(200, ESTADO["politica"])
            if u.path == "/rest/v1/rpc/cp_registrar_bloqueio":
                with TRAVA:
                    ESTADO["bloqueios"].append(corpo.get("p"))
                return self._json(200, True)
            if u.path == "/rest/v1/rpc/cp_agente_sinal":
                with TRAVA:
                    ESTADO["sinais"].append(corpo)
                    return self._json(200, dict(ESTADO["politica"], atualizar=None, versao_publicada="1.2.1"))
            if u.path in ("/rest/v1/rpc/cp_registrar_cor_impressao", "/rest/v1/rpc/registrar_leitura_impressora",
                          "/rest/v1/rpc/cp_reservar_leitura_impressora"):
                return self._json(200, True)
            return self._json(404, {"message": "nao existe"})
        # ---------------- API do Agente Servidor
        if u.path.startswith("/api/agente-servidor/"):
            rota = u.path.rsplit("/", 1)[-1]
            srv = ESTADO["servidor"]
            if rota == "registrar":
                if self.headers.get("x-agent-secret") != SEGREDO:
                    return self._json(401, {"error": "Não autorizado."})
                if corpo.get("chave") != "CP-SRV-TESTE-0001":
                    return self._json(403, {"error": "Chave inválida", "codigo": "licenca_invalida"})
                with TRAVA:
                    srv["registros"].append(corpo)
                return self._json(200, {"token": "T" * 48, "id_instalacao": "inst-srv-1", "empresa": "Empresa Teste"})
            if self.headers.get("Authorization") != "Bearer " + "T" * 48:
                return self._json(401, {"error": "Servidor não registrado", "codigo": "token_invalido"})
            if rota == "sincronizar":
                return self._json(200, {"usuarios": srv["usuarios"], "filas": [], "maquinas_com_agente": ["PC-COM-AGENTE"],
                                        "politica_sem_vinculo": "bloquear", "carencia_offline_horas": 72,
                                        "servidores_ativos": 1, "empresa": "Empresa Teste"})
            if rota == "autorizar":
                with TRAVA:
                    srv["autorizacoes"].append(corpo)
                    dec = srv["decisao"]
                if corpo.get("login") != "joao":
                    return self._json(200, {"decisao": "bloquear", "motivo": "usuario_sem_vinculo"})
                return self._json(200, {"decisao": dec, "motivo": None if dec == "liberar" else "cota_esgotada",
                                        "id_perfil": "33333333-3333-3333-3333-333333333333", "email": "joao@empresa.com"})
            if rota == "logs":
                with TRAVA:
                    srv["logs"] += corpo.get("logs") or []
                    srv["bloqueios_srv"] += corpo.get("bloqueios") or []
                return self._json(200, {"ok": True})
            if rota == "leituras":
                return self._json(200, {"ok": True})
            if rota == "versao-linux":
                return self._json(200, ESTADO["versao_linux"] or {})
        return self._json(404, {"error": "nao existe"})


if __name__ == "__main__":
    porta = int(sys.argv[1]) if len(sys.argv) > 1 else 8799
    ThreadingHTTPServer(("127.0.0.1", porta), Tratador).serve_forever()
