# -*- coding: utf-8 -*-
"""
MODO ESTAÇÃO - PC Linux com usuário usando a interface gráfica.

É a mesma regra do agente Windows 1.2.1 (agente_windows.py + MonitorControl):
login pelo /api/agent-login, cota do grupo com saldo assinado, modo offline com
fila local, política P&B/Colorida/cota colorida/bloqueios (politica_impressao.py),
sinal de vida, medição de cor pela rede e leitura SNMP das impressoras.

Diferenças do Linux:
  - Um único serviço do sistema (sem privilégio de root) intercepta as filas do
    CUPS. A tela (login, avisos) fica no app da sessão do usuário, que conversa com
    o serviço pelo socket local. O Linux informa ao serviço qual usuário está do
    outro lado do socket; a senha nunca passa entre usuários.
  - Cada usuário do Linux tem o seu login do Control Paper salvo (no Windows era
    um "usuário padrão" por computador).
  - Os segredos usam o cofre da máquina (AES-256-GCM) no lugar do DPAPI.
"""
import json
import time
import uuid
import base64
import hmac
import hashlib
import secrets
import sqlite3
import logging
import threading
from datetime import datetime, timezone, timedelta

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

import politica_impressao as politica
from medidor_cor import MedidorCorRede

from . import config, maquina

ERROS_REDE = (requests.exceptions.ConnectionError, requests.exceptions.Timeout)
MOTIVOS_CREDENCIAL = ("Usuário ou senha incorretos", "Usuário inativo", "Perfil não encontrado")
INTERVALO_SINAL = 300
INTERVALO_SINCRONIZACAO = 300
INTERVALO_LEITURAS = 300
INTERVALO_SYNC_MANUAL = 15
SEGUNDOS_RESERVA_LEITURA = 240


def agora_iso():
    return datetime.now(timezone.utc).isoformat()


def _expiracao_jwt(token):
    try:
        carga = token.split(".")[1]
        carga += "=" * (-len(carga) % 4)
        exp = json.loads(base64.urlsafe_b64decode(carga)).get("exp")
        return datetime.fromtimestamp(int(exp), tz=timezone.utc) if exp else None
    except Exception:
        return None


def avaliar_cota(perfil, linha_view):
    """Igual ao agente Windows 1.1.1 (saldo nunca menor que cota do grupo - usadas)."""
    linha_view = linha_view or {}
    limite = linha_view.get("limite_paginas") or 0
    saldo = linha_view.get("saldo_cota")
    if not perfil.get("id_grupo"):
        return False, limite, (saldo if saldo is not None else 0)
    usadas = perfil.get("qtde_impressoes") or 0
    saldo_calculado = max(int(limite) - int(usadas), 0)
    saldo_servidor = int(saldo) if saldo is not None else 0
    saldo_efetivo = max(saldo_servidor, saldo_calculado)
    return saldo_efetivo <= 0, limite, saldo_efetivo


class Estacao:
    def __init__(self, cofre, caminho_banco=None, sessao_http=None, geolocalizar=True):
        self.cofre = cofre
        self.caminho = caminho_banco or config.ARQUIVO_BANCO_ESTACAO
        self.supabase_url = None
        self.headers = None
        self.id_empresa = None
        self.id_licenca = None
        self.chave_licenca = None
        self.geolocalizar = geolocalizar
        self.trava = threading.RLock()
        self.estado_sinal = {"ultimo_ok": None, "versao_publicada": None, "atualizar": None}
        self._rpc_ausente = set()
        self._cache_geo = None
        self.http = sessao_http or requests.Session()
        if sessao_http is None:
            self.http.mount("https://", HTTPAdapter(max_retries=Retry(total=1, connect=1, read=0, status=0, backoff_factor=0.3),
                                                    pool_connections=4, pool_maxsize=8))
        self.http.headers.update({"User-Agent": f"ControlPaperAgenteLinux/{config.VERSAO_AGENTE}"})
        self._inicializar_banco()
        self.politicas = politica.CachePolitica(self._conectar, self.cofre.chave_hmac)
        self.politicas.inicializar()
        self.medidor = MedidorCorRede(leitor=self._ler_contadores, ao_concluir=self._cor_medida)
        self._perfil_por_log = {}

    # ================================================================== banco local
    def _conectar(self):
        c = sqlite3.connect(self.caminho, timeout=30)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def _inicializar_banco(self):
        with self.trava, self._conectar() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS usuarios_cache (
                    id_perfil TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
                    senha_hash TEXT NOT NULL, senha_salt TEXT NOT NULL, senha_cifrada TEXT,
                    limite_paginas INTEGER NOT NULL DEFAULT 0, qtde_impressoes INTEGER NOT NULL DEFAULT 0,
                    saldo_cota INTEGER NOT NULL DEFAULT 0, bloqueado_por_cota INTEGER NOT NULL DEFAULT 0,
                    ativo INTEGER NOT NULL DEFAULT 1, print_tracker INTEGER NOT NULL DEFAULT 1,
                    refresh_token TEXT, access_token TEXT, access_token_expira_em TEXT,
                    assinatura TEXT NOT NULL, ultima_sincronizacao TEXT, id_empresa TEXT, id_licenca TEXT);
                CREATE TABLE IF NOT EXISTS fila_offline (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, id_perfil TEXT NOT NULL, email TEXT NOT NULL,
                    doc_name TEXT, impressora TEXT, porta_impressora TEXT, paginas INTEGER NOT NULL,
                    timestamp TEXT NOT NULL, sincronizado INTEGER NOT NULL DEFAULT 0,
                    ip_address TEXT, domain_name TEXT, id_hd TEXT, id_mac TEXT,
                    cota_sincronizada INTEGER NOT NULL DEFAULT 0, id_log TEXT);
                CREATE TABLE IF NOT EXISTS config_agente (chave TEXT PRIMARY KEY, valor TEXT);
                CREATE TABLE IF NOT EXISTS historico_impressoes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, usuario_linux TEXT, email TEXT, doc_name TEXT,
                    impressora TEXT, paginas INTEGER, tipo TEXT, resultado TEXT, timestamp TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS controle_admin (
                    email TEXT PRIMARY KEY, senha_hash TEXT NOT NULL, senha_salt TEXT NOT NULL,
                    papel TEXT NOT NULL, ultima_verificacao TEXT);
                CREATE TABLE IF NOT EXISTS cor_pendente (
                    id_log TEXT PRIMARY KEY, id_perfil TEXT NOT NULL, paginas_pb INTEGER NOT NULL,
                    paginas_color INTEGER NOT NULL, criado_em TEXT NOT NULL);
            """)

    def config_ler(self, chave, padrao=None):
        with self.trava, self._conectar() as c:
            r = c.execute("SELECT valor FROM config_agente WHERE chave = ?", (chave,)).fetchone()
        return r[0] if r else padrao

    def config_gravar(self, chave, valor):
        with self.trava, self._conectar() as c:
            if valor is None:
                c.execute("DELETE FROM config_agente WHERE chave = ?", (chave,))
            else:
                c.execute("INSERT INTO config_agente (chave, valor) VALUES (?, ?) "
                          "ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor", (chave, str(valor)))

    # ------------------------------------------------------------------ senha e assinatura
    @staticmethod
    def _hash_senha(senha, salt_hex=None):
        salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
        return hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, 200_000).hex(), salt.hex()

    def _verificar_senha(self, senha, hash_hex, salt_hex):
        return hmac.compare_digest(self._hash_senha(senha, salt_hex)[0], hash_hex or "")

    def _assinar(self, id_perfil, saldo):
        return hmac.new(self.cofre.chave_hmac(), f"{id_perfil}:{saldo}".encode("utf-8"), hashlib.sha256).hexdigest()

    def _assinatura_valida(self, cache):
        return hmac.compare_digest(self._assinar(cache["id_perfil"], cache["saldo_cota"]), cache.get("assinatura") or "")

    # ------------------------------------------------------------------ usuários
    def usuario_padrao(self, usuario_linux):
        return self.config_ler(f"usuario_padrao_email:{usuario_linux}")

    def definir_usuario_padrao(self, usuario_linux, email):
        self.config_gravar(f"usuario_padrao_email:{usuario_linux}", email)

    def monitoramento_ativo(self):
        return self.config_ler("monitoramento_ativo", "1") != "0"

    def definir_monitoramento(self, ativo):
        self.config_gravar("monitoramento_ativo", "1" if ativo else "0")

    def obter_cache_usuario(self, email):
        with self.trava, self._conectar() as c:
            c.row_factory = sqlite3.Row
            r = c.execute("SELECT * FROM usuarios_cache WHERE email = ?", (email,)).fetchone()
        return dict(r) if r else None

    def salvar_cache_usuario(self, id_perfil, email, senha, limite, usadas, saldo, bloqueado, refresh_token):
        senha_hash, salt = self._hash_senha(senha)
        with self.trava, self._conectar() as c:
            c.execute("""
                INSERT INTO usuarios_cache (id_perfil, email, senha_hash, senha_salt, senha_cifrada, limite_paginas,
                    qtde_impressoes, saldo_cota, bloqueado_por_cota, ativo, print_tracker, refresh_token, assinatura,
                    ultima_sincronizacao, id_empresa, id_licenca)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET id_perfil=excluded.id_perfil, senha_hash=excluded.senha_hash,
                    senha_salt=excluded.senha_salt, senha_cifrada=excluded.senha_cifrada,
                    limite_paginas=excluded.limite_paginas, qtde_impressoes=excluded.qtde_impressoes,
                    saldo_cota=excluded.saldo_cota, bloqueado_por_cota=excluded.bloqueado_por_cota, ativo=1,
                    print_tracker=1, refresh_token=excluded.refresh_token, assinatura=excluded.assinatura,
                    ultima_sincronizacao=excluded.ultima_sincronizacao, id_empresa=excluded.id_empresa,
                    id_licenca=excluded.id_licenca
            """, (id_perfil, email, senha_hash, salt, self.cofre.proteger_texto(senha), limite, usadas, saldo,
                  int(bloqueado), self.cofre.proteger_texto(refresh_token), self._assinar(id_perfil, saldo),
                  agora_iso(), self.id_empresa, self.id_licenca))

    def atualizar_cache_sessao(self, id_perfil, limite, usadas, saldo, bloqueado):
        with self.trava, self._conectar() as c:
            c.execute("""UPDATE usuarios_cache SET limite_paginas = ?, qtde_impressoes = ?, saldo_cota = ?,
                         bloqueado_por_cota = ?, assinatura = ?, ultima_sincronizacao = ? WHERE id_perfil = ?""",
                      (limite, usadas, saldo, int(bloqueado), self._assinar(id_perfil, saldo), agora_iso(), id_perfil))

    def _mexer_saldo(self, conn, id_perfil, delta_paginas):
        conn.row_factory = sqlite3.Row
        r = conn.execute("SELECT saldo_cota, qtde_impressoes FROM usuarios_cache WHERE id_perfil = ?", (id_perfil,)).fetchone()
        if not r:
            return None
        saldo = max((r["saldo_cota"] or 0) - delta_paginas, 0)
        usadas = max((r["qtde_impressoes"] or 0) + delta_paginas, 0)
        conn.execute("UPDATE usuarios_cache SET saldo_cota = ?, qtde_impressoes = ?, bloqueado_por_cota = ?, assinatura = ? "
                     "WHERE id_perfil = ?", (saldo, usadas, 1 if saldo <= 0 else 0, self._assinar(id_perfil, saldo), id_perfil))
        return saldo

    def descontar_saldo_local(self, id_perfil, paginas):
        with self.trava, self._conectar() as c:
            self._mexer_saldo(c, id_perfil, paginas)

    def deslogar(self, usuario_linux):
        email = self.usuario_padrao(usuario_linux)
        with self.trava, self._conectar() as c:
            c.execute("DELETE FROM config_agente WHERE chave = ?", (f"usuario_padrao_email:{usuario_linux}",))
            if email:
                c.execute("UPDATE usuarios_cache SET senha_cifrada = NULL, refresh_token = NULL, access_token = NULL, "
                          "access_token_expira_em = NULL WHERE email = ?", (email,))
        return email

    def registrar_historico(self, usuario_linux, email, doc, impressora, paginas, tipo, resultado):
        with self.trava, self._conectar() as c:
            c.execute("INSERT INTO historico_impressoes (usuario_linux, email, doc_name, impressora, paginas, tipo, resultado, "
                      "timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                      (usuario_linux, email, str(doc or "Documento")[:255], impressora, paginas, tipo, resultado, agora_iso()))
            c.execute("DELETE FROM historico_impressoes WHERE id NOT IN "
                      "(SELECT id FROM historico_impressoes ORDER BY timestamp DESC LIMIT 500)")

    def historico(self, usuario_linux=None, limite=10):
        with self.trava, self._conectar() as c:
            c.row_factory = sqlite3.Row
            if usuario_linux:
                linhas = c.execute("SELECT * FROM historico_impressoes WHERE usuario_linux = ? ORDER BY timestamp DESC LIMIT ?",
                                   (usuario_linux, limite)).fetchall()
            else:
                linhas = c.execute("SELECT * FROM historico_impressoes ORDER BY timestamp DESC LIMIT ?", (limite,)).fetchall()
        return [dict(x) for x in linhas]

    # ================================================================== servidor
    def carregar_config(self):
        try:
            r = self.http.get(config.VERCEL_CONFIG_URL, headers={"x-agent-secret": config.AGENT_SECRET,
                                                                  "Accept": "application/json"}, timeout=15)
            if r.status_code == 200:
                d = r.json()
                self.supabase_url = d.get("SUPABASE_URL")
                self.headers = {"apikey": d.get("SUPABASE_ANON_KEY"), "Content-Type": "application/json"}
                if self.supabase_url and self.headers["apikey"]:
                    logging.info("[estacao] Configuração do portal carregada.")
                    return True
            logging.error(f"[estacao] /api/config respondeu {r.status_code}.")
        except Exception as e:
            logging.warning(f"[estacao] /api/config indisponível: {e}")
        return False

    @property
    def configurado(self):
        return bool(self.supabase_url and self.headers)

    def _h(self, token, minimal=False):
        h = dict(self.headers)
        h["Authorization"] = f"Bearer {token}"
        if minimal:
            h["Prefer"] = "return=minimal"
        return h

    def _rpc(self, nome, token, corpo, timeout=10):
        """POST /rest/v1/rpc/<nome>. Retorna a resposta ou None se a função não existe
        (SQL ainda não aplicado - avisa uma vez e segue)."""
        if nome in self._rpc_ausente:
            return None
        r = self.http.post(f"{self.supabase_url}/rest/v1/rpc/{nome}", headers=self._h(token), json=corpo, timeout=timeout)
        if r.status_code == 404:
            self._rpc_ausente.add(nome)
            logging.warning(f"[estacao] Função {nome} não existe no Supabase (SQL pendente). Seguindo sem ela.")
            return None
        return r

    def geolocalizacao(self):
        vazio = {"ip_externo": None, "latitude": None, "longitude": None, "cidade_estado": None, "local_endereco": None}
        if not self.geolocalizar:
            return vazio
        if self._cache_geo and time.time() - self._cache_geo[1] < 3600:
            return dict(self._cache_geo[0])
        dados = dict(vazio)
        try:
            r = requests.get("http://ip-api.com/json/", timeout=5).json()
            if r.get("status") == "success":
                dados.update(ip_externo=r.get("query"), latitude=r.get("lat"), longitude=r.get("lon"),
                             cidade_estado=f"{r.get('city', '')}/{r.get('region', '')}")
                self._cache_geo = (dict(dados), time.time())
        except Exception:
            pass
        return dados

    # ------------------------------------------------------------------ licença e instalação
    def registrar_instalacao(self, headers):
        id_hd, id_mac = maquina.obter_id_maquina(), maquina.obter_mac()
        try:
            r = self.http.get(f"{self.supabase_url}/rest/v1/licenca_instalacoes?id_licenca=eq.{self.id_licenca}"
                              f"&id_hd=eq.{id_hd}&id_mac=eq.{id_mac}&select=id_instalacao", headers=headers, timeout=10)
            r.raise_for_status()
            if r.json():
                return
            corpo = {"id_licenca": self.id_licenca, "id_empresa": self.id_empresa, "chave_licenca": self.chave_licenca,
                     "id_hd": id_hd, "id_mac": id_mac, "nome_maquina": maquina.obter_nome_maquina(),
                     "ip_address": maquina.obter_ip_local(), "status": "ativo", "sistema": "linux"}
            r = self.http.post(f"{self.supabase_url}/rest/v1/licenca_instalacoes", headers=headers, json=corpo, timeout=10)
            if r.status_code >= 300 and "sistema" in r.text:
                corpo.pop("sistema")      # SQL 30 ainda não aplicado: registra sem a coluna nova
                r = self.http.post(f"{self.supabase_url}/rest/v1/licenca_instalacoes", headers=headers, json=corpo, timeout=10)
            if r.status_code >= 300:
                logging.error(f"[estacao] Falha ao registrar a instalação: {r.status_code} {r.text[:200]}")
        except Exception as e:
            logging.error(f"[estacao] registrar_instalacao: {e}")

    def resolver_licenca(self, id_empresa, headers):
        if not id_empresa:
            return False
        try:
            r = self.http.get(f"{self.supabase_url}/rest/v1/licenca_impressao?id_empresa=eq.{id_empresa}"
                              f"&ativa=eq.true&select=id_licenca,chave_licenca&limit=1", headers=headers, timeout=10)
            r.raise_for_status()
            d = r.json()
            if not d:
                return False
            self.id_empresa, self.id_licenca, self.chave_licenca = id_empresa, d[0]["id_licenca"], d[0].get("chave_licenca")
            self.registrar_instalacao(headers)
            return True
        except Exception as e:
            logging.error(f"[estacao] resolver_licenca: {e}")
            return False

    # ------------------------------------------------------------------ sessão (tokens)
    def gravar_sessao(self, id_perfil, access_token, refresh_token=None):
        exp = _expiracao_jwt(access_token)
        with self.trava, self._conectar() as c:
            if refresh_token:
                c.execute("UPDATE usuarios_cache SET access_token = ?, access_token_expira_em = ?, refresh_token = ? WHERE id_perfil = ?",
                          (self.cofre.proteger_texto(access_token), exp.isoformat() if exp else None,
                           self.cofre.proteger_texto(refresh_token), id_perfil))
            else:
                c.execute("UPDATE usuarios_cache SET access_token = ?, access_token_expira_em = ? WHERE id_perfil = ?",
                          (self.cofre.proteger_texto(access_token), exp.isoformat() if exp else None, id_perfil))

    def renovar_token(self, refresh_token):
        try:
            r = self.http.post(f"{self.supabase_url}/auth/v1/token?grant_type=refresh_token", headers=self.headers,
                               json={"refresh_token": refresh_token}, timeout=8)
            if r.status_code != 200:
                return None, None
            d = r.json()
            return d.get("access_token"), d.get("refresh_token")
        except Exception:
            return None, None

    def token_valido(self, id_perfil):
        """Access token válido do usuário; renova só perto de expirar (o Supabase troca o
        refresh token a cada renovação e derruba a sessão se o antigo for reusado)."""
        if not self.configurado:
            return None
        with self.trava:
            with self._conectar() as c:
                c.row_factory = sqlite3.Row
                linha = c.execute("SELECT refresh_token, access_token, access_token_expira_em FROM usuarios_cache "
                                  "WHERE id_perfil = ?", (id_perfil,)).fetchone()
            if not linha:
                return None
            atual = self.cofre.abrir_texto(linha["access_token"])
            if atual and linha["access_token_expira_em"]:
                try:
                    if datetime.fromisoformat(linha["access_token_expira_em"]) - datetime.now(timezone.utc) > timedelta(minutes=2):
                        return atual
                except ValueError:
                    pass
            refresh = self.cofre.abrir_texto(linha["refresh_token"])
            if not refresh:
                return None
            novo, novo_refresh = self.renovar_token(refresh)
            if not novo:
                return None
            self.gravar_sessao(id_perfil, novo, novo_refresh)
            return novo

    def sessao_qualquer(self):
        """(token, id_empresa, id_perfil, email) do usuário que sincronizou por último (leituras SNMP, sinal)."""
        with self.trava, self._conectar() as c:
            c.row_factory = sqlite3.Row
            linhas = c.execute("SELECT id_perfil, id_empresa, email FROM usuarios_cache WHERE refresh_token IS NOT NULL "
                               "AND id_empresa IS NOT NULL ORDER BY ultima_sincronizacao DESC").fetchall()
        for l in linhas:
            token = self.token_valido(l["id_perfil"])
            if token:
                return token, l["id_empresa"], l["id_perfil"], l["email"]
        return None, None, None, None

    # ================================================================== autenticação
    def autenticar(self, email, senha):
        """Login online. Retorna (ok, email_ou_motivo, id_perfil, access_token).
        Erro de REDE sobe (quem chama decide pelo modo offline)."""
        r = self.http.post(config.AGENT_LOGIN_URL, json={"email": email, "password": senha}, timeout=15,
                           headers={"x-agent-secret": config.AGENT_SECRET, "Content-Type": "application/json",
                                    "Accept": "application/json"})
        if r.status_code != 200:
            logging.warning(f"[estacao] /api/agent-login recusou {email} ({r.status_code}).")
            return False, "Usuário ou senha incorretos.", None, None
        d = r.json()
        id_perfil, token, refresh = d["user"]["id"], d["access_token"], d.get("refresh_token")
        h = self._h(token)
        try:
            p = self.http.get(f"{self.supabase_url}/rest/v1/perfis?id=eq.{id_perfil}"
                              f"&select=print_tracker,ativo,qtde_impressoes,id_empresa,id_grupo", headers=h, timeout=10).json()
            if not p:
                return False, "Perfil não encontrado.", None, None
            perfil = p[0]
            if not perfil.get("ativo"):
                return False, "Usuário inativo.", None, None
            if not perfil.get("print_tracker"):
                return False, "Sem permissão.", None, None
            if not self.resolver_licenca(perfil.get("id_empresa"), h):
                return False, "Sua empresa não possui uma licença ativa no momento. Contate o suporte.", None, None
            v = self.http.get(f"{self.supabase_url}/rest/v1/view_agente_cotas?id_perfil=eq.{id_perfil}"
                              f"&select=bloqueado_por_cota,limite_paginas,saldo_cota", headers=h, timeout=10).json()
            linha = v[0] if isinstance(v, list) and v else {}
            bloqueado, limite, saldo = avaliar_cota(perfil, linha)
            self.salvar_cache_usuario(id_perfil, email, senha, limite, perfil.get("qtde_impressoes") or 0, saldo, bloqueado, refresh)
            self.gravar_sessao(id_perfil, token, refresh)
            self.sincronizar_fila(id_perfil, h)
            if bloqueado:
                return False, "Limite de Cota do Grupo Excedido! Contate a Administração.", None, None
            return True, email, id_perfil, token
        except ERROS_REDE:
            raise
        except Exception as e:
            logging.error(f"[estacao] autenticar/perfil: {e}")
            return False, f"Falha interna: {e}", None, None

    def validar_login_papel(self, email, senha, papel_exigido=None):
        """Para logout e ativar/desativar o monitoramento (papel 'cliente'). Vale offline
        com a credencial já validada online antes neste computador."""
        try:
            r = self.http.post(config.AGENT_LOGIN_URL, json={"email": email, "password": senha}, timeout=15,
                               headers={"x-agent-secret": config.AGENT_SECRET, "Content-Type": "application/json"})
            if r.status_code != 200:
                return False, "Usuário ou senha incorretos."
            papel = (r.json().get("user") or {}).get("papel") or "desconhecido"
            if papel_exigido and papel != papel_exigido:
                return False, f"Este usuário não tem permissão (papel '{papel_exigido}') para essa ação."
            h, s = self._hash_senha(senha)
            with self.trava, self._conectar() as c:
                c.execute("INSERT INTO controle_admin (email, senha_hash, senha_salt, papel, ultima_verificacao) VALUES (?,?,?,?,?) "
                          "ON CONFLICT(email) DO UPDATE SET senha_hash=excluded.senha_hash, senha_salt=excluded.senha_salt, "
                          "papel=excluded.papel, ultima_verificacao=excluded.ultima_verificacao", (email, h, s, papel, agora_iso()))
            return True, papel
        except ERROS_REDE:
            with self.trava, self._conectar() as c:
                c.row_factory = sqlite3.Row
                adm = c.execute("SELECT * FROM controle_admin WHERE email = ?", (email,)).fetchone()
            if adm and self._verificar_senha(senha, adm["senha_hash"], adm["senha_salt"]):
                if papel_exigido and adm["papel"] != papel_exigido:
                    return False, f"Este usuário não tem permissão (papel '{papel_exigido}') para essa ação."
                return True, adm["papel"]
            if not papel_exigido:
                cache = self.obter_cache_usuario(email)
                if cache and self._verificar_senha(senha, cache["senha_hash"], cache["senha_salt"]) and self._assinatura_valida(cache):
                    return True, "usuario_impressao"
            return False, "Sem internet, e esse usuário nunca foi validado neste computador antes."
        except Exception as e:
            logging.error(f"[estacao] validar_login_papel: {e}")
            return False, "Erro ao validar credenciais."

    # ------------------------------------------------------------------ offline
    def enfileirar_offline(self, id_perfil, email, doc, impressora, porta, paginas, id_log):
        with self.trava, self._conectar() as c:
            saldo = self._mexer_saldo(c, id_perfil, paginas)
            if saldo is None:
                return
            c.execute("""INSERT INTO fila_offline (id_perfil, email, doc_name, impressora, porta_impressora, paginas, timestamp,
                         ip_address, domain_name, id_hd, id_mac, id_log) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (id_perfil, email, str(doc or "Documento não identificado"), impressora or "Impressora não identificada",
                       porta or "Desconhecida", paginas, agora_iso(), maquina.obter_ip_local(), maquina.obter_dominio(),
                       maquina.obter_id_maquina(), maquina.obter_mac(), id_log))
        logging.info(f"[estacao] Trabalho OFFLINE de {email} na fila local (+{paginas} pág., saldo {saldo}).")

    def estornar_offline(self, id_log):
        if not id_log:
            return
        with self.trava, self._conectar() as c:
            c.row_factory = sqlite3.Row
            job = c.execute("SELECT id_perfil, paginas FROM fila_offline WHERE id_log = ? AND sincronizado = 0", (id_log,)).fetchone()
            if not job:
                return
            c.execute("DELETE FROM fila_offline WHERE id_log = ? AND sincronizado = 0", (id_log,))
            self._mexer_saldo(c, job["id_perfil"], -int(job["paginas"] or 0))
        logging.info(f"[estacao] Trabalho offline {id_log} estornado (bloqueado pela política).")

    def sincronizar_fila(self, id_perfil, headers):
        try:
            with self.trava, self._conectar() as c:
                c.row_factory = sqlite3.Row
                pend = c.execute("SELECT * FROM fila_offline WHERE id_perfil = ? AND sincronizado = 0", (id_perfil,)).fetchall()
                usu = c.execute("SELECT id_empresa, id_licenca FROM usuarios_cache WHERE id_perfil = ?", (id_perfil,)).fetchone()
            if not pend:
                return
            id_empresa = usu["id_empresa"] if usu else self.id_empresa
            id_licenca = usu["id_licenca"] if usu else self.id_licenca
            sem_cota = [p for p in pend if not p["cota_sincronizada"]]
            if sem_cota:
                total = sum(p["paginas"] for p in sem_cota)
                r = self.http.post(f"{self.supabase_url}/rest/v1/rpc/incrementar_qtde_impressoes", headers=headers,
                                   json={"p_id_perfil": id_perfil, "p_paginas": total}, timeout=10)
                if r.status_code >= 300:
                    logging.error(f"[estacao] Falha ao sincronizar a cota offline: {r.status_code}")
                    return
                with self.trava, self._conectar() as c:
                    c.executemany("UPDATE fila_offline SET cota_sincronizada = 1 WHERE id = ?", [(p["id"],) for p in sem_cota])
            enviados = []
            for p in pend:
                log = {"id_empresa": id_empresa, "id_licenca": id_licenca, "id_hd": p["id_hd"], "id_mac": p["id_mac"],
                       "print_time": p["timestamp"], "os_type": "linux", "ip_address": p["ip_address"],
                       "domain_name": p["domain_name"], "username": p["email"], "printer_name": p["impressora"],
                       "printer_ip": p["porta_impressora"], "document_name": p["doc_name"], "pages_printed": p["paginas"]}
                if p["id_log"]:
                    log["id"] = p["id_log"]
                if self._postar_log(log, dict(headers, Prefer="return=minimal")):
                    enviados.append(p["id"])
            if enviados:
                with self.trava, self._conectar() as c:
                    c.executemany("UPDATE fila_offline SET sincronizado = 1 WHERE id = ?", [(i,) for i in enviados])
                logging.info(f"[estacao] {len(enviados)} trabalho(s) offline sincronizado(s).")
        except Exception as e:
            logging.error(f"[estacao] sincronizar_fila: {e}")

    def sincronizar_pendentes(self):
        if not self.configurado:
            return
        with self.trava, self._conectar() as c:
            ids = [r[0] for r in c.execute("SELECT DISTINCT u.id_perfil FROM usuarios_cache u JOIN fila_offline f "
                                           "ON f.id_perfil = u.id_perfil AND f.sincronizado = 0 WHERE u.refresh_token IS NOT NULL")]
        for id_perfil in ids:
            token = self.token_valido(id_perfil)
            if token:
                self.sincronizar_fila(id_perfil, self._h(token))

    def _postar_log(self, log, headers):
        r = self.http.post(f"{self.supabase_url}/rest/v1/print_logs", headers=headers, json=log, timeout=10)
        if r.status_code == 409 and log.get("id"):
            return True      # já enviado antes (a resposta tinha se perdido)
        if r.status_code >= 300:
            logging.error(f"[estacao] Falha ao gravar print_logs: {r.status_code} {r.text[:200]}")
            return False
        return True

    def enviar_para_banco(self, id_perfil, email, doc, impressora, porta, paginas, token, id_log):
        try:
            geo = self.geolocalizacao()
            log = {"id": id_log, "id_empresa": self.id_empresa, "id_licenca": self.id_licenca,
                   "id_hd": maquina.obter_id_maquina(), "id_mac": maquina.obter_mac(), "print_time": agora_iso(),
                   "os_type": "linux", "ip_address": maquina.obter_ip_local(), "domain_name": maquina.obter_dominio(),
                   "username": email, "printer_name": impressora, "printer_ip": porta or "Desconhecida",
                   "document_name": doc, "pages_printed": paginas, **geo}
            self._postar_log(log, self._h(token, minimal=True))
            r = self.http.post(f"{self.supabase_url}/rest/v1/rpc/incrementar_qtde_impressoes", headers=self._h(token),
                               json={"p_id_perfil": id_perfil, "p_paginas": paginas}, timeout=10)
            if r.status_code < 300:
                self.descontar_saldo_local(id_perfil, paginas)
            else:
                logging.error(f"[estacao] Falha ao descontar a cota: {r.status_code} {r.text[:200]}")
        except Exception as e:
            logging.error(f"[estacao] enviar_para_banco: {e}")

    # ================================================================== decisão do trabalho
    def tentar_automatico(self, usuario_linux, doc, impressora, paginas, porta, id_log):
        """Libera sem tela com o login salvo deste usuário do Linux.
        Retorna (status, email, id_perfil, token, motivo); status: autorizado | negado | precisa_login."""
        email = self.usuario_padrao(usuario_linux)
        if not email:
            return "precisa_login", None, None, None, None
        cache = self.obter_cache_usuario(email)
        if not cache or not cache.get("senha_cifrada"):
            return "precisa_login", None, None, None, None
        if not self._assinatura_valida(cache):
            logging.error(f"[estacao] Cache de {email} com assinatura inválida. Exigindo login.")
            return "precisa_login", None, None, None, None
        senha = self.cofre.abrir_texto(cache["senha_cifrada"])
        if not senha:
            return "precisa_login", None, None, None, None
        try:
            if not self.configurado and not self.carregar_config():
                raise requests.exceptions.ConnectionError("sem configuração do portal")
            ok, msg, id_perfil, token = self.autenticar(email, senha)
        except ERROS_REDE:
            if not cache["ativo"] or not cache["print_tracker"]:
                return "negado", email, cache["id_perfil"], None, "Usuário inativo ou sem permissão (dado local)."
            if cache["bloqueado_por_cota"]:
                return "negado", email, cache["id_perfil"], None, "Limite de Cota do Grupo Excedido! Contate a Administração."
            self.enfileirar_offline(cache["id_perfil"], email, doc, impressora, porta, paginas, id_log)
            return "autorizado", email, cache["id_perfil"], None, None
        if ok:
            return "autorizado", email, id_perfil, token, None
        if any(m in msg for m in MOTIVOS_CREDENCIAL):
            return "precisa_login", None, None, None, "Usuário desativado ou Senha incorreta."
        return "negado", email, None, None, msg

    def login_manual(self, usuario_linux, email, senha, doc=None, impressora=None, paginas=0, porta=None, id_log=None):
        """Login digitado no app da sessão. Com trabalho (doc != None) já conta como impressão
        no modo offline. Retorna (ok, email_ou_motivo, id_perfil, token)."""
        try:
            if not self.configurado and not self.carregar_config():
                raise requests.exceptions.ConnectionError("sem configuração do portal")
            ok, msg, id_perfil, token = self.autenticar(email, senha)
        except ERROS_REDE:
            cache = self.obter_cache_usuario(email)
            if not cache:
                return False, "Sem internet e este usuário nunca fez login online neste computador.", None, None
            if not self._assinatura_valida(cache):
                return False, "Cache local corrompido ou alterado. Conecte à internet para revalidar.", None, None
            if not self._verificar_senha(senha, cache["senha_hash"], cache["senha_salt"]):
                return False, "Usuário ou senha incorretos.", None, None
            if not cache["ativo"]:
                return False, "Usuário inativo.", None, None
            if not cache["print_tracker"]:
                return False, "Sem permissão.", None, None
            if cache["bloqueado_por_cota"]:
                return False, "Limite de Cota do Grupo Excedido! Contate a Administração.", None, None
            if doc is not None:
                self.enfileirar_offline(cache["id_perfil"], email, doc, impressora, porta, paginas, id_log)
            self.definir_usuario_padrao(usuario_linux, email)
            return True, email, cache["id_perfil"], None
        if ok:
            self.definir_usuario_padrao(usuario_linux, email)
        return ok, msg, id_perfil, token

    # ------------------------------------------------------------------ política (1.2.0)
    def obter_politica(self, email, token):
        if token and self.configurado:
            try:
                r = self._rpc("cp_politica_impressao", token, {"p_id_hd": maquina.obter_id_maquina(), "p_id_mac": maquina.obter_mac()}, 8)
                if r is not None and r.status_code == 200 and isinstance(r.json(), dict):
                    dados = politica.normalizar(r.json())
                    self.politicas.gravar(email, dados)
                    return dados
            except ERROS_REDE:
                pass
            except Exception as e:
                logging.error(f"[estacao] obter_politica: {e}")
        guardada = self.politicas.ler(email)
        return guardada if guardada is not None else dict(politica.POLITICA_LIBERADA)

    def _enviar_bloqueio(self, registro, token):
        try:
            r = self._rpc("cp_registrar_bloqueio", token, {"p": registro}, 8)
            return r is None or r.status_code < 300
        except Exception:
            return False

    def aplicar_politica(self, email, id_perfil, token, doc, impressora, paginas, tipo, id_log):
        try:
            permitido, motivo, mensagem, aviso = politica.avaliar(self.obter_politica(email, token), tipo, paginas)
        except Exception as e:
            logging.error(f"[estacao] aplicar_politica: {e}")
            return True, None, None
        if permitido:
            if tipo == politica.TIPO_COR:
                self.politicas.consumir_cor(email, paginas)
            return True, None, aviso
        logging.warning(f"[estacao] Impressão de {email} CANCELADA pela política ({motivo}, {tipo}, {paginas} pág.).")
        if not token:
            self.estornar_offline(id_log)
        registro = politica.montar_registro_bloqueio(str(uuid.uuid4()), email, maquina.obter_nome_maquina(), impressora,
                                                     doc, paginas, tipo, motivo)
        if not (token and self.configurado and self._enviar_bloqueio(registro, token)):
            self.politicas.enfileirar_bloqueio(id_perfil, registro)
        return False, mensagem, None

    def enviar_bloqueios_pendentes(self):
        if not self.configurado:
            return
        tokens = {}
        for id_reg, id_perfil, registro in self.politicas.bloqueios_pendentes():
            if id_perfil not in tokens:
                tokens[id_perfil] = self.token_valido(id_perfil) if id_perfil else None
            if tokens[id_perfil] and self._enviar_bloqueio(registro, tokens[id_perfil]):
                self.politicas.remover_bloqueio(id_reg)

    # ------------------------------------------------------------------ cor medida pela rede (1.1.1)
    def _ler_contadores(self, ip):
        from snmp_rede import ler_contadores_rapido
        return ler_contadores_rapido(ip)

    def antes_de_liberar(self, ip, id_log, id_perfil, paginas):
        if ip and id_log and id_perfil:
            self._perfil_por_log[id_log] = id_perfil
            try:
                return self.medidor.antes_de_liberar(ip, id_log, paginas)
            except Exception as e:
                logging.debug(f"[cor] {e}")
        return False

    def _cor_medida(self, id_log, pb, color):
        id_perfil = self._perfil_por_log.pop(id_log, None)
        if not id_perfil:
            return
        with self.trava, self._conectar() as c:
            c.execute("INSERT OR REPLACE INTO cor_pendente (id_log, id_perfil, paginas_pb, paginas_color, criado_em) "
                      "VALUES (?,?,?,?,?)", (id_log, id_perfil, int(pb), int(color), agora_iso()))
        self.enviar_cores_pendentes(id_perfil)

    def enviar_cores_pendentes(self, id_perfil=None):
        if not self.configurado or "cp_registrar_cor_impressao" in self._rpc_ausente:
            return
        try:
            with self.trava, self._conectar() as c:
                c.row_factory = sqlite3.Row
                c.execute("DELETE FROM cor_pendente WHERE criado_em < ?",
                          ((datetime.now(timezone.utc) - timedelta(days=3)).isoformat(),))
                sql = "SELECT * FROM cor_pendente" + (" WHERE id_perfil = ?" if id_perfil else "")
                pend = c.execute(sql, (id_perfil,) if id_perfil else ()).fetchall()
            enviados, tokens = [], {}
            for p in pend:
                if p["id_perfil"] not in tokens:
                    tokens[p["id_perfil"]] = self.token_valido(p["id_perfil"])
                if not tokens[p["id_perfil"]]:
                    continue
                r = self._rpc("cp_registrar_cor_impressao", tokens[p["id_perfil"]], {
                    "p_id_log": p["id_log"], "p_paginas_pb": p["paginas_pb"], "p_paginas_color": p["paginas_color"]})
                if r is None:
                    break
                if r.status_code < 300:
                    try:
                        gravou = r.json()
                    except Exception:
                        gravou = True
                    if gravou is not False:
                        enviados.append(p["id_log"])
            if enviados:
                with self.trava, self._conectar() as c:
                    c.executemany("DELETE FROM cor_pendente WHERE id_log = ?", [(i,) for i in enviados])
        except Exception as e:
            logging.error(f"[estacao] enviar_cores_pendentes: {e}")

    # ------------------------------------------------------------------ sinal de vida (1.2.0)
    def enviar_sinal(self):
        """Avisa o portal (tela Instalações) e traz bloqueios/permissões e o pedido de atualização."""
        if not self.configurado:
            self.carregar_config()
        if not self.configurado:
            return None
        token, _empresa, _perfil, email = self.sessao_qualquer()
        if not token:
            return None
        try:
            r = self._rpc("cp_agente_sinal", token, {
                "p_id_hd": maquina.obter_id_maquina(), "p_id_mac": maquina.obter_mac(), "p_nome_maquina": maquina.obter_nome_maquina(),
                "p_ip": maquina.obter_ip_local(), "p_versao": config.VERSAO_AGENTE, "p_com_usuario": True}, 10)
            if r is not None and r.status_code == 200 and isinstance(r.json(), dict):
                d = r.json()
                self.politicas.gravar(email, d)
                self.estado_sinal.update(ultimo_ok=datetime.now(), versao_publicada=d.get("versao_publicada"),
                                         atualizar=d.get("atualizar"))
                return d.get("atualizar")
        except ERROS_REDE:
            pass
        except Exception as e:
            logging.error(f"[estacao] enviar_sinal: {e}")
        return None

    # ------------------------------------------------------------------ leituras SNMP (MonitorControl)
    def _reservar_leitura(self, nome, token):
        try:
            r = self._rpc("cp_reservar_leitura_impressora", token, {"p_nome_impressora": nome,
                          "p_maquina": maquina.obter_nome_maquina(), "p_segundos": SEGUNDOS_RESERVA_LEITURA}, 8)
            if r is not None and r.status_code == 200:
                return r.json() is not False
        except Exception:
            pass
        return True

    def sincronizar_impressoras(self, lista, usar_reserva=False):
        """lista = [(nome, ip)]. Lê SNMP (uma vez por IP) e grava no portal."""
        from snmp_rede import _ler_snmp_impressora, LEITURA_VAZIA
        token, id_empresa, _p, _e = self.sessao_qualquer()
        if not token or not lista:
            return 0
        por_ip = {}
        for nome, ip in lista:
            if ip:
                por_ip.setdefault(ip, []).append(nome)
        enviadas = 0
        for ip, nomes in por_ip.items():
            if usar_reserva:
                nomes = [n for n in nomes if self._reservar_leitura(n, token)]
                if not nomes:
                    continue
            try:
                sup, total, pb, cor, extras = _ler_snmp_impressora(ip)
            except Exception:
                sup, total, pb, cor, extras = LEITURA_VAZIA
            online = bool(sup) or total is not None or pb is not None or cor is not None
            for nome in nomes:
                try:
                    r = self.http.post(f"{self.supabase_url}/rest/v1/rpc/registrar_leitura_impressora", headers=self._h(token),
                                       json={"p_id_empresa": id_empresa, "p_nome_impressora": nome, "p_ip": ip,
                                             "p_contador_paginas": total, "p_suprimentos": sup or None, "p_contador_pb": pb,
                                             "p_contador_colorido": cor, "p_online": online}, timeout=10)
                    if r.status_code < 300:
                        enviadas += 1
                    extras = extras or {}
                    if extras.get("copias") is not None or extras.get("marca"):
                        self._rpc("cp_registrar_copias_impressora", token, {"p_nome_impressora": nome,
                                  "p_contador_copias": extras.get("copias"), "p_marca": extras.get("marca")})
                    if extras.get("serial"):
                        self._rpc("cp_registrar_serial_impressora", token, {"p_nome_impressora": nome, "p_serial": extras["serial"]})
                except Exception as e:
                    logging.error(f"[leitura] '{nome}' ({ip}): {e}")
        return enviadas

    def impressoras_com_sync_pedido(self):
        token, id_empresa, _p, _e = self.sessao_qualquer()
        if not token:
            return []
        try:
            r = self.http.get(f"{self.supabase_url}/rest/v1/impressoras?id_empresa=eq.{id_empresa}"
                              f"&sincronizacao_solicitada_em=not.is.null&select=nome_impressora,ip", headers=self._h(token), timeout=10)
            if r.status_code == 200:
                return [(i.get("nome_impressora"), i.get("ip")) for i in r.json() if i.get("ip")]
        except Exception:
            pass
        return []

    # ------------------------------------------------------------------ atualização (tabela Linux)
    def versao_publicada_linux(self, formato):
        token, _e, _p, _m = self.sessao_qualquer()
        if not token:
            return None
        try:
            r = self.http.get(f"{self.supabase_url}/rest/v1/versoes_agente_linux?ativo=eq.true&formato=eq.{formato}"
                              f"&select=versao,url,sha256,url_assinatura&order=publicado_em.desc&limit=1",
                              headers=self._h(token), timeout=15)
            if r.status_code == 200 and r.json():
                return r.json()[0]
        except Exception:
            pass
        return None
