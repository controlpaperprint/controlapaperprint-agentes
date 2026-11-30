# -*- coding: utf-8 -*-
"""
Control Paper - Agente Servidor: núcleo (regras, cache offline e fila de envio).

Este módulo NÃO depende do Windows: tudo o que é do Windows (fila de impressão,
DPAPI, serviço, bandeja) fica no agente_servidor.py. Assim as regras são
testadas em qualquer máquina, inclusive contra a API de verdade.

Como decide um trabalho que chegou na fila compartilhada do print server:
  1. PC de origem com o agente de estação ativo -> não controla (o agente da
     estação já controla e conta; evita contar duas vezes).
  2. Fila com "Sem controle" no portal -> libera sem contar.
  3. Online: pergunta à API (/api/agente-servidor/autorizar), que confere
     usuário, bloqueio, P&B/colorida, cota colorida e a cota com RESERVA.
  4. Offline (sem internet ou API fora): decide pelo cache da última
     sincronização, gastando só a RESERVA deste servidor. Cada servidor tem a
     própria reserva, então vários servidores offline nunca passam da cota.
     Passada a carência offline (padrão 72 h) sem sincronizar, vale a política
     do cliente (bloquear ou liberar e registrar).
  5. Todo trabalho liberado vira um log com id único (uuid) numa fila local;
     o envio repete até a API confirmar, e o banco ignora repetidos.
"""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone

log = logging.getLogger("agente_servidor")

TIPO_PB, TIPO_COR, TIPO_DESCONHECIDO = "pb", "cor", "desconhecido"

# Motivos aceitos pela tela "Impressões Bloqueadas" do portal (SQL 22 + SQL 28)
MOTIVOS_REGISTRAVEIS = {"sem_permissao_pb", "sem_permissao_cor", "cota_cor_esgotada",
                        "usuario_bloqueado", "cota_esgotada", "usuario_sem_vinculo"}

TEXTO_MOTIVO = {
    "cota_esgotada": "cota esgotada",
    "cota_cor_esgotada": "cota colorida esgotada",
    "sem_permissao_cor": "sem permissão para colorido",
    "sem_permissao_pb": "sem permissão para P&B",
    "usuario_bloqueado": "usuário bloqueado",
    "usuario_sem_vinculo": "usuário do Windows sem vínculo",
    "carencia_offline": "servidor sem sincronizar além da carência",
    "fila_nao_monitorada": "fila sem controle",
    "estacao_com_agente": "controlado pelo agente da estação",
    "sem_cache": "sem dados offline (liberado)",
    "cota_em_outro_servidor": "saldo reservado em outro servidor (aguardando)",
    "servidor_inativo": "servidor sem licença ativa (sem controle)",
}


def agora_iso():
    return datetime.now(timezone.utc).isoformat()


def login_limpo(valor):
    """'DOMINIO\\Joao.Silva' -> 'joao.silva' (mesma regra do banco)."""
    texto = re.sub(r"^.*\\", "", str(valor or "")).strip().lower()
    return texto[:104] or None


def maquina_limpa(valor):
    """'\\\\PC-RECEPCAO.empresa.local' -> 'PC-RECEPCAO'."""
    texto = str(valor or "").strip().lstrip("\\").split("\\")[0]
    return texto.split(".")[0].upper()[:150] or None


# ------------------------------------------------------------------------------
# API
# ------------------------------------------------------------------------------
class ErroRede(Exception):
    """Sem internet, tempo esgotado ou API fora do ar (5xx): decide offline."""


class ErroAcesso(Exception):
    """A API recusou (401/403/409). codigo = 'token_invalido', 'instalacao_bloqueada'..."""

    def __init__(self, codigo, mensagem="", status=0):
        super().__init__(mensagem or codigo)
        self.codigo = codigo
        self.mensagem = mensagem or codigo
        self.status = status


class ClienteApi:
    def __init__(self, base_url, segredo_agente, sessao=None, timeout=8, versao="0.0.0"):
        import requests  # importado aqui para o núcleo carregar sem a biblioteca nos testes de regra
        self.base = base_url.rstrip("/")
        self.segredo = segredo_agente
        self.timeout = timeout
        self.versao = versao
        self.sessao = sessao or requests.Session()
        self.sessao.headers.update({"User-Agent": f"ControlPaperAgenteServidor/{versao}"})
        self.token = None
        self._requests = requests

    def _post(self, rota, corpo, com_token=True, timeout=None):
        cab = {"Content-Type": "application/json"}
        if com_token:
            cab["Authorization"] = f"Bearer {self.token or ''}"
        else:
            cab["x-agent-secret"] = self.segredo
        try:
            r = self.sessao.post(f"{self.base}{rota}", json=corpo, headers=cab, timeout=timeout or self.timeout)
        except self._requests.RequestException as e:
            raise ErroRede(str(e)) from e
        if r.status_code >= 500 or r.status_code == 429:
            raise ErroRede(f"HTTP {r.status_code}")
        try:
            dados = r.json()
        except ValueError:
            dados = {}
        if r.status_code >= 400:
            raise ErroAcesso(dados.get("codigo") or f"http_{r.status_code}", dados.get("error") or "", r.status_code)
        return dados

    def registrar(self, chave, id_hd, id_mac, nome_maquina, ip, dominio):
        return self._post("/registrar", {"chave": chave, "id_hd": id_hd, "id_mac": id_mac, "nome_maquina": nome_maquina,
                                         "ip": ip, "versao": self.versao, "dominio": dominio}, com_token=False, timeout=20)

    def sincronizar(self, corpo):
        return self._post("/sincronizar", corpo, timeout=30)

    def autorizar(self, login, paginas, tipo, impressora):
        # Tempo curto: o usuário está esperando a impressão sair
        return self._post("/autorizar", {"login": login, "paginas": paginas, "tipo": tipo, "impressora": impressora}, timeout=5)

    def enviar_logs(self, logs, bloqueios):
        return self._post("/logs", {"logs": logs, "bloqueios": bloqueios}, timeout=30)

    def enviar_leituras(self, leituras):
        return self._post("/leituras", {"leituras": leituras}, timeout=30)

    def enviar_logs_e_cores(self, logs, bloqueios, cores):
        return self._post("/logs", {"logs": logs, "bloqueios": bloqueios, "cores": cores}, timeout=30)

    def enviar_ad(self, vinculos, usuarios_ad, erro=None):
        return self._post("/ad", {"vinculos": vinculos, "usuarios_ad": usuarios_ad, "erro": erro}, timeout=60)


# ------------------------------------------------------------------------------
# Armazenamento local (SQLite). Segredos passam pelo "cofre" (DPAPI no Windows).
# ------------------------------------------------------------------------------
class Armazem:
    def __init__(self, caminho, proteger, abrir):
        self.caminho = caminho
        self._proteger = proteger      # bytes -> str (DPAPI de máquina no Windows)
        self._abrir = abrir            # str -> bytes
        self._trava = threading.RLock()
        pasta = os.path.dirname(caminho)
        if pasta:
            os.makedirs(pasta, exist_ok=True)
        with self._conectar() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS config (chave TEXT PRIMARY KEY, valor TEXT);
                CREATE TABLE IF NOT EXISTS pendentes (id TEXT PRIMARY KEY, tipo TEXT NOT NULL, dados TEXT NOT NULL,
                                                      criado REAL NOT NULL, tentativas INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS historico (id TEXT PRIMARY KEY, quando TEXT, usuario TEXT, maquina TEXT,
                                                      impressora TEXT, documento TEXT, paginas INTEGER, decisao TEXT,
                                                      motivo TEXT, offline INTEGER);
            """)

    def _conectar(self):
        c = sqlite3.connect(self.caminho, timeout=10)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    # -- configuração simples
    def ler(self, chave, padrao=None):
        with self._trava, self._conectar() as c:
            linha = c.execute("SELECT valor FROM config WHERE chave = ?", (chave,)).fetchone()
        return linha[0] if linha else padrao

    def gravar(self, chave, valor):
        with self._trava, self._conectar() as c:
            if valor is None:
                c.execute("DELETE FROM config WHERE chave = ?", (chave,))
            else:
                c.execute("INSERT INTO config (chave, valor) VALUES (?, ?) ON CONFLICT(chave) DO UPDATE SET valor = excluded.valor",
                          (chave, str(valor)))

    # -- segredos (chave da licença, token, chave do HMAC)
    def ler_segredo(self, chave):
        valor = self.ler(chave)
        if not valor:
            return None
        try:
            return self._abrir(valor).decode("utf-8")
        except Exception as e:  # cofre de outra máquina / arquivo copiado
            log.error(f"Não foi possível abrir o segredo '{chave}' ({e}).")
            return None

    def gravar_segredo(self, chave, texto):
        self.gravar(chave, self._proteger(texto.encode("utf-8")) if texto else None)

    # -- fila de envio
    def enfileirar(self, tipo, dados):
        with self._trava, self._conectar() as c:
            c.execute("INSERT OR IGNORE INTO pendentes (id, tipo, dados, criado) VALUES (?, ?, ?, ?)",
                      (dados["id"], tipo, json.dumps(dados, ensure_ascii=False), time.time()))

    def pendentes(self, limite=200):
        with self._trava, self._conectar() as c:
            linhas = c.execute("SELECT id, tipo, dados FROM pendentes ORDER BY criado LIMIT ?", (limite,)).fetchall()
        return [(i, t, json.loads(d)) for i, t, d in linhas]

    def podar_pendentes(self, tipo, idade_s):
        with self._trava, self._conectar() as c:
            c.execute("DELETE FROM pendentes WHERE tipo = ? AND criado < ?", (tipo, time.time() - idade_s))

    def remover_pendentes(self, ids):
        if not ids:
            return
        with self._trava, self._conectar() as c:
            c.executemany("DELETE FROM pendentes WHERE id = ?", [(i,) for i in ids])

    def total_pendentes(self):
        with self._trava, self._conectar() as c:
            return c.execute("SELECT count(*) FROM pendentes").fetchone()[0]

    # -- histórico (tela da bandeja)
    def registrar_historico(self, item):
        with self._trava, self._conectar() as c:
            c.execute("INSERT OR REPLACE INTO historico VALUES (?,?,?,?,?,?,?,?,?,?)",
                      (item["id"], item["quando"], item.get("usuario"), item.get("maquina"), item.get("impressora"),
                       item.get("documento"), item.get("paginas"), item["decisao"], item.get("motivo"), 1 if item.get("offline") else 0))
            c.execute("DELETE FROM historico WHERE id NOT IN (SELECT id FROM historico ORDER BY quando DESC LIMIT 500)")

    def historico(self, limite=30):
        with self._trava, self._conectar() as c:
            linhas = c.execute("SELECT quando, usuario, maquina, impressora, documento, paginas, decisao, motivo, offline "
                               "FROM historico ORDER BY quando DESC LIMIT ?", (limite,)).fetchall()
        campos = ("quando", "usuario", "maquina", "impressora", "documento", "paginas", "decisao", "motivo", "offline")
        return [dict(zip(campos, l)) for l in linhas]


# ------------------------------------------------------------------------------
# Núcleo
# ------------------------------------------------------------------------------
class Decisao:
    def __init__(self, liberar, motivo=None, id_perfil=None, email=None, contar=True, offline=False, mensagem=None, aguardar=False):
        self.liberar = liberar
        self.aguardar = aguardar        # saldo reservado em outro servidor: segurar pausado e tentar de novo
        self.motivo = motivo
        self.id_perfil = id_perfil
        self.email = email
        self.contar = contar
        self.offline = offline
        self.mensagem = mensagem

    def __repr__(self):
        return f"Decisao({'liberar' if self.liberar else 'bloquear'}, {self.motivo}, offline={self.offline})"


class Nucleo:
    INTERVALO_SINC = 300          # 5 min
    VALIDADE_CACHE_PADRAO_H = 72

    def __init__(self, armazem, api, identidade, relogio=time.time, ao_mudar_estado=None):
        """identidade: dict com id_hd, id_mac, nome_maquina, ip, dominio (desta máquina)."""
        self.armazem = armazem
        self.api = api
        self.identidade = identidade
        self.relogio = relogio
        self._trava = threading.RLock()
        self._ao_mudar_estado = ao_mudar_estado
        self.cache = None
        self.online = False
        self.inativo_motivo = None      # licença inativa / servidor bloqueado: não controla
        self.ultimo_erro = None
        self._chave_hmac = None
        self.api.token = armazem.ler_segredo("token")
        self._carregar_cache()

    # ------------------------------------------------------------------ estado
    @property
    def registrado(self):
        return bool(self.api.token)

    def estado(self):
        c = self.cache or {}
        return {
            "versao": self.api.versao, "registrado": self.registrado, "online": self.online,
            "empresa": self.armazem.ler("empresa") or c.get("empresa"), "id_instalacao": self.armazem.ler("id_instalacao"),
            "ultima_sincronizacao": self.armazem.ler("ultima_sinc_iso"), "offline_desde": self.armazem.ler("offline_desde_iso"),
            "inativo": self.inativo_motivo, "ultimo_erro": self.ultimo_erro, "pendentes": self.armazem.total_pendentes(),
            "usuarios": len(c.get("usuarios") or []), "filas": c.get("filas") or [],
            "servidores_ativos": c.get("servidores_ativos"), "atualizado_em": agora_iso(),
        }

    def _avisar(self):
        if self._ao_mudar_estado:
            try:
                self._ao_mudar_estado(self.estado())
            except Exception as e:
                log.warning(f"Falha ao gravar o estado para a bandeja: {e}")

    # ------------------------------------------------------------------ cache assinado
    def _chave(self):
        if self._chave_hmac is None:
            k = self.armazem.ler_segredo("chave_hmac")
            if not k:
                k = secrets.token_hex(32)
                self.armazem.gravar_segredo("chave_hmac", k)
            self._chave_hmac = k.encode()
        return self._chave_hmac

    def _assinatura(self, texto):
        return hmac.new(self._chave(), texto.encode("utf-8"), hashlib.sha256).hexdigest()

    def _salvar_cache(self):
        texto = json.dumps(self.cache, ensure_ascii=False, sort_keys=True)
        self.armazem.gravar("cache", base64.b64encode(texto.encode("utf-8")).decode())
        self.armazem.gravar("cache_assinatura", self._assinatura(texto))

    def _carregar_cache(self):
        bruto = self.armazem.ler("cache")
        if not bruto:
            return
        try:
            texto = base64.b64decode(bruto).decode("utf-8")
            if not hmac.compare_digest(self._assinatura(texto), self.armazem.ler("cache_assinatura") or ""):
                log.error("Cache offline com assinatura inválida (alterado fora do agente). Ignorado até a próxima sincronização.")
                return
            self.cache = json.loads(texto)
        except Exception as e:
            log.error(f"Cache offline ilegível: {e}")

    # ------------------------------------------------------------------ registro
    def recarregar_token(self):
        """O registro pode ser feito por outro processo (instalador ou bandeja) com o
        serviço já rodando: pega o token novo do armazém. True = mudou."""
        atual = self.armazem.ler_segredo("token")
        if atual and atual != self.api.token:
            self.api.token = atual
            self.inativo_motivo = None
            log.info("Token novo encontrado (registro feito pelo instalador ou pela bandeja).")
            return True
        return False

    def registrar(self, chave):
        chave = (chave or "").strip()
        r = self.api.registrar(chave, self.identidade["id_hd"], self.identidade["id_mac"], self.identidade.get("nome_maquina"),
                               self.identidade.get("ip"), self.identidade.get("dominio"))
        self.api.token = r["token"]
        self.armazem.gravar_segredo("token", r["token"])
        self.armazem.gravar_segredo("chave_licenca", chave)
        self.armazem.gravar("id_instalacao", r.get("id_instalacao"))
        self.armazem.gravar("empresa", r.get("empresa"))
        self.inativo_motivo = None
        log.info(f"Servidor registrado para {r.get('empresa')} (instalação {r.get('id_instalacao')}).")
        self._avisar()
        return r

    def _com_token(self, funcao):
        """Chama a API; token revogado -> registra de novo com a chave guardada e repete uma vez."""
        try:
            return funcao()
        except ErroAcesso as e:
            if e.codigo != "token_invalido":
                raise
            chave = self.armazem.ler_segredo("chave_licenca")
            if not chave:
                raise
            log.warning("Token recusado: registrando o servidor de novo com a chave guardada.")
            self.registrar(chave)
            return funcao()

    def _tratar_acesso(self, e):
        self.ultimo_erro = e.mensagem
        if e.codigo in ("instalacao_bloqueada", "licenca_inativa", "contrato_outsourcing_vencido", "licenca_invalida", "token_invalido"):
            if self.inativo_motivo != e.codigo:
                log.error(f"Servidor sem controle de impressão: {e.mensagem}")
            self.inativo_motivo = e.codigo
        self._avisar()

    # ------------------------------------------------------------------ offline
    def _marcar_offline(self, erro):
        if self.online or not self.armazem.ler("offline_desde"):
            log.warning(f"Sem comunicação com a API ({erro}). Decidindo pelo cache offline.")
        self.online = False
        self.ultimo_erro = str(erro)
        if not self.armazem.ler("offline_desde"):
            self.armazem.gravar("offline_desde", self.relogio())
            self.armazem.gravar("offline_desde_iso", agora_iso())
        self._avisar()

    def _cache_valido(self):
        if not self.cache:
            return False
        ultima = float(self.armazem.ler("ultima_sinc", 0) or 0)
        horas = float(self.cache.get("carencia_offline_horas") or self.VALIDADE_CACHE_PADRAO_H)
        return self.relogio() - ultima <= horas * 3600

    # ------------------------------------------------------------------ sincronização
    def sincronizar(self, filas=None):
        """Envia pendências, sinal de vida e filas; recebe usuários, cotas e reservas."""
        if not self.registrado:
            return False
        try:
            self.enviar_pendentes()
            corpo = {"versao": self.api.versao, "ip": self.identidade.get("ip")}
            if filas is not None:
                corpo["filas"] = filas
            desde = self.armazem.ler("offline_desde_iso")
            if desde:
                corpo["offline_inicio"], corpo["offline_fim"] = desde, agora_iso()
            dados = self._com_token(lambda: self.api.sincronizar(corpo))
        except ErroRede as e:
            self._marcar_offline(e)
            return False
        except ErroAcesso as e:
            self._tratar_acesso(e)
            return False
        with self._trava:
            self.cache = {k: dados.get(k) for k in ("usuarios", "filas", "maquinas_com_agente", "politica_sem_vinculo",
                                                    "carencia_offline_horas", "servidores_ativos", "empresa", "servidor_em",
                                                    "ad_automatico", "ad_em", "emails_portal")}
            self._indexar()
            self._salvar_cache()
        if self.armazem.ler("offline_desde"):
            log.info(f"Conexão restabelecida (offline desde {self.armazem.ler('offline_desde_iso')}).")
        self.armazem.gravar("offline_desde", None)
        self.armazem.gravar("offline_desde_iso", None)
        self.armazem.gravar("ultima_sinc", self.relogio())
        self.armazem.gravar("ultima_sinc_iso", agora_iso())
        self.armazem.gravar("empresa", dados.get("empresa"))
        self.online, self.inativo_motivo, self.ultimo_erro = True, None, None
        log.info(f"Sincronizado: {len(self.cache.get('usuarios') or [])} usuário(s), "
                 f"{len(self.cache.get('filas') or [])} fila(s), {self.cache.get('servidores_ativos')} servidor(es) ativo(s).")
        self._avisar()
        return True

    def _indexar(self):
        self._por_login = {}
        for u in (self.cache or {}).get("usuarios") or []:
            for l in u.get("logins") or []:
                self._por_login.setdefault(login_limpo(l), u)
        self._filas = {f["nome"]: bool(f.get("monitorada", True)) for f in (self.cache or {}).get("filas") or []}
        self._maquinas = {maquina_limpa(m) for m in (self.cache or {}).get("maquinas_com_agente") or []}

    def _usuario(self, login):
        if not hasattr(self, "_por_login"):
            self._indexar()
        return self._por_login.get(login_limpo(login))

    # ------------------------------------------------------------------ decisão
    def deve_controlar(self, fila, maquina_origem):
        """False = deixa a fila seguir sem pausar (sem licença ativa, ou PC com o agente de estação)."""
        if not self.registrado or self.inativo_motivo:
            return False
        if self.cache is None:
            return True
        if not hasattr(self, "_maquinas"):
            self._indexar()
        if self._filas.get(fila) is False:          # "Sem controle" no portal: nem pausa
            return False
        return maquina_limpa(maquina_origem) not in self._maquinas

    def decidir(self, trabalho):
        """trabalho: dict com login, maquina_origem, impressora, documento, paginas, tipo (pb/cor/desconhecido)."""
        paginas = max(int(trabalho.get("paginas") or 1), 1)
        tipo = trabalho.get("tipo") or TIPO_DESCONHECIDO
        if self.cache is not None:
            if not hasattr(self, "_filas"):
                self._indexar()
            if self._filas.get(trabalho.get("impressora")) is False:
                return Decisao(True, "fila_nao_monitorada", contar=False)
        try:
            r = self._com_token(lambda: self.api.autorizar(trabalho.get("login"), paginas, tipo, trabalho.get("impressora")))
            if not self.online:
                self.online = True
                self._avisar()
            d = Decisao(r.get("decisao") == "liberar", r.get("motivo"), r.get("id_perfil"), r.get("email"),
                        contar=r.get("contar", True), offline=False, mensagem=r.get("mensagem"),
                        aguardar=r.get("decisao") == "aguardar")
            if d.liberar and d.contar and d.id_perfil:
                self._consumir_local(d.id_perfil, paginas, tipo)
            return d
        except ErroRede as e:
            self._marcar_offline(e)
            return self._decidir_offline(trabalho, paginas, tipo)
        except ErroAcesso as e:
            self._tratar_acesso(e)
            return Decisao(True, "servidor_inativo", contar=False)

    def _decidir_offline(self, trabalho, paginas, tipo):
        with self._trava:
            if not self.cache:
                # Nunca sincronizou: não para a empresa; registra para contar quando voltar
                return Decisao(True, "sem_cache", contar=True, offline=True)
            politica = self.cache.get("politica_sem_vinculo") or "bloquear"
            if not self._cache_valido():
                return Decisao(politica == "liberar", "carencia_offline", contar=politica == "liberar", offline=True)
            u = self._usuario(trabalho.get("login"))
            if not u:
                return Decisao(politica == "liberar", "usuario_sem_vinculo", contar=politica == "liberar", offline=True)
            base = dict(id_perfil=u.get("id"), email=u.get("email"), offline=True)
            if u.get("bloqueado"):
                return Decisao(False, "usuario_bloqueado", mensagem=u.get("mensagem"), **base)
            if tipo == TIPO_COR and not u.get("permite_cor", True):
                return Decisao(False, "sem_permissao_cor", **base)
            if tipo == TIPO_PB and not u.get("permite_pb", True):
                return Decisao(False, "sem_permissao_pb", **base)
            if tipo == TIPO_COR and u.get("cor_restante") is not None and int(u["cor_restante"]) < paginas:
                return Decisao(False, "cota_cor_esgotada", **base)
            # Só a reserva DESTE servidor: com vários servidores offline a soma nunca passa da cota
            if int(u.get("reserva") or 0) < paginas:
                return Decisao(False, "cota_esgotada", **base)
            self._consumir_local(u.get("id"), paginas, tipo)
            return Decisao(True, None, **base)

    def _consumir_local(self, id_perfil, paginas, tipo):
        with self._trava:
            for u in (self.cache or {}).get("usuarios") or []:
                if u.get("id") == id_perfil:
                    u["reserva"] = max(int(u.get("reserva") or 0) - paginas, 0)
                    u["saldo"] = max(int(u.get("saldo") or 0) - paginas, 0)
                    if tipo == TIPO_COR and u.get("cor_restante") is not None:
                        u["cor_restante"] = max(int(u["cor_restante"]) - paginas, 0)
                    break
            if self.cache:
                self._salvar_cache()

    # ------------------------------------------------------------------ registro do trabalho
    @staticmethod
    def novo_id():
        return str(uuid.uuid4())

    def registrar_trabalho(self, trabalho, decisao, ident=None):
        """Guarda o log (liberado) ou o bloqueio na fila de envio e no histórico local.
        ident: id do log já reservado (a medição de cor pela rede usa o mesmo id)."""
        ident = ident or self.novo_id()
        quando = trabalho.get("quando") or agora_iso()
        paginas = max(int(trabalho.get("paginas") or 1), 1)
        comum = {"id": ident, "quando": quando, "login": login_limpo(trabalho.get("login")), "id_perfil": decisao.id_perfil,
                 "impressora": trabalho.get("impressora"), "documento": (trabalho.get("documento") or "")[:500],
                 "paginas": paginas, "maquina_origem": maquina_limpa(trabalho.get("maquina_origem")),
                 "dominio": trabalho.get("dominio"), "ip_impressora": trabalho.get("ip_impressora")}
        if decisao.liberar and decisao.contar:
            log_item = dict(comum, contar=True)
            if trabalho.get("tipo") == TIPO_COR:
                log_item["paginas_color"] = paginas
            elif trabalho.get("tipo") == TIPO_PB:
                log_item["paginas_color"] = 0
            self.armazem.enfileirar("log", log_item)
        elif not decisao.liberar and decisao.motivo in MOTIVOS_REGISTRAVEIS:
            self.armazem.enfileirar("bloqueio", dict(comum, motivo=decisao.motivo, tipo=trabalho.get("tipo") or TIPO_DESCONHECIDO))
        self.armazem.registrar_historico({
            "id": ident, "quando": quando, "usuario": decisao.email or login_limpo(trabalho.get("login")),
            "maquina": comum["maquina_origem"], "impressora": trabalho.get("impressora"), "documento": comum["documento"],
            "paginas": paginas, "decisao": "liberado" if decisao.liberar else "bloqueado",
            "motivo": TEXTO_MOTIVO.get(decisao.motivo, decisao.motivo), "offline": decisao.offline})
        return ident

    def enviar_pendentes(self):
        """Envia a fila local em lotes; só apaga o que a API confirmou. Retorna quantos saíram."""
        if not self.registrado:
            return 0
        enviados = 0
        for _ in range(50):   # no máximo 10 mil por rodada
            lote = self.armazem.pendentes(200)
            if not lote:
                break
            logs = [d for _, t, d in lote if t == "log"]
            bloqueios = [d for _, t, d in lote if t == "bloqueio"]
            cores = [{"id": d["id_log"], "paginas_pb": d["paginas_pb"], "paginas_color": d["paginas_color"]} for _, t, d in lote if t == "cor"]
            try:
                if cores:
                    self._com_token(lambda: self.api.enviar_logs_e_cores(logs, bloqueios, cores))
                else:
                    self._com_token(lambda: self.api.enviar_logs(logs, bloqueios))
            except ErroRede as e:
                self._marcar_offline(e)
                break
            except ErroAcesso as e:
                self._tratar_acesso(e)
                break
            self.armazem.remover_pendentes([i for i, _, _ in lote])
            enviados += len(lote)
        if enviados:
            log.info(f"{enviados} registro(s) enviados ao portal.")
            self._avisar()
        return enviados

    # ------------------------------------------------------------------ cor medida pela rede
    def registrar_cor(self, id_log, paginas_pb, paginas_color):
        """Resultado da medição SNMP: vai na fila e corrige o log no portal (até 3 dias)."""
        self.armazem.podar_pendentes("cor", 3 * 86400)
        self.armazem.enfileirar("cor", {"id": "cor:" + id_log, "id_log": id_log,
                                        "paginas_pb": int(paginas_pb), "paginas_color": int(paginas_color)})

    # ------------------------------------------------------------------ leitura do AD
    def ad_ligado(self):
        return bool((self.cache or {}).get("ad_automatico")) and self.registrado and not self.inativo_motivo

    def enviar_ad(self, usuarios_ad, erro=None):
        """usuarios_ad = [{"login","mail","upn"}] lidos do AD. Só segue para o portal quem
        já é usuário do cliente (LGPD: o resto do AD não sai do servidor)."""
        vinculos = cruzar_ad(usuarios_ad, (self.cache or {}).get("emails_portal") or [])
        try:
            r = self._com_token(lambda: self.api.enviar_ad(vinculos, len(usuarios_ad or []), erro))
        except ErroRede as e:
            self._marcar_offline(e)
            return None
        except ErroAcesso as e:
            self._tratar_acesso(e)
            return None
        log.info(f"[AD] {len(usuarios_ad or [])} usuário(s) no AD, {len(vinculos)} do portal encontrados: {r}")
        return r


def cruzar_ad(usuarios_ad, emails_portal):
    """Pares e-mail -> login só para os e-mails que já existem no portal (mail ou UPN)."""
    portal = {str(e).strip().lower() for e in emails_portal or [] if e}
    vinculos, vistos = [], set()
    for u in usuarios_ad or []:
        login = login_limpo(u.get("login"))
        if not login:
            continue
        for campo in ("mail", "upn"):
            email = str(u.get(campo) or "").strip().lower()
            if email and email in portal and email not in vistos:
                vinculos.append({"email": email, "login": login})
                vistos.add(email)
                break
    return vinculos
