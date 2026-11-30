# -*- coding: utf-8 -*-
"""
ControlPaper 1.2.0 - Política de impressão (Etapa 3).

Decide se um trabalho pode sair, com o que o portal definiu:
  - máquina bloqueada / usuário bloqueado (menu Instalações);
  - permissão P&B / Colorida do usuário (SQL 12);
  - cota colorida do mês do grupo (SQL 13).

Este módulo NÃO fala com a rede nem com o Windows: recebe os dados prontos.
Assim a regra é testada fora do Windows e o agente_windows.py só faz a ligação.

Cor do trabalho: vem do DEVMODE da fila do Windows (o que o programa pediu ao
imprimir: "Cor" ou "Preto e branco"). É do spooler, não de um driver
específico. Quando o Windows não informa, o trabalho é tratado como
"desconhecido": imprime normalmente e a medição pela rede (1.1.1) conta as
páginas coloridas depois - decisão aprovada na Etapa 3.
"""
import json
import math
import sqlite3
import hmac
import hashlib
from datetime import datetime, timezone

DM_COLOR = 0x00000800          # dmFields: o campo dmColor foi preenchido
DMCOLOR_MONOCHROME = 1
DMCOLOR_COLOR = 2

TIPO_PB, TIPO_COR, TIPO_DESCONHECIDO = "pb", "cor", "desconhecido"

MOTIVO_MAQUINA = "maquina_bloqueada"
MOTIVO_USUARIO = "usuario_bloqueado"
MOTIVO_SEM_PB = "sem_permissao_pb"
MOTIVO_SEM_COR = "sem_permissao_cor"
MOTIVO_COTA_COR = "cota_cor_esgotada"

MENSAGENS = {
    MOTIVO_MAQUINA: "Impressão bloqueada neste computador.",
    MOTIVO_USUARIO: "Sua impressão está bloqueada.",
    MOTIVO_SEM_PB: "Seu perfil não permite impressão P&B.",
    MOTIVO_SEM_COR: "Seu perfil não permite impressão Colorida. Imprima em Preto e branco.",
    MOTIVO_COTA_COR: "Sua cota colorida do mês acabou. Imprima em Preto e branco.",
}

# Sem política conhecida (SQL 14 não aplicado, nunca sincronizou): tudo como na 1.1.1.
POLITICA_LIBERADA = {
    "permite_pb": True, "permite_cor": True,
    "usuario_bloqueado": False, "mensagem_usuario": None,
    "maquina_bloqueada": False, "mensagem_maquina": None,
    "cota_cor_limite": None, "cota_cor_modo": "usuario", "cota_cor_usadas": 0, "cota_cor_restante": None,
}


# ------------------------------------------------------------------------------
# Cor do trabalho
# ------------------------------------------------------------------------------
def _ler(obj, nome):
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(nome)
    return getattr(obj, nome, None)


def cor_do_job(info_job):
    """info_job = win32print.GetJob(handle, job_id, 2). Retorna 'pb', 'cor' ou 'desconhecido'."""
    try:
        devmode = _ler(info_job, "pDevMode")
        if devmode is None:
            return TIPO_DESCONHECIDO
        campos = _ler(devmode, "Fields")
        cor = _ler(devmode, "Color")
        if campos is not None and not (int(campos) & DM_COLOR):
            return TIPO_DESCONHECIDO
        if cor == DMCOLOR_COLOR:
            return TIPO_COR
        if cor == DMCOLOR_MONOCHROME:
            return TIPO_PB
    except Exception:
        pass
    return TIPO_DESCONHECIDO


# ------------------------------------------------------------------------------
# Regra
# ------------------------------------------------------------------------------
def normalizar(politica):
    """Junta com os valores padrão e corrige tipos (o que vem do servidor/cache)."""
    p = dict(POLITICA_LIBERADA)
    for chave, valor in (politica or {}).items():
        if chave in p:
            p[chave] = valor
    p["permite_pb"] = p["permite_pb"] is not False
    p["permite_cor"] = p["permite_cor"] is not False
    p["usuario_bloqueado"] = p["usuario_bloqueado"] is True
    p["maquina_bloqueada"] = p["maquina_bloqueada"] is True
    for chave in ("cota_cor_limite", "cota_cor_restante"):
        try:
            p[chave] = None if p[chave] is None else max(int(p[chave]), 0)
        except (TypeError, ValueError):
            p[chave] = None
    try:
        p["cota_cor_usadas"] = max(int(p["cota_cor_usadas"] or 0), 0)
    except (TypeError, ValueError):
        p["cota_cor_usadas"] = 0
    return p


def _mensagem(motivo, extra=None):
    base = MENSAGENS[motivo]
    extra = (extra or "").strip()
    return f"{base} {extra}" if extra else base


def avaliar(politica, tipo, paginas):
    """Retorna (permitido, motivo, mensagem, aviso).
    aviso = texto de alerta da cota colorida (restam <= 10%), ou None."""
    p = normalizar(politica)
    paginas = max(int(paginas or 1), 1)

    if p["maquina_bloqueada"]:
        return False, MOTIVO_MAQUINA, _mensagem(MOTIVO_MAQUINA, p["mensagem_maquina"]), None
    if p["usuario_bloqueado"]:
        return False, MOTIVO_USUARIO, _mensagem(MOTIVO_USUARIO, p["mensagem_usuario"]), None

    if tipo == TIPO_PB and not p["permite_pb"]:
        return False, MOTIVO_SEM_PB, _mensagem(MOTIVO_SEM_PB), None
    if tipo == TIPO_COR and not p["permite_cor"]:
        return False, MOTIVO_SEM_COR, _mensagem(MOTIVO_SEM_COR), None
    if tipo == TIPO_DESCONHECIDO and not p["permite_pb"] and not p["permite_cor"]:
        # Sem nenhuma das duas, não importa a cor: nada sai.
        return False, MOTIVO_SEM_PB, "Seu perfil não permite imprimir.", None

    aviso = None
    if tipo == TIPO_COR and p["cota_cor_limite"] is not None:
        restante = p["cota_cor_restante"] if p["cota_cor_restante"] is not None else p["cota_cor_limite"]
        if paginas > restante:
            extra = (f"Restam {restante} página(s) colorida(s) e o documento tem {paginas}."
                     if restante > 0 else "")
            return False, MOTIVO_COTA_COR, _mensagem(MOTIVO_COTA_COR, extra), None
        sobra = restante - paginas
        limiar = max(math.ceil(p["cota_cor_limite"] * 0.10), 1)
        if p["cota_cor_limite"] > 0 and sobra <= limiar:
            aviso = (f"Restam {sobra} página(s) colorida(s) este mês."
                     if sobra > 0 else "Esta foi sua última página colorida do mês.")
    return True, None, None, aviso


# ------------------------------------------------------------------------------
# Cache local assinado (vale offline). Ninguém se desbloqueia editando o banco
# local: a assinatura HMAC (chave da máquina, a mesma do saldo de cota) não bate
# e o agente passa a usar a política RESTRITIVA (sem colorida).
# ------------------------------------------------------------------------------
POLITICA_ADULTERADA = dict(POLITICA_LIBERADA, permite_cor=False)


class CachePolitica:
    def __init__(self, conectar, chave_hmac):
        """conectar(): devolve uma conexão sqlite3; chave_hmac(): bytes."""
        self._conectar = conectar
        self._chave = chave_hmac

    def inicializar(self):
        with self._conectar() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS politica_cache (
                                chave TEXT PRIMARY KEY, dados TEXT NOT NULL,
                                assinatura TEXT NOT NULL, atualizado_em TEXT NOT NULL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS bloqueios_pendentes (
                                id TEXT PRIMARY KEY, id_perfil TEXT, dados TEXT NOT NULL,
                                criado_em TEXT NOT NULL, tentativas INTEGER NOT NULL DEFAULT 0)""")
            conn.commit()

    def _assinar(self, chave, dados_json):
        return hmac.new(self._chave(), f"{chave}|{dados_json}".encode("utf-8"), hashlib.sha256).hexdigest()

    def gravar(self, email, politica):
        chave = f"usuario:{(email or '').lower()}"
        dados = json.dumps(normalizar(politica), sort_keys=True, ensure_ascii=False)
        with self._conectar() as conn:
            conn.execute("""INSERT INTO politica_cache (chave, dados, assinatura, atualizado_em) VALUES (?, ?, ?, ?)
                            ON CONFLICT(chave) DO UPDATE SET dados = excluded.dados,
                              assinatura = excluded.assinatura, atualizado_em = excluded.atualizado_em""",
                         (chave, dados, self._assinar(chave, dados), datetime.now(timezone.utc).isoformat()))
            conn.commit()

    def ler(self, email):
        """Política guardada deste usuário, ou None se nunca sincronizou.
        Assinatura inválida = alguém mexeu no arquivo: devolve a restritiva."""
        chave = f"usuario:{(email or '').lower()}"
        with self._conectar() as conn:
            linha = conn.execute("SELECT dados, assinatura FROM politica_cache WHERE chave = ?", (chave,)).fetchone()
        if not linha:
            return None
        dados, assinatura = linha[0], linha[1]
        if not hmac.compare_digest(self._assinar(chave, dados), assinatura or ""):
            return dict(POLITICA_ADULTERADA)
        try:
            return normalizar(json.loads(dados))
        except ValueError:
            return dict(POLITICA_ADULTERADA)

    def consumir_cor(self, email, paginas):
        """Impressão colorida liberada: desconta da cota guardada (vale offline
        até a próxima sincronização trazer o número do servidor)."""
        p = self.ler(email)
        if not p or p.get("cota_cor_limite") is None:
            return
        restante = p["cota_cor_restante"] if p["cota_cor_restante"] is not None else p["cota_cor_limite"]
        p["cota_cor_restante"] = max(restante - max(int(paginas or 0), 0), 0)
        p["cota_cor_usadas"] = (p.get("cota_cor_usadas") or 0) + max(int(paginas or 0), 0)
        self.gravar(email, p)

    # ---- bloqueios a enviar ao portal ----
    def enfileirar_bloqueio(self, id_perfil, registro):
        with self._conectar() as conn:
            conn.execute("INSERT OR IGNORE INTO bloqueios_pendentes (id, id_perfil, dados, criado_em) VALUES (?, ?, ?, ?)",
                         (registro["id"], id_perfil, json.dumps(registro, ensure_ascii=False),
                          datetime.now(timezone.utc).isoformat()))
            # Guarda no máximo 500 (um PC desligado da rede por meses não enche o disco)
            conn.execute("""DELETE FROM bloqueios_pendentes WHERE id NOT IN
                            (SELECT id FROM bloqueios_pendentes ORDER BY criado_em DESC LIMIT 500)""")
            conn.commit()

    def bloqueios_pendentes(self, limite=50):
        with self._conectar() as conn:
            return [(r[0], r[1], json.loads(r[2])) for r in conn.execute(
                "SELECT id, id_perfil, dados FROM bloqueios_pendentes ORDER BY criado_em LIMIT ?", (limite,))]

    def remover_bloqueio(self, id_registro):
        with self._conectar() as conn:
            conn.execute("DELETE FROM bloqueios_pendentes WHERE id = ?", (id_registro,))
            conn.commit()


def montar_registro_bloqueio(id_registro, email, nome_maquina, impressora, documento, paginas, tipo, motivo):
    return {
        "id": id_registro,
        "username": (email or "").lower(),
        "nome_maquina": (nome_maquina or "")[:150],
        "impressora": (impressora or "")[:255],
        "documento": (str(documento) if documento else "")[:255],
        "paginas": max(int(paginas or 0), 0),
        "tipo": tipo if tipo in (TIPO_PB, TIPO_COR) else TIPO_DESCONHECIDO,
        "motivo": motivo,
        "ocorrido_em": datetime.now(timezone.utc).isoformat(),
    }


# ------------------------------------------------------------------------------
# Atualização pedida pelo portal: "agora" ou "noite" (das 19h às 6h)
# ------------------------------------------------------------------------------
def deve_atualizar_agora(modo, hora_local):
    if modo == "agora":
        return True
    if modo == "noite":
        return hora_local >= 19 or hora_local < 6
    return False
