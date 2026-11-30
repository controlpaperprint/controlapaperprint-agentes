# -*- coding: utf-8 -*-
"""
Cliente IPP mínimo (RFC 8010/8011) para conversar com o CUPS local.

Só usa a biblioteca padrão do Python. Fala com o cupsd pelo socket local
(/run/cups/cups.sock) e se identifica com "PeerCred": o próprio kernel
informa ao CUPS qual usuário está do outro lado (SO_PEERCRED), então não há
senha nenhuma envolvida. O usuário do serviço (controlpaper) faz parte do
grupo de administração do CUPS (SystemGroup), e por isso enxerga o dono e o
nome dos trabalhos e pode liberar ou cancelar.
"""
import os
import pwd
import socket
import struct
import http.client

# ---------------------------------------------------------------- operações e tags
OP_PRINT_JOB = 0x0002
OP_CANCEL_JOB = 0x0008
OP_GET_JOB_ATTRIBUTES = 0x0009
OP_GET_JOBS = 0x000A
OP_HOLD_JOB = 0x000C
OP_RELEASE_JOB = 0x000D
OP_CUPS_GET_PRINTERS = 0x4002

TAG_OPERACAO, TAG_JOB, TAG_FIM, TAG_IMPRESSORA = 0x01, 0x02, 0x03, 0x04
TAG_INTEIRO, TAG_BOOLEANO, TAG_ENUM = 0x21, 0x22, 0x23
TAG_TEXTO, TAG_NOME, TAG_PALAVRA, TAG_URI = 0x41, 0x42, 0x44, 0x45
TAG_CHARSET, TAG_IDIOMA, TAG_MIME = 0x47, 0x48, 0x49
TAG_DATA = 0x31
TAG_COLECAO, TAG_FIM_COLECAO, TAG_MEMBRO = 0x34, 0x37, 0x4A

ESTADO_PENDENTE, ESTADO_RETIDO, ESTADO_PROCESSANDO = 3, 4, 5
ESTADO_PARADO, ESTADO_CANCELADO, ESTADO_ABORTADO, ESTADO_CONCLUIDO = 6, 7, 8, 9

SOCKETS_CUPS = ("/run/cups/cups.sock", "/var/run/cups/cups.sock")


class ErroIPP(Exception):
    def __init__(self, status, mensagem=""):
        super().__init__(f"IPP 0x{status:04x} {mensagem}".strip())
        self.status = status


# ---------------------------------------------------------------- codificação
def _valor(tag, valor):
    if tag in (TAG_INTEIRO, TAG_ENUM):
        return struct.pack(">i", int(valor))
    if tag == TAG_BOOLEANO:
        return b"\x01" if valor else b"\x00"
    return str(valor).encode("utf-8")


def _atributo(tag, nome, valores):
    if not isinstance(valores, (list, tuple)):
        valores = [valores]
    saida = b""
    for i, v in enumerate(valores):
        n = nome.encode("utf-8") if i == 0 else b""
        dado = _valor(tag, v)
        saida += struct.pack(">BH", tag, len(n)) + n + struct.pack(">H", len(dado)) + dado
    return saida


def montar_pedido(operacao, id_pedido, atributos_operacao, atributos_job=None):
    """atributos_*: lista de (tag, nome, valor_ou_lista)."""
    corpo = struct.pack(">BBHI", 2, 0, operacao, id_pedido)
    corpo += bytes([TAG_OPERACAO])
    corpo += _atributo(TAG_CHARSET, "attributes-charset", "utf-8")
    corpo += _atributo(TAG_IDIOMA, "attributes-natural-language", "en")
    for tag, nome, valor in atributos_operacao:
        corpo += _atributo(tag, nome, valor)
    if atributos_job:
        corpo += bytes([TAG_JOB])
        for tag, nome, valor in atributos_job:
            corpo += _atributo(tag, nome, valor)
    return corpo + bytes([TAG_FIM])


# ---------------------------------------------------------------- decodificação
def _decodificar(tag, dado):
    if tag in (TAG_INTEIRO, TAG_ENUM):
        return struct.unpack(">i", dado)[0] if len(dado) == 4 else None
    if tag == TAG_BOOLEANO:
        return dado[:1] == b"\x01"
    if tag == TAG_DATA:
        return dado.hex()
    if 0x40 <= tag <= 0x5F or tag in (0x35, 0x36):
        return dado.decode("utf-8", "replace")
    return dado


def ler_mensagem(dados):
    """Retorna (versao, codigo, id_pedido, grupos) onde grupos = [(tag, {nome: [valores]})].
    Entende também os arquivos de controle do CUPS (/var/spool/cups/cNNNNN), que usam o
    mesmo formato."""
    if len(dados) < 8:
        raise ValueError("mensagem IPP curta demais")
    versao = (dados[0], dados[1])
    codigo, id_pedido = struct.unpack(">HI", dados[2:8])
    pos, grupos, atual, ultimo_nome = 8, [], None, None
    pilha = []   # coleções em aberto: (dict, nome_do_membro_atual)
    while pos < len(dados):
        tag = dados[pos]
        pos += 1
        if tag < 0x10:   # delimitador de grupo
            if tag == TAG_FIM:
                break
            atual = {}
            grupos.append((tag, atual))
            continue
        if pos + 2 > len(dados):
            break
        tam_nome = struct.unpack(">H", dados[pos:pos + 2])[0]
        pos += 2
        nome = dados[pos:pos + tam_nome].decode("utf-8", "replace")
        pos += tam_nome
        tam_valor = struct.unpack(">H", dados[pos:pos + 2])[0]
        pos += 2
        bruto = dados[pos:pos + tam_valor]
        pos += tam_valor
        if atual is None:
            atual = {}
            grupos.append((TAG_OPERACAO, atual))
        # ---- coleções (media-col etc.): guardadas como dicionário
        if tag == TAG_COLECAO:
            nova = {}
            if pilha:
                col, membro = pilha[-1]
                col.setdefault(membro or "", []).append(nova)
            else:
                if nome:
                    ultimo_nome = nome
                atual.setdefault(ultimo_nome, []).append(nova)
            pilha.append([nova, None])
            continue
        if tag == TAG_FIM_COLECAO:
            if pilha:
                pilha.pop()
            continue
        if tag == TAG_MEMBRO and pilha:
            pilha[-1][1] = bruto.decode("utf-8", "replace")
            continue
        valor = _decodificar(tag, bruto)
        if pilha:
            col, membro = pilha[-1]
            col.setdefault(membro or "", []).append(valor)
            continue
        if nome:
            ultimo_nome = nome
        atual.setdefault(ultimo_nome, []).append(valor)
    return versao, codigo, id_pedido, grupos


def primeiro(attrs, nome, padrao=None):
    v = attrs.get(nome)
    return v[0] if v else padrao


# ---------------------------------------------------------------- transporte
class _ConexaoUnix(http.client.HTTPConnection):
    def __init__(self, caminho, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._caminho = caminho

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._caminho)
        self.sock = s


def usuario_atual():
    try:
        return pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        return str(os.geteuid())


class ClienteCups:
    def __init__(self, socket_cups=None, timeout=10, usuario=None):
        self.socket_cups = socket_cups or next((s for s in SOCKETS_CUPS if os.path.exists(s)), SOCKETS_CUPS[0])
        self.timeout = timeout
        self.usuario = usuario or usuario_atual()
        self._id = 0

    def _pedir(self, recurso, corpo):
        self._id = (self._id + 1) % 0x7FFFFFFF
        c = _ConexaoUnix(self.socket_cups, self.timeout)
        try:
            c.request("POST", recurso, body=corpo, headers={
                "Content-Type": "application/ipp",
                # PeerCred: o CUPS confere com o SO_PEERCRED do socket que este usuário é quem diz ser
                "Authorization": f"PeerCred {self.usuario}",
            })
            r = c.getresponse()
            dados = r.read()
            if r.status != 200:
                raise ErroIPP(0x0500 + r.status, f"HTTP {r.status}")
            return ler_mensagem(dados)
        finally:
            c.close()

    def operacao(self, op, recurso="/", atributos=None, atributos_job=None):
        self._id += 1
        corpo = montar_pedido(op, self._id, [(TAG_NOME, "requesting-user-name", self.usuario)] + list(atributos or []),
                              atributos_job)
        _, codigo, _, grupos = self._pedir(recurso, corpo)
        if codigo >= 0x0400:
            msg = ""
            for tag, attrs in grupos:
                if tag == TAG_OPERACAO:
                    msg = primeiro(attrs, "status-message", "") or ""
            raise ErroIPP(codigo, msg)
        return grupos

    # ------------------------------------------------------------ consultas
    def impressoras(self):
        grupos = self.operacao(OP_CUPS_GET_PRINTERS, "/", [
            (TAG_PALAVRA, "requested-attributes", ["printer-name", "device-uri", "printer-is-shared",
                                                   "job-hold-until-default", "printer-op-policy", "printer-uri-supported",
                                                   "printer-type", "printer-state", "printer-is-accepting-jobs"]),
        ])
        return [a for t, a in grupos if t == TAG_IMPRESSORA]

    def trabalhos_ativos(self):
        grupos = self.operacao(OP_GET_JOBS, "/", [
            (TAG_URI, "printer-uri", "ipp://localhost/"),
            (TAG_PALAVRA, "which-jobs", "not-completed"),
            (TAG_PALAVRA, "requested-attributes", ["job-id", "job-state", "job-state-reasons", "job-printer-uri",
                                                   "job-originating-user-name", "time-at-creation"]),
        ])
        return [a for t, a in grupos if t == TAG_JOB]

    def atributos_trabalho(self, id_trabalho):
        grupos = self.operacao(OP_GET_JOB_ATTRIBUTES, "/jobs", [
            (TAG_URI, "job-uri", f"ipp://localhost/jobs/{int(id_trabalho)}"),
            (TAG_PALAVRA, "requested-attributes", "all"),
        ])
        for t, a in grupos:
            if t == TAG_JOB:
                return a
        return {}

    # ------------------------------------------------------------ ações
    def liberar(self, id_trabalho):
        self.operacao(OP_RELEASE_JOB, "/jobs", [(TAG_URI, "job-uri", f"ipp://localhost/jobs/{int(id_trabalho)}")])

    def cancelar(self, id_trabalho):
        self.operacao(OP_CANCEL_JOB, "/jobs", [(TAG_URI, "job-uri", f"ipp://localhost/jobs/{int(id_trabalho)}")])
