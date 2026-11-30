# -*- coding: utf-8 -*-
"""
Conversa entre o serviço (sem tela) e o app da sessão de cada usuário (bandeja,
login, avisos), por um socket local (/run/controlpaper/sessao.sock).

Segurança:
  - O kernel informa ao serviço o UID de quem conectou (SO_PEERCRED). O app não
    consegue se passar por outro usuário do Linux.
  - Um pedido de login de um trabalho só vai para o app DO DONO do trabalho.
  - Mensagens em JSON por linha, com tamanho máximo; o serviço nunca executa nada
    que venha do app, só responde às operações conhecidas abaixo.

Operações do app -> serviço:
  ola | estado | login {email, senha} | logout {email, senha} |
  monitoramento {ativar, email, senha} | historico | sobre | verificar_atualizacao |
  resposta {id, email?, senha?, cancelar?}
Eventos do serviço -> app:
  pedir_login {id, documento, impressora, paginas, mensagem} | aviso {mensagem, sucesso}
"""
import os
import pwd
import json
import socket
import struct
import logging
import threading
import queue
import uuid

TAMANHO_MAXIMO = 64 * 1024


def credenciais_do_par(conexao):
    dados = conexao.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    pid, uid, gid = struct.unpack("3i", dados)
    return pid, uid, gid


def nome_do_uid(uid):
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None


class _Cliente:
    def __init__(self, conexao, uid, usuario):
        self.conexao = conexao
        self.uid = uid
        self.usuario = usuario
        self.trava = threading.Lock()
        self.respostas = {}

    def enviar(self, objeto):
        dados = (json.dumps(objeto, ensure_ascii=False) + "\n").encode("utf-8")
        with self.trava:
            self.conexao.sendall(dados)


class ServidorSessao:
    def __init__(self, caminho, tratar_operacao):
        """tratar_operacao(usuario_linux, op, dados) -> dict de resposta."""
        self.caminho = caminho
        self.tratar_operacao = tratar_operacao
        self.clientes = []
        self.trava = threading.Lock()
        self._esperas = {}
        self._sock = None

    def iniciar(self):
        os.makedirs(os.path.dirname(self.caminho), exist_ok=True)
        try:
            os.unlink(self.caminho)
        except FileNotFoundError:
            pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(self.caminho)
        os.chmod(self.caminho, 0o666)   # qualquer usuário conecta; quem é quem vem do SO_PEERCRED
        s.listen(32)
        self._sock = s
        threading.Thread(target=self._aceitar, daemon=True, name="sessao-aceitar").start()
        logging.info(f"[sessao] Aguardando os apps das sessões em {self.caminho}.")

    def _aceitar(self):
        while True:
            try:
                con, _ = self._sock.accept()
            except OSError:
                return
            try:
                _pid, uid, _gid = credenciais_do_par(con)
            except OSError:
                con.close()
                continue
            usuario = nome_do_uid(uid)
            if not usuario:
                con.close()
                continue
            cliente = _Cliente(con, uid, usuario)
            with self.trava:
                self.clientes.append(cliente)
            threading.Thread(target=self._atender, args=(cliente,), daemon=True, name=f"sessao-{usuario}").start()

    def _atender(self, cliente):
        buffer = b""
        try:
            while True:
                bloco = cliente.conexao.recv(8192)
                if not bloco:
                    break
                buffer += bloco
                if len(buffer) > TAMANHO_MAXIMO:
                    logging.warning(f"[sessao] Mensagem grande demais de {cliente.usuario}; conexão fechada.")
                    break
                while b"\n" in buffer:
                    linha, buffer = buffer.split(b"\n", 1)
                    if linha.strip():
                        self._mensagem(cliente, linha)
        except OSError:
            pass
        finally:
            with self.trava:
                if cliente in self.clientes:
                    self.clientes.remove(cliente)
            try:
                cliente.conexao.close()
            except OSError:
                pass

    def _mensagem(self, cliente, linha):
        try:
            msg = json.loads(linha.decode("utf-8"))
            if not isinstance(msg, dict):
                raise ValueError
        except ValueError:
            return
        op = msg.get("op")
        if op == "resposta":
            espera = self._esperas.get(msg.get("id"))
            if espera and espera[0] == cliente.uid:   # só o dono do pedido responde
                espera[1].put(msg)
            return
        try:
            resposta = self.tratar_operacao(cliente.usuario, op, msg) or {}
        except Exception as e:
            logging.error(f"[sessao] Erro na operação '{op}' de {cliente.usuario}: {e}")
            resposta = {"ok": False, "erro": "Erro interno do agente."}
        resposta["op"] = op
        if "ref" in msg:
            resposta["ref"] = msg["ref"]
        try:
            cliente.enviar(resposta)
        except OSError:
            pass

    # ------------------------------------------------------------------ do serviço para o app
    def _clientes_de(self, usuario):
        with self.trava:
            return [c for c in self.clientes if c.usuario == usuario]

    def tem_sessao(self, usuario):
        return bool(self._clientes_de(usuario))

    def avisar(self, usuario, mensagem, sucesso=True):
        for c in self._clientes_de(usuario):
            try:
                c.enviar({"evento": "aviso", "mensagem": mensagem, "sucesso": bool(sucesso)})
            except OSError:
                pass

    def pedir_login(self, usuario, documento, impressora, paginas, mensagem=None, tempo_limite=600):
        """Mostra a tela de login no app do dono do trabalho. Retorna (email, senha) ou None."""
        clientes = self._clientes_de(usuario)
        if not clientes:
            return None
        ident = uuid.uuid4().hex
        fila = queue.Queue()
        self._esperas[ident] = (clientes[0].uid, fila)
        try:
            evento = {"evento": "pedir_login", "id": ident, "documento": str(documento or "")[:200],
                      "impressora": impressora, "paginas": paginas, "mensagem": mensagem}
            enviado = False
            for c in clientes:
                try:
                    c.enviar(evento)
                    enviado = True
                except OSError:
                    pass
            if not enviado:
                return None
            try:
                resposta = fila.get(timeout=tempo_limite)
            except queue.Empty:
                return None
            if resposta.get("cancelar") or not resposta.get("email") or not resposta.get("senha"):
                return None
            return str(resposta["email"]).strip()[:254], str(resposta["senha"])[:256]
        finally:
            self._esperas.pop(ident, None)

    def fechar(self):
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
