# -*- coding: utf-8 -*-
"""App de sessão de TESTE: conecta ao socket do serviço como o usuário que o executa,
responde aos pedidos de login conforme /tmp/cpt/sessao_<usuario>.json e anota os eventos.
Uso: python3 sessao_teste.py  (fica rodando)   |   python3 sessao_teste.py op <operacao> '<json>'"""
import json
import os
import pwd
import socket
import sys
import time

SOCK = os.environ.get("CP_SOCKET_SESSAO", "/tmp/cpt/run/sessao.sock")
USUARIO = pwd.getpwuid(os.getuid()).pw_name
PASTA = "/tmp/cpt/sessoes"


def conectar():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    return s


def operacao(op, dados):
    s = conectar()
    s.sendall((json.dumps(dict(op=op, ref=7, **dados)) + "\n").encode())
    buf = b""
    while b"\n" not in buf:
        buf += s.recv(65536)
    print(buf.split(b"\n")[0].decode())


def anotar(evento):
    with open(os.path.join(PASTA, f"eventos_{USUARIO}.jsonl"), "a") as f:
        f.write(json.dumps(evento, ensure_ascii=False) + "\n")


def regra():
    try:
        with open(os.path.join(PASTA, f"regra_{USUARIO}.json")) as f:
            return json.load(f)
    except Exception:
        return {"acao": "cancelar"}


def rodar():
    tentativas = {}
    while True:
        try:
            s = conectar()
            s.sendall(b'{"op":"ola","ref":1}\n')
            buf = b""
            while True:
                bloco = s.recv(65536)
                if not bloco:
                    break
                buf += bloco
                while b"\n" in buf:
                    linha, buf = buf.split(b"\n", 1)
                    msg = json.loads(linha)
                    if "evento" not in msg:
                        continue
                    anotar(msg)
                    if msg["evento"] == "pedir_login":
                        r = regra()
                        n = tentativas.get(msg["documento"], 0)
                        tentativas[msg["documento"]] = n + 1
                        if r["acao"] == "credenciais":
                            senha = r["senha"] if not (r.get("errar_primeira") and n == 0) else "errada"
                            resp = {"op": "resposta", "id": msg["id"], "email": r["email"], "senha": senha}
                        else:
                            resp = {"op": "resposta", "id": msg["id"], "cancelar": True}
                        s.sendall((json.dumps(resp) + "\n").encode())
        except OSError:
            time.sleep(0.5)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "op":
        operacao(sys.argv[2], json.loads(sys.argv[3]) if len(sys.argv) > 3 else {})
    else:
        rodar()
