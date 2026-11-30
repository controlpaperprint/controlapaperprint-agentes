# -*- coding: utf-8 -*-
"""
Comando "controlpaper" (instalado em /usr/bin/controlpaper).

  controlpaper status                 situação do serviço
  controlpaper diagnostico            confere tudo o que o agente precisa
  sudo controlpaper modo estacao|servidor
  sudo controlpaper registrar CHAVE   (modo servidor) registra este servidor no portal
  controlpaper versao

Usados pelo próprio pacote (não precisa rodar à mão):
  controlpaper servico                o serviço do systemd
  controlpaper cups-configurar        instala a política no CUPS (root)
  controlpaper cups-remover           desfaz (root)
  controlpaper instalar-atualizacao   instala a atualização conferida (root)
"""
import os
import sys
import json
import shutil
import socket
import subprocess

from . import config


def _uso():
    print(__doc__.strip())
    return 2


def _socket_pedir(op, **dados):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(60)
    s.connect(config.SOCKET_SESSAO)
    s.sendall((json.dumps(dict(op=op, ref=1, **dados)) + "\n").encode("utf-8"))
    buffer = b""
    while b"\n" not in buffer:
        bloco = s.recv(65536)
        if not bloco:
            break
        buffer += bloco
    s.close()
    for linha in buffer.split(b"\n"):
        if linha.strip():
            msg = json.loads(linha)
            if msg.get("ref") == 1:
                return msg
    return {}


def cmd_status():
    ativo = subprocess.run(["systemctl", "is-active", "controlpaper"], capture_output=True, text=True).stdout.strip() \
        if shutil.which("systemctl") else "?"
    print(f"Serviço controlpaper: {ativo}")
    try:
        with open(config.ARQUIVO_ESTADO_PUBLICO, "r", encoding="utf-8") as f:
            e = json.load(f)
        for k, v in e.items():
            print(f"  {k}: {v}")
    except FileNotFoundError:
        print("  (o serviço ainda não publicou o estado)")
    return 0 if ativo in ("active", "?") else 1


def cmd_diagnostico():
    from .cups_controle import ControleCups
    ok = True

    def linha(bom, texto, dica=""):
        nonlocal ok
        ok = ok and bom
        print(f"[{'OK' if bom else 'FALHA'}] {texto}" + (f"\n        {dica}" if dica and not bom else ""))

    cfg = config.ler_configuracao()
    print(f"Control Paper (Linux) {config.VERSAO_AGENTE} - modo {cfg['MODO']}")
    linha(bool(config.AGENT_SECRET), "Build oficial (segredo do agente presente)", "Este executável não veio do build oficial.")
    try:
        controle = ControleCups()
        filas = controle.filas()
        linha(True, f"CUPS respondendo ({len(filas)} fila(s))")
        linha(controle.politica_instalada(), "Política 'controlpaper' no cupsd.conf", "sudo controlpaper cups-configurar")
        alvo = [f for f in filas if f["compartilhada"]] if cfg["MODO"] == "servidor" else filas
        fora = [f["nome"] for f in alvo if not f["retida"] or f["politica"] != config.NOME_POLITICA_CUPS]
        linha(not fora, "Filas sob controle", f"Ainda fora do controle: {', '.join(fora)} (o serviço ajusta em até 1 min).")
    except Exception as e:
        linha(False, "CUPS respondendo", f"{e}. Confira: systemctl status cups")
    linha(bool(shutil.which("gs")), "Ghostscript (cor e páginas de PDF/PostScript)", "Instale o pacote ghostscript.")
    try:
        import pypdf  # noqa: F401
        linha(True, "Leitor de PDF embutido")
    except Exception:
        linha(False, "Leitor de PDF embutido")
    tem_chave = os.path.exists(config.CHAVE_PUBLICA_GPG) and os.path.getsize(config.CHAVE_PUBLICA_GPG) > 0
    if not tem_chave:
        print("[AVISO] Atualização automática desligada: este pacote foi gerado sem chave GPG.\n"
              "        Atualize instalando o pacote novo à mão (apt/dnf).")
    else:
        linha(bool(shutil.which("gpgv") or shutil.which("gpgv2")),
              "Conferência de assinatura das atualizações (gpgv + chave pública)", "Instale gpgv / gnupg2.")
    try:
        import requests
        r = requests.get(config.VERCEL_CONFIG_URL, headers={"x-agent-secret": config.AGENT_SECRET}, timeout=10)
        linha(r.status_code == 200, f"Portal {config.PORTAL_URL} (HTTP {r.status_code})", "Verifique internet/firewall/proxy.")
    except Exception as e:
        linha(False, "Portal acessível", str(e))
    return 0 if ok else 1


def cmd_modo(modo):
    if modo not in config.MODOS:
        print("Use: sudo controlpaper modo estacao   ou   sudo controlpaper modo servidor")
        return 2
    if os.geteuid() != 0:
        print("Precisa de sudo.")
        return 2
    cfg = config.ler_configuracao()
    cfg["MODO"] = modo
    config.gravar_configuracao(cfg)
    r = subprocess.run(["systemctl", "restart", "controlpaper"], capture_output=True, text=True) \
        if shutil.which("systemctl") else None
    if r is not None and r.returncode == 0:
        print(f"Modo {modo} ativado e serviço reiniciado.")
    else:
        print(f"Modo {modo} gravado. Não consegui reiniciar o serviço agora; rode: sudo systemctl restart controlpaper")
    if modo == "servidor":
        print("Agora registre: sudo controlpaper registrar SUA-CHAVE-CP-SRV")
    return 0


def cmd_registrar(chave):
    if os.geteuid() != 0:
        print("Precisa de sudo: sudo controlpaper registrar CHAVE")
        return 2
    try:
        r = _socket_pedir("registrar", chave=chave)
    except OSError as e:
        print(f"O serviço não está rodando ({e}). Rode: sudo systemctl start controlpaper")
        return 3
    if r.get("ok"):
        print(f"Servidor registrado. Empresa: {r.get('empresa') or '-'}")
        return 0
    print(f"Não foi possível registrar: {r.get('erro')}")
    return 4


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return _uso()
    cmd, args = argv[0], argv[1:]
    if cmd == "servico":
        from .servico import rodar_servico
        return rodar_servico()
    if cmd in ("versao", "--version", "-v"):
        print(config.VERSAO_AGENTE)
        return 0
    if cmd == "status":
        return cmd_status()
    if cmd == "diagnostico":
        return cmd_diagnostico()
    if cmd == "modo" and len(args) == 1:
        return cmd_modo(args[0])
    if cmd == "registrar" and len(args) == 1:
        return cmd_registrar(args[0])
    if cmd in ("cups-configurar", "cups-remover", "instalar-atualizacao"):
        if os.geteuid() != 0:
            print("Precisa ser root.")
            return 2
        import logging
        logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
        if cmd == "cups-configurar":
            from .cups_politica import configurar
            return configurar()
        if cmd == "cups-remover":
            from .cups_politica import remover
            return remover()
        from .atualizador import instalar_pedido
        return instalar_pedido()
    return _uso()


if __name__ == "__main__":
    sys.exit(main())
