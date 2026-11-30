# -*- coding: utf-8 -*-
"""
Controle das filas do CUPS.

Como funciona (igual ao "pausar o trabalho" do agente Windows, só que mais firme):
  - Toda fila controlada fica com job-hold-until-default=indefinite: cada trabalho
    novo entra RETIDO.
  - Toda fila controlada usa a política "controlpaper" do cupsd.conf (instalada pelo
    pacote): o usuário comum NÃO consegue liberar, reiniciar, mover nem mudar os
    atributos do próprio trabalho retido. Só o grupo de administração do CUPS,
    do qual o serviço faz parte.
  - O serviço lê o trabalho, decide e libera ou cancela.
  - A cada minuto confere todas as filas: impressora nova adicionada depois
    também entra no controle sozinha.
"""
import os
import time
import logging
import subprocess

from . import config
from .ipp import ClienteCups, ErroIPP, primeiro, ESTADO_RETIDO, ESTADO_PENDENTE
from .maquina import extrair_ip_de_uri

PASTA_SPOOL = "/var/spool/cups"
_ENV_C = dict(os.environ, LANG="C", LC_ALL="C")


def _executar(argumentos, timeout=30):
    try:
        r = subprocess.run(argumentos, capture_output=True, text=True, timeout=timeout, env=_ENV_C)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:
        return 1, str(e)


def pasta_spool():
    """RequestRoot do cups-files.conf (padrão /var/spool/cups)."""
    for caminho in ("/etc/cups/cups-files.conf",):
        try:
            with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
                for linha in f:
                    partes = linha.split()
                    if len(partes) == 2 and partes[0] == "RequestRoot":
                        return partes[1]
        except OSError:
            pass
    return PASTA_SPOOL


class ControleCups:
    def __init__(self, cliente=None, spool=None, executar=_executar):
        self.cups = cliente or ClienteCups()
        self.spool = spool or pasta_spool()
        self._executar = executar
        self._politica_ok = None

    # ------------------------------------------------------------------ filas
    def filas(self):
        """[{nome, uri, ip, compartilhada, retida, politica}]"""
        lista = []
        for p in self.cups.impressoras():
            nome = primeiro(p, "printer-name")
            if not nome:
                continue
            uri = primeiro(p, "device-uri") or ""
            lista.append({
                "nome": nome, "uri": uri, "ip": extrair_ip_de_uri(uri),
                "compartilhada": bool(primeiro(p, "printer-is-shared", False)),
                "retida": primeiro(p, "job-hold-until-default") == "indefinite",
                "politica": primeiro(p, "printer-op-policy") or "default",
                "classe": bool(int(primeiro(p, "printer-type", 0) or 0) & 0x1),
            })
        return lista

    def politica_instalada(self):
        if self._politica_ok is None:
            try:
                with open("/etc/cups/cupsd.conf", "r", encoding="utf-8", errors="ignore") as f:
                    self._politica_ok = f"<Policy {config.NOME_POLITICA_CUPS}>" in f.read()
            except OSError:
                self._politica_ok = False
        return self._politica_ok

    def colocar_sob_controle(self, fila):
        """Garante retenção + política na fila. Retorna True se precisou mudar."""
        opcoes = []
        if not fila["retida"]:
            opcoes += ["-o", "job-hold-until-default=indefinite"]
        if self.politica_instalada() and fila["politica"] != config.NOME_POLITICA_CUPS:
            opcoes += ["-o", f"printer-op-policy={config.NOME_POLITICA_CUPS}"]
        if not opcoes:
            return False
        codigo, saida = self._executar(["lpadmin", "-p", fila["nome"]] + opcoes)
        if codigo != 0:
            logging.error(f"[cups] Não foi possível colocar a fila '{fila['nome']}' sob controle: {saida.strip()}")
            return False
        logging.info(f"[cups] Fila '{fila['nome']}' sob controle do Control Paper.")
        return True

    def tirar_do_controle(self, fila):
        """Monitoramento desativado ou desinstalação: a fila volta ao normal do CUPS."""
        opcoes = []
        if fila["retida"]:
            opcoes += ["-o", "job-hold-until-default=no-hold"]
        if fila["politica"] == config.NOME_POLITICA_CUPS:
            opcoes += ["-o", "printer-op-policy=default"]
        if opcoes:
            self._executar(["lpadmin", "-p", fila["nome"]] + opcoes)
            logging.info(f"[cups] Fila '{fila['nome']}' fora do controle (como o CUPS padrão).")

    # ------------------------------------------------------------------ trabalhos
    def trabalhos_retidos(self):
        """Trabalhos retidos que já terminaram de chegar: [{id, fila, usuario}]."""
        saida = []
        for j in self.cups.trabalhos_ativos():
            estado = primeiro(j, "job-state")
            motivos = j.get("job-state-reasons") or []
            if estado != ESTADO_RETIDO:
                continue
            if "job-incoming" in motivos:      # ainda recebendo o arquivo
                continue
            uri = primeiro(j, "job-printer-uri") or ""
            saida.append({"id": primeiro(j, "job-id"), "fila": uri.rstrip("/").rsplit("/", 1)[-1],
                          "usuario": primeiro(j, "job-originating-user-name"),
                          "criado": primeiro(j, "time-at-creation")})
        return saida

    def detalhes(self, id_trabalho):
        a = self.cups.atributos_trabalho(id_trabalho)
        docs = []
        n = int(primeiro(a, "number-of-documents", 1) or 1)
        for i in range(1, max(n, 1) + 1):
            caminho = os.path.join(self.spool, f"d{int(id_trabalho):05d}-{i:03d}")
            if os.path.exists(caminho):
                docs.append(caminho)
        return a, docs

    def esperar_documentos(self, id_trabalho, limite=60):
        """O arquivo do trabalho pode demorar a terminar de chegar (rede lenta)."""
        inicio = time.time()
        while time.time() - inicio < limite:
            a, docs = self.detalhes(id_trabalho)
            motivos = a.get("job-state-reasons") or []
            if docs and "job-incoming" not in motivos:
                return a, docs
            time.sleep(0.5)
        return self.detalhes(id_trabalho)

    def liberar(self, id_trabalho):
        try:
            self.cups.liberar(id_trabalho)
            return True
        except ErroIPP as e:
            logging.error(f"[cups] Não foi possível liberar o trabalho {id_trabalho}: {e}")
            return False

    def cancelar(self, id_trabalho):
        try:
            self.cups.cancelar(id_trabalho)
            return True
        except ErroIPP as e:
            logging.error(f"[cups] Não foi possível cancelar o trabalho {id_trabalho}: {e}")
            return False
