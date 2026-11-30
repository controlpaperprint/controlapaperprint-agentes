# -*- coding: utf-8 -*-
"""
Serviço do Control Paper para Linux (systemd: controlpaper.service).

Roda como o usuário "controlpaper" (sem root), com o systemd isolando o resto do
sistema. Faz, em ordem:
  - a cada minuto: coloca todas as filas sob controle (retenção + política);
  - a cada segundo: pega os trabalhos retidos, lê páginas e cor, decide e libera
    ou cancela (vários trabalhos ao mesmo tempo, cada um na sua thread);
  - em segundo plano: sincronização, envio da fila offline, sinal de vida,
    leitura SNMP das impressoras e atualização automática.
"""
import os
import sys
import json
import time
import uuid
import signal
import logging
import threading
import traceback
from logging.handlers import RotatingFileHandler
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import config, contagem, atualizador
from .cofre import Cofre
from .cups_controle import ControleCups
from .ipp import primeiro

def _num(nome, padrao):
    """Intervalos ajustáveis só para testes (variáveis CP_*); em produção valem os padrões."""
    try:
        return float(os.environ.get(nome, padrao))
    except ValueError:
        return padrao


INTERVALO_TRABALHOS = 1.0
INTERVALO_FILAS = _num("CP_INTERVALO_FILAS", 60)
ESPERA_SESSAO = _num("CP_ESPERA_SESSAO", 90)     # s esperando o app da sessão abrir antes de cancelar sem login
TENTATIVAS_LOGIN = 3
INTERVALO_ATUALIZACAO = 6 * 3600
INTERVALO_ROTINAS = _num("CP_INTERVALO_ROTINAS", 300)


def configurar_log(pasta=None, nivel=logging.INFO):
    pasta = pasta or config.PASTA_LOG
    raiz = logging.getLogger()
    raiz.setLevel(nivel)
    for h in list(raiz.handlers):
        raiz.removeHandler(h)
    formato = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
    try:
        os.makedirs(pasta, exist_ok=True)
        arq = RotatingFileHandler(os.path.join(pasta, "agente.log"), maxBytes=20 * 1024 * 1024, backupCount=5, encoding="utf-8")
        arq.setFormatter(formato)
        raiz.addHandler(arq)
    except OSError:
        pass
    tela = logging.StreamHandler(sys.stderr)     # vai para o journal (journalctl -u controlpaper)
    tela.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    raiz.addHandler(tela)
    for nome in ("urllib3", "requests", "PIL"):
        logging.getLogger(nome).setLevel(logging.WARNING)


class Servico:
    def __init__(self, modo=None, controle=None, cofre=None, estacao=None, servidor=None, sessao=None,
                 caminho_estado=None):
        cfg = config.ler_configuracao()
        self.modo = modo or cfg["MODO"]
        self.parar = threading.Event()
        self.cofre = cofre or Cofre()
        self.controle = controle or ControleCups()
        self.caminho_estado = caminho_estado or config.ARQUIVO_ESTADO_PUBLICO
        self.em_andamento = set()
        self.trava = threading.Lock()
        self.pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="trabalho")
        self.filas = {}
        self.estacao = estacao
        self.servidor = servidor
        self.sessao = sessao
        self.ultimo_trabalho = None
        if self.modo == "estacao":
            if self.estacao is None:
                from .modo_estacao import Estacao
                self.estacao = Estacao(self.cofre, geolocalizar=os.environ.get("CP_SEM_GEO") != "1")
            if self.sessao is None:
                from .sessao_ipc import ServidorSessao
                self.sessao = ServidorSessao(config.SOCKET_SESSAO, self.operacao_sessao)
        else:
            if self.servidor is None:
                from .modo_servidor import Servidor
                self.servidor = Servidor(self.cofre)
            if self.sessao is None:
                from .sessao_ipc import ServidorSessao
                self.sessao = ServidorSessao(config.SOCKET_SESSAO, self.operacao_sessao)

    # ================================================================== estado
    def estado(self):
        e = {"modo": self.modo, "versao": config.VERSAO_AGENTE, "atualizado_em": datetime.now().isoformat(timespec="seconds"),
             "filas": sorted(self.filas), "politica_cups": self.controle.politica_instalada(),
             "ultimo_trabalho": self.ultimo_trabalho}
        if self.estacao is not None:
            e["monitoramento_ativo"] = self.estacao.monitoramento_ativo()
            ok = self.estacao.estado_sinal.get("ultimo_ok")
            e["ultimo_sinal"] = ok.isoformat(timespec="seconds") if ok else None
            e["portal"] = self.estacao.configurado
        if self.servidor is not None:
            n = self.servidor.nucleo
            e.update(registrado=n.registrado, online=n.online, empresa=n.armazem.ler("empresa"),
                     pendentes=n.armazem.total_pendentes(), inativo_motivo=n.inativo_motivo)
        return e

    def gravar_estado(self):
        try:
            tmp = self.caminho_estado + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.estado(), f, ensure_ascii=False, indent=1)
            os.chmod(tmp, 0o644)
            os.replace(tmp, self.caminho_estado)
        except Exception as e:
            logging.debug(f"[estado] {e}")

    # ================================================================== filas
    def conferir_filas(self):
        try:
            filas = self.controle.filas()
        except Exception as e:
            logging.error(f"[cups] Não foi possível listar as filas: {e}")
            return
        self.filas = {f["nome"]: f for f in filas}
        desativado = self.estacao is not None and not self.estacao.monitoramento_ativo()
        for f in filas:
            controlar = f["compartilhada"] if self.modo == "servidor" else True
            if desativado or not controlar:
                if f["retida"] or f["politica"] == config.NOME_POLITICA_CUPS:
                    self.controle.tirar_do_controle(f)
            else:
                self.controle.colocar_sob_controle(f)
        if desativado:   # trabalhos que já estavam retidos saem
            for t in self.controle.trabalhos_retidos():
                self.controle.liberar(t["id"])

    # ================================================================== trabalhos
    def rodada_trabalhos(self):
        for t in self.controle.trabalhos_retidos():
            if not t.get("id"):
                continue
            with self.trava:
                if t["id"] in self.em_andamento:
                    continue
                self.em_andamento.add(t["id"])
            self.pool.submit(self._processar_seguro, t)

    def _processar_seguro(self, t):
        try:
            self.processar(t)
        except Exception as e:
            logging.error(f"[trabalho {t['id']}] Erro inesperado: {e}\n{traceback.format_exc()}")
            # Na dúvida, não prende a impressão do cliente (mesma regra do agente Windows)
            self.controle.liberar(t["id"])
        finally:
            with self.trava:
                self.em_andamento.discard(t["id"])

    def _ler(self, t):
        atributos, docs = self.controle.esperar_documentos(t["id"])
        analise = contagem.analisar_documentos(docs, atributos)
        fila = t.get("fila") or (primeiro(atributos, "job-printer-uri") or "").rsplit("/", 1)[-1]
        info = self.filas.get(fila) or {}
        return {
            "id_cups": t["id"], "usuario": primeiro(atributos, "job-originating-user-name") or t.get("usuario") or "desconhecido",
            "origem": primeiro(atributos, "job-originating-host-name") or "localhost",
            "documento": primeiro(atributos, "job-name") or "Documento", "fila": fila,
            "porta": info.get("uri") or "Desconhecida", "ip": info.get("ip"),
            "paginas": analise["paginas"], "tipo": analise["tipo"],
        }

    def processar(self, t):
        if self.estacao is not None and not self.estacao.monitoramento_ativo():
            self.controle.liberar(t["id"])
            return
        j = self._ler(t)
        logging.info(f"[trabalho {j['id_cups']}] {j['usuario']}@{j['origem']} '{j['documento']}' -> {j['fila']} "
                     f"{j['paginas']} pág. ({j['tipo']})")
        if self.modo == "servidor":
            self._processar_servidor(j)
        else:
            self._processar_estacao(j)
        self.ultimo_trabalho = datetime.now().isoformat(timespec="seconds")
        self.gravar_estado()

    # ------------------------------------------------------------------ servidor
    def _processar_servidor(self, j):
        n = self.servidor.nucleo
        origem = None if j["origem"] in ("localhost", "127.0.0.1", "::1") else j["origem"]
        trabalho = {"login": j["usuario"], "maquina_origem": origem, "impressora": j["fila"], "documento": j["documento"],
                    "paginas": j["paginas"], "tipo": j["tipo"], "ip_impressora": j["ip"],
                    "dominio": None}
        decisao, id_log = self.servidor.decidir(trabalho, self.parar)
        if decisao is None:      # fila não monitorada ou PC com agente de estação
            self.controle.liberar(j["id_cups"])
            return
        if decisao.liberar and decisao.contar and j["ip"]:
            try:
                self.servidor.medidor.antes_de_liberar(j["ip"], id_log, j["paginas"])
            except Exception as e:
                logging.debug(f"[cor] {e}")
        ok = self.controle.liberar(j["id_cups"]) if decisao.liberar else self.controle.cancelar(j["id_cups"])
        if not ok:
            logging.warning(f"[trabalho {j['id_cups']}] não estava mais na fila.")
        n.registrar_trabalho(trabalho, decisao, id_log)
        logging.info(f"[trabalho {j['id_cups']}] {'LIBERADO' if decisao.liberar else 'BLOQUEADO'} "
                     f"motivo={decisao.motivo} offline={decisao.offline}")
        if decisao.liberar and not decisao.offline:
            threading.Thread(target=n.enviar_pendentes, daemon=True).start()

    # ------------------------------------------------------------------ estação
    def _avisar(self, usuario, mensagem, sucesso=True):
        if self.sessao is not None and mensagem:
            self.sessao.avisar(usuario, mensagem, sucesso)

    def _esperar_sessao(self, usuario):
        inicio = time.time()
        while time.time() - inicio < ESPERA_SESSAO and not self.parar.is_set():
            if self.sessao.tem_sessao(usuario):
                return True
            self.parar.wait(2)
        return self.sessao.tem_sessao(usuario)

    def _processar_estacao(self, j):
        e = self.estacao
        usuario, id_log = j["usuario"], str(uuid.uuid4())
        status, email, id_perfil, token, motivo = e.tentar_automatico(usuario, j["documento"], j["fila"], j["paginas"],
                                                                      j["porta"], id_log)
        if status == "precisa_login":
            if not self._esperar_sessao(usuario):
                logging.warning(f"[trabalho {j['id_cups']}] {usuario} sem login salvo e sem sessão gráfica: cancelado.")
                self.controle.cancelar(j["id_cups"])
                e.registrar_historico(usuario, None, j["documento"], j["fila"], j["paginas"], j["tipo"], "cancelado: sem login")
                return
            status = "negado"
            for _ in range(TENTATIVAS_LOGIN):
                cred = self.sessao.pedir_login(usuario, j["documento"], j["fila"], j["paginas"], motivo)
                if not cred:
                    motivo = "Impressão cancelada (login não informado)."
                    break
                ok, msg, id_perfil, token = e.login_manual(usuario, cred[0], cred[1], j["documento"], j["fila"],
                                                           j["paginas"], j["porta"], id_log)
                if ok:
                    status, email = "autorizado", msg
                    break
                motivo = msg
            if status != "autorizado":
                self.controle.cancelar(j["id_cups"])
                self._avisar(usuario, motivo or "Impressão cancelada.", False)
                e.registrar_historico(usuario, email, j["documento"], j["fila"], j["paginas"], j["tipo"], "cancelado: login")
                return
        if status == "negado":
            self.controle.cancelar(j["id_cups"])
            self._avisar(usuario, motivo or "Impressão bloqueada.", False)
            e.registrar_historico(usuario, email, j["documento"], j["fila"], j["paginas"], j["tipo"], "bloqueado: " + str(motivo)[:80])
            return
        # autorizado: agora a política (P&B/Colorida, cota colorida, bloqueios)
        permitido, mensagem, aviso = e.aplicar_politica(email, id_perfil, token, j["documento"], j["fila"], j["paginas"],
                                                        j["tipo"], id_log)
        if not permitido:
            self.controle.cancelar(j["id_cups"])
            self._avisar(usuario, mensagem, False)
            e.registrar_historico(usuario, email, j["documento"], j["fila"], j["paginas"], j["tipo"], "bloqueado: política")
            return
        e.antes_de_liberar(j["ip"], id_log, id_perfil, j["paginas"])
        liberou = self.controle.liberar(j["id_cups"])
        if token:
            e.enviar_para_banco(id_perfil, email, j["documento"], j["fila"], j["porta"], j["paginas"], token, id_log)
        e.registrar_historico(usuario, email, j["documento"], j["fila"], j["paginas"], j["tipo"],
                              "liberado" + ("" if token else " (offline)") + ("" if liberou else " (fila)"))
        self._avisar(usuario, aviso or "Enviando sua impressão...", True)
        logging.info(f"[trabalho {j['id_cups']}] LIBERADO para {email}{'' if token else ' (offline)'}.")

    # ================================================================== app da sessão
    def operacao_sessao(self, usuario, op, dados):
        if op in ("ola", "estado"):
            r = {"ok": True, "modo": self.modo, "versao": config.VERSAO_AGENTE}
            if self.estacao is not None:
                r.update(usuario_portal=self.estacao.usuario_padrao(usuario), monitoramento_ativo=self.estacao.monitoramento_ativo())
            if self.servidor is not None:
                r.update(registrado=self.servidor.nucleo.registrado, online=self.servidor.nucleo.online)
            return r
        if op == "registrar":
            if usuario != "root":
                return {"ok": False, "erro": "Só o root registra o servidor (sudo controlpaper registrar CHAVE)."}
            if self.servidor is None:
                return {"ok": False, "erro": "O agente está no modo estação. Use: sudo controlpaper modo servidor"}
            try:
                r = self.servidor.registrar(str(dados.get("chave") or ""))
                return {"ok": True, "empresa": r.get("empresa")}
            except Exception as e:
                return {"ok": False, "erro": str(e)[:300]}
        if self.estacao is None:
            return {"ok": False, "erro": "Disponível só no modo estação."}
        e = self.estacao
        if op == "login":
            ok, msg, _id, _tok = e.login_manual(usuario, str(dados.get("email") or "").strip(), str(dados.get("senha") or ""))
            return {"ok": ok, "mensagem": "Login realizado com sucesso." if ok else msg}
        if op == "logout":
            ok, motivo = e.validar_login_papel(str(dados.get("email") or "").strip(), str(dados.get("senha") or ""))
            if not ok:
                return {"ok": False, "mensagem": motivo}
            anterior = e.deslogar(usuario)
            logging.info(f"[sessao] LOGOUT de {usuario} confirmado por {dados.get('email')} (antes: {anterior}).")
            return {"ok": True, "mensagem": "Você foi desconectado. A próxima impressão vai pedir login."}
        if op == "monitoramento":
            ok, motivo = e.validar_login_papel(str(dados.get("email") or "").strip(), str(dados.get("senha") or ""), "cliente")
            if not ok:
                return {"ok": False, "mensagem": motivo}
            ativar = bool(dados.get("ativar"))
            e.definir_monitoramento(ativar)
            logging.warning(f"[sessao] MONITORAMENTO {'REATIVADO' if ativar else 'DESATIVADO'} por {dados.get('email')} ({usuario}).")
            threading.Thread(target=self.conferir_filas, daemon=True).start()
            return {"ok": True, "mensagem": "Monitoramento reativado." if ativar else
                    "Monitoramento desativado. Impressões vão sair sem restrição até reativar."}
        if op == "historico":
            return {"ok": True, "itens": e.historico(usuario, 10)}
        if op == "sobre":
            ok = e.estado_sinal.get("ultimo_ok")
            pub = e.estado_sinal.get("versao_publicada")
            return {"ok": True, "itens": [
                ["Versão", config.VERSAO_AGENTE], ["Usuário logado", e.usuario_padrao(usuario) or "Ninguém logado"],
                ["Computador", os.uname().nodename], ["Empresa", (e.id_empresa or "—")[:8]],
                ["Monitoramento", "Ativo" if e.monitoramento_ativo() else "DESATIVADO"],
                ["Última sincronização", ok.strftime("%d/%m/%Y %H:%M") if ok else "Ainda não sincronizou"],
            ] + ([["Versão disponível (Windows)", pub]] if pub and pub != config.VERSAO_AGENTE else [])}
        if op == "verificar_atualizacao":
            threading.Thread(target=self.verificar_atualizacao, args=(True,), daemon=True).start()
            return {"ok": True, "mensagem": "Pedido enviado. Se houver versão nova, ela instala em instantes."}
        return {"ok": False, "erro": "Operação desconhecida."}

    # ================================================================== segundo plano
    def verificar_atualizacao(self, forcada=False):
        try:
            formato = atualizador.formato_do_sistema()
            if self.estacao is not None:
                publicada = self.estacao.versao_publicada_linux(formato)
                sessao = self.estacao.http
            else:
                n = self.servidor.nucleo
                publicada = n._com_token(lambda: n.api.versao_linux(formato)) if n.registrado else None
                publicada = (publicada or {}).get("versao") and publicada
                import requests
                sessao = requests.Session()
            logging.info(f"[atualizacao] {atualizador.preparar(publicada, sessao, forcada)}")
        except Exception as e:
            logging.warning(f"[atualizacao] {e}")

    def _repetir(self, intervalo, funcao, atraso=0, nome=""):
        def laco():
            if self.parar.wait(atraso):
                return
            while not self.parar.is_set():
                try:
                    funcao()
                except Exception as e:
                    logging.error(f"[{nome or funcao.__name__}] {e}")
                if self.parar.wait(intervalo):
                    return
        threading.Thread(target=laco, daemon=True, name=nome or funcao.__name__).start()

    def _rotinas_estacao(self):
        e = self.estacao
        from politica_impressao import deve_atualizar_agora

        def sincronizar():
            if not e.configurado:
                e.carregar_config()
            e.sincronizar_pendentes()
            e.enviar_cores_pendentes()
            e.enviar_bloqueios_pendentes()

        def sinal():
            modo = e.enviar_sinal()
            if deve_atualizar_agora(modo, datetime.now().hour):
                self.verificar_atualizacao(forcada=True)
            self.gravar_estado()

        def leituras():
            lista = [(f["nome"], f["ip"]) for f in self.filas.values() if f.get("ip")]
            if lista:
                logging.info(f"[leitura] {e.sincronizar_impressoras(lista, usar_reserva=True)} leitura(s) enviada(s).")

        def sync_manual():
            pedidas = e.impressoras_com_sync_pedido()
            if pedidas:
                e.sincronizar_impressoras(pedidas)

        r = INTERVALO_ROTINAS
        self._repetir(r, sincronizar, min(5, r), "sincronizar")
        self._repetir(r, sinal, min(30, r), "sinal")
        self._repetir(r, leituras, min(60, r), "leituras")
        self._repetir(min(15, r), sync_manual, min(45, r), "sync-manual")

    def _rotinas_servidor(self):
        n = self.servidor.nucleo
        from snmp_rede import _ler_snmp_impressora

        def filas_compartilhadas():
            return [{"nome": f["nome"], "ip": f["ip"]} for f in self.filas.values() if f["compartilhada"]]

        def sincronizar():
            n.recarregar_token()
            n.sincronizar(filas_compartilhadas())
            self.gravar_estado()

        def envio():
            if n.armazem.total_pendentes():
                n.enviar_pendentes()

        def leituras():
            if not (n.registrado and not n.inativo_motivo and n.online):
                return
            monitoradas = {f["nome"] for f in (n.cache or {}).get("filas") or [] if f.get("monitorada", True)}
            leit = []
            for f in filas_compartilhadas():
                if not f["ip"] or (monitoradas and f["nome"] not in monitoradas):
                    continue
                sup, total, pb, cor, extras = _ler_snmp_impressora(f["ip"])
                leit.append({"nome": f["nome"], "ip": f["ip"], "contador_paginas": total, "contador_pb": pb,
                             "contador_colorido": cor, "suprimentos": sup or None,
                             "online": bool(sup) or total is not None or pb is not None,
                             "copias": (extras or {}).get("copias"), "marca": (extras or {}).get("marca"),
                             "serial": (extras or {}).get("serial")})
            if leit:
                n._com_token(lambda: n.api.enviar_leituras(leit))

        ultima = {"t": 0.0}

        def sincronizar_no_ritmo():
            # 5 min normalmente; 90 s quando o cliente tem mais de um servidor (reservas se ajustam mais rápido)
            varios = int((n.cache or {}).get("servidores_ativos") or 1) > 1
            if n.recarregar_token() or time.time() - ultima["t"] >= min(90 if varios else 300, INTERVALO_ROTINAS):
                ultima["t"] = time.time()
                sincronizar()

        self._repetir(15, sincronizar_no_ritmo, 5, "sincronizar")
        self._repetir(min(20, INTERVALO_ROTINAS), envio, min(20, INTERVALO_ROTINAS), "envio")
        self._repetir(INTERVALO_ROTINAS, leituras, min(60, INTERVALO_ROTINAS), "leituras")

    def executar(self):
        logging.info(f"Control Paper (Linux) {config.VERSAO_AGENTE} iniciando no modo {self.modo}.")
        if not config.AGENT_SECRET:
            logging.error("AGENT_SECRET ausente neste build: o agente não consegue falar com o portal.")
        if not self.controle.politica_instalada():
            logging.error("Política 'controlpaper' não encontrada no cupsd.conf. Rode: sudo controlpaper cups-configurar")
        if self.estacao is not None:
            self.estacao.carregar_config()
        if self.sessao is not None:
            self.sessao.iniciar()
        self.conferir_filas()
        self.gravar_estado()
        if self.modo == "estacao":
            self._rotinas_estacao()
        else:
            if not self.servidor.nucleo.registrado:
                logging.warning("Servidor ainda não registrado: sudo controlpaper registrar SUA-CHAVE")
            self._rotinas_servidor()
        self._repetir(INTERVALO_FILAS, self.conferir_filas, INTERVALO_FILAS, "filas")
        self._repetir(INTERVALO_ATUALIZACAO, self.verificar_atualizacao, 600, "atualizacao")
        while not self.parar.is_set():
            try:
                self.rodada_trabalhos()
            except Exception as e:
                logging.error(f"[cups] {e}")
                self.parar.wait(5)
            self.parar.wait(INTERVALO_TRABALHOS)
        self.pool.shutdown(wait=False)
        if self.servidor is not None:
            try:
                self.servidor.nucleo.enviar_pendentes()
            except Exception:
                pass
        if self.sessao is not None:
            self.sessao.fechar()
        logging.info("Control Paper (Linux) parado.")


def rodar_servico():
    configurar_log()
    s = Servico()
    signal.signal(signal.SIGTERM, lambda *_: s.parar.set())
    signal.signal(signal.SIGINT, lambda *_: s.parar.set())
    s.executar()
    return 0
