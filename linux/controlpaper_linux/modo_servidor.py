# -*- coding: utf-8 -*-
"""
MODO SERVIDOR - servidor de impressão CUPS que compartilha filas para a rede.

Usa o mesmo núcleo do Agente Servidor do Windows (servidor_nucleo.py, sem nenhuma
alteração): token por instalação, cache offline assinado, reserva de páginas entre
servidores do mesmo cliente, fila de envio e medição de cor pela rede. O que muda
é só a "ponta": aqui os trabalhos vêm do CUPS (usuário e computador de origem que
o próprio CUPS registra) e os segredos usam o cofre da máquina.
"""
import logging

from servidor_nucleo import Armazem, ClienteApi, Nucleo, Decisao
from medidor_cor import MedidorCorRede

from . import config, maquina


class ClienteApiLinux(ClienteApi):
    def registrar(self, chave, id_hd, id_mac, nome_maquina, ip, dominio):
        return self._post("/registrar", {"chave": chave, "id_hd": id_hd, "id_mac": id_mac, "nome_maquina": nome_maquina,
                                         "ip": ip, "versao": self.versao, "dominio": dominio, "sistema": "linux"},
                          com_token=False, timeout=20)

    def versao_linux(self, formato):
        return self._post("/versao-linux", {"formato": formato}, timeout=15)


def identidade():
    return {"id_hd": maquina.obter_id_maquina(), "id_mac": maquina.obter_mac(":"),
            "nome_maquina": maquina.obter_nome_maquina().upper(), "ip": maquina.obter_ip_local(),
            "dominio": None if maquina.obter_dominio() == "Desconhecido" else maquina.obter_dominio()}


def criar_nucleo(cofre, caminho=None, ao_mudar_estado=None):
    armazem = Armazem(caminho or config.ARQUIVO_BANCO_SERVIDOR, cofre.proteger, cofre.abrir)
    api = ClienteApiLinux(config.API_SERVIDOR, config.AGENT_SECRET, versao=config.VERSAO_AGENTE)
    return Nucleo(armazem, api, identidade(), ao_mudar_estado=ao_mudar_estado)


class Servidor:
    """Liga o núcleo às filas do CUPS. decidir() é chamado pelo serviço para cada trabalho."""
    ESPERA_RESERVA_INTERVALO = 20
    ESPERA_RESERVA_TENTATIVAS = 12

    def __init__(self, cofre, caminho=None, leitor_contadores=None):
        self.nucleo = criar_nucleo(cofre, caminho)
        if leitor_contadores is None:
            from snmp_rede import ler_contadores_rapido as leitor_contadores
        self.medidor = MedidorCorRede(leitor=leitor_contadores, ao_concluir=self.nucleo.registrar_cor)

    def registrar(self, chave):
        return self.nucleo.registrar(chave)

    def decidir(self, trabalho, parar):
        """trabalho: login, maquina_origem, impressora, documento, paginas, tipo, ip_impressora, dominio.
        Retorna (decisao, id_log)."""
        if not self.nucleo.deve_controlar(trabalho["impressora"], trabalho.get("maquina_origem")):
            return None, None
        decisao = self.nucleo.decidir(trabalho)
        tentativa = 0
        while decisao.aguardar and tentativa < self.ESPERA_RESERVA_TENTATIVAS and not parar.is_set():
            tentativa += 1
            if tentativa == 1:
                logging.info(f"[servidor] {trabalho['login']} aguardando páginas reservadas em outro servidor.")
            parar.wait(self.ESPERA_RESERVA_INTERVALO)
            decisao = self.nucleo.decidir(trabalho)
        if decisao.aguardar:
            decisao = Decisao(False, "cota_esgotada", decisao.id_perfil, decisao.email)
        return decisao, self.nucleo.novo_id()
