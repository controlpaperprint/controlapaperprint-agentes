# -*- coding: utf-8 -*-
"""
Medição de P&B x Colorida PELA REDE (SNMP), sem depender do driver.

Mesma regra do agente de estação (1.1.1), em módulo próprio para o Agente
Servidor: antes de liberar o trabalho lê o contador P&B/Colorido da impressora;
depois que as páginas saem (contador parado por 3 leituras), lê de novo. A
diferença diz quantas saíram coloridas. Vários trabalhos para a mesma
impressora ao mesmo tempo entram numa medição só e são divididos pela
proporção de páginas de cada um. Impressora sem contador de cor separado ou
sem IP: não mede (fica o que o Windows informou).
"""
import logging
import threading
import time


def _delta(fim, inicio):
    if isinstance(fim, (int, float)) and isinstance(inicio, (int, float)) and fim >= inicio:
        return int(fim - inicio)
    return None


def dividir_cores(base, final, trabalhos):
    """base/final = {"total","pb","color"}; trabalhos = [(id_log, paginas)].
    Retorna [(id_log, paginas_pb, paginas_color)] ou [] se não deu para medir."""
    d_pb = _delta(final.get("pb"), base.get("pb"))
    d_color = _delta(final.get("color"), base.get("color"))
    d_total = _delta(final.get("total"), base.get("total"))
    if d_color is None:
        return []
    soma = (d_pb + d_color) if d_pb is not None else d_total
    if not soma:
        return []
    fracao = min(d_color / soma, 1.0)
    resultado = []
    for id_log, paginas in trabalhos:
        paginas = int(paginas or 0)
        color = min(int(round(paginas * fracao)), paginas)
        resultado.append((id_log, paginas - color, color))
    return resultado


class MedidorCorRede:
    INTERVALO = 4          # s entre leituras durante a impressão
    LEITURAS_ESTAVEIS = 3  # contador parado por 3 leituras seguidas = terminou
    SEM_INICIO = 120       # nenhuma página saiu em 2 min -> desiste
    MAXIMO = 900           # nenhum trabalho é medido por mais de 15 min

    def __init__(self, leitor, ao_concluir, relogio=time.monotonic, dormir=time.sleep):
        self._leitor = leitor              # ip -> {"total","pb","color"} | None
        self._ao_concluir = ao_concluir    # (id_log, paginas_pb, paginas_color) -> None
        self._relogio = relogio
        self._dormir = dormir
        self._grupos = {}
        self._lock = threading.Lock()

    def antes_de_liberar(self, ip, id_log, paginas):
        """Chamar ANTES de liberar o trabalho. True = vai medir."""
        if not ip or not id_log:
            return False
        with self._lock:
            grupo = self._grupos.get(ip)
            if grupo is not None:
                grupo["trabalhos"].append((id_log, paginas))
                return True
        try:
            base = self._leitor(ip)
        except Exception as e:
            logging.debug(f"[cor] {ip}: leitura inicial falhou ({e})")
            base = None
        if not base or base.get("color") is None:
            return False
        with self._lock:
            grupo = self._grupos.get(ip)
            if grupo is not None:
                grupo["trabalhos"].append((id_log, paginas))
                return True
            grupo = {"base": base, "trabalhos": [(id_log, paginas)]}
            self._grupos[ip] = grupo
        threading.Thread(target=self._acompanhar, args=(ip, grupo), daemon=True, name=f"cor-{ip}").start()
        return True

    def _acompanhar(self, ip, grupo):
        inicio = self._relogio()
        ultimo = grupo["base"]
        mudou, estaveis = False, 0
        try:
            while True:
                self._dormir(self.INTERVALO)
                atual = None
                try:
                    atual = self._leitor(ip)
                except Exception:
                    pass
                if atual and atual.get("total") is not None:
                    if atual != ultimo:
                        mudou, estaveis, ultimo = True, 0, atual
                    else:
                        estaveis += 1
                decorrido = self._relogio() - inicio
                if (mudou and estaveis >= self.LEITURAS_ESTAVEIS) or (not mudou and decorrido >= self.SEM_INICIO) or decorrido >= self.MAXIMO:
                    break
        finally:
            with self._lock:
                self._grupos.pop(ip, None)
                trabalhos = list(grupo["trabalhos"])
        for id_log, pb, color in dividir_cores(grupo["base"], ultimo, trabalhos):
            try:
                self._ao_concluir(id_log, pb, color)
            except Exception as e:
                logging.error(f"[cor] Falha ao guardar a medição de {id_log}: {e}")
        if trabalhos:
            logging.info(f"[cor] {ip}: medição de {len(trabalhos)} trabalho(s) concluída "
                         f"(P&B {grupo['base'].get('pb')}->{ultimo.get('pb')}, Colorida {grupo['base'].get('color')}->{ultimo.get('color')}).")
