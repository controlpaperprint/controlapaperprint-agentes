"""
snmp_rede.py - leitura de impressoras PELA REDE (SNMP v1/v2c), sem driver.

Módulo compartilhado (Control Paper 1.1.1+):
  - MonitorControl.exe: toner, contadores totais, P&B, Color e cópias;
  - ControlPaper.exe: mede pelo contador da impressora quantas páginas de
    cada trabalho saíram em P&B e em cores (nada depende do driver).
O PyInstaller inclui este arquivo automaticamente nos dois executáveis
(ele é importado), então o build.ps1 não muda.
"""
import logging
import re
import secrets
import socket
import threading
import time

# ==============================================================================
# SNMP MÍNIMO (escrito do zero, sem dependências pesadas) - só o suficiente pra
# fazer um GETNEXT/walk na tabela padrão de suprimentos (Printer-MIB, RFC 3805).
# Funciona com SNMP v1/v2c, sem autenticação real - só "community string"
# (quase sempre "public" de fábrica), então não precisa de login nenhum.
# ==============================================================================
OID_SUPRIMENTOS_BASE = "1.3.6.1.2.1.43.11.1.1"      # prtMarkerSuppliesEntry
OID_DESCRICAO_SUFIXO = "6"    # prtMarkerSuppliesDescription
OID_MAX_SUFIXO = "8"          # prtMarkerSuppliesMaxCapacity
OID_NIVEL_SUFIXO = "9"        # prtMarkerSuppliesLevel
OID_CONTADOR_PAGINAS = "1.3.6.1.2.1.43.10.2.1.4"    # prtMarkerLifeCount (contador total de páginas)


def _ber_codificar_tamanho(tamanho):
    if tamanho < 0x80:
        return bytes([tamanho])
    partes = []
    while tamanho > 0:
        partes.insert(0, tamanho & 0xFF)
        tamanho >>= 8
    return bytes([0x80 | len(partes)]) + bytes(partes)


def _ber_codificar_inteiro(valor):
    if valor == 0:
        conteudo = b'\x00'
    else:
        negativo = valor < 0
        conteudo = b''
        v = valor if not negativo else (-valor - 1)
        while v > 0 or not conteudo:
            byte = v & 0xFF
            conteudo = bytes([byte]) + conteudo
            v >>= 8
        if negativo:
            # complemento de dois: ~(|v| - 1). Ex.: -3 -> ~2 -> 0xFD
            if conteudo[0] & 0x80:
                conteudo = b'\x00' + conteudo
            conteudo = bytes((~b) & 0xFF for b in conteudo)
        elif conteudo[0] & 0x80:
            conteudo = b'\x00' + conteudo
    return b'\x02' + _ber_codificar_tamanho(len(conteudo)) + conteudo


def _ber_codificar_inteiro_soma_um(dados):
    dados = bytearray(dados)
    for i in range(len(dados) - 1, -1, -1):
        if dados[i] != 0xFF:
            dados[i] += 1
            break
        dados[i] = 0x00
    return bytes(dados)


def _ber_codificar_octet_string(texto_ou_bytes):
    dados = texto_ou_bytes if isinstance(texto_ou_bytes, (bytes, bytearray)) else texto_ou_bytes.encode('utf-8')
    return b'\x04' + _ber_codificar_tamanho(len(dados)) + dados


def _ber_codificar_null():
    return b'\x05\x00'


def _ber_codificar_oid(oid_str):
    partes = [int(p) for p in oid_str.strip('.').split('.')]
    primeiro_byte = partes[0] * 40 + partes[1]
    saida = bytes([primeiro_byte])
    for parte in partes[2:]:
        if parte < 0x80:
            saida += bytes([parte])
        else:
            grupos = []
            v = parte
            while v > 0:
                grupos.insert(0, v & 0x7F)
                v >>= 7
            for i in range(len(grupos) - 1):
                grupos[i] |= 0x80
            saida += bytes(grupos)
    return b'\x06' + _ber_codificar_tamanho(len(saida)) + saida


def _ber_codificar_sequence(conteudo):
    return b'\x30' + _ber_codificar_tamanho(len(conteudo)) + conteudo


def _montar_pacote_snmp_getnext(oid_str, community="public", request_id=1, versao=1):
    varbind = _ber_codificar_sequence(_ber_codificar_oid(oid_str) + _ber_codificar_null())
    varbind_list = _ber_codificar_sequence(varbind)
    pdu_conteudo = (
        _ber_codificar_inteiro(request_id) +
        _ber_codificar_inteiro(0) +
        _ber_codificar_inteiro(0) +
        varbind_list
    )
    pdu = b'\xa1' + _ber_codificar_tamanho(len(pdu_conteudo)) + pdu_conteudo
    mensagem_conteudo = (
        _ber_codificar_inteiro(versao) +  # 1 = SNMPv2c, 0 = SNMPv1
        _ber_codificar_octet_string(community) +
        pdu
    )
    return _ber_codificar_sequence(mensagem_conteudo)


class _LeitorBER:
    def __init__(self, dados):
        self.dados = dados
        self.pos = 0

    def _ler_tamanho(self):
        primeiro = self.dados[self.pos]
        self.pos += 1
        if primeiro & 0x80 == 0:
            return primeiro
        num_bytes = primeiro & 0x7F
        tamanho = 0
        for _ in range(num_bytes):
            tamanho = (tamanho << 8) | self.dados[self.pos]
            self.pos += 1
        return tamanho

    def ler_tlv(self):
        tag = self.dados[self.pos]
        self.pos += 1
        tamanho = self._ler_tamanho()
        valor = self.dados[self.pos:self.pos + tamanho]
        self.pos += tamanho
        return tag, valor

    def fim(self):
        return self.pos >= len(self.dados)


def _decodificar_oid(dados):
    if not dados:
        return ""
    primeiro = dados[0]
    partes = [primeiro // 40, primeiro % 40]
    valor = 0
    for b in dados[1:]:
        valor = (valor << 7) | (b & 0x7F)
        if not (b & 0x80):
            partes.append(valor)
            valor = 0
    return ".".join(str(p) for p in partes)


def _decodificar_inteiro(dados):
    if not dados:
        return 0
    negativo = dados[0] & 0x80
    valor = int.from_bytes(dados, byteorder='big', signed=True) if negativo else int.from_bytes(dados, byteorder='big', signed=False)
    return valor


def _novo_request_id():
    return secrets.randbelow(0x7FFFFFFE) + 1


# Tipos de aplicação do SNMP (RFC 2578). Antes só INTEGER (0x02) virava número:
# contadores Counter32/Gauge32 - que é como Canon, HP e a própria Printer-MIB
# (prtMarkerLifeCount) devolvem o total de páginas - chegavam como texto hex e
# eram descartados. Por isso a Canon "não lia".
_TIPOS_NUMERICOS_SNMP = (0x02, 0x41, 0x42, 0x43, 0x46, 0x47)  # Integer, Counter32, Gauge32, TimeTicks, Counter64, UInteger32
_TIPOS_SEM_VALOR_SNMP = (0x05, 0x80, 0x81, 0x82)  # NULL, noSuchObject, noSuchInstance, endOfMibView


def _decodificar_valor_snmp(tag, dados):
    if tag in _TIPOS_NUMERICOS_SNMP:
        if tag == 0x02:
            return _decodificar_inteiro(dados)
        return int.from_bytes(dados, byteorder='big', signed=False) if dados else 0
    if tag in _TIPOS_SEM_VALOR_SNMP:
        return None
    if tag == 0x04:  # OCTET STRING
        texto = dados.decode('utf-8', errors='replace')
        return texto.replace('\x00', '').strip()
    if tag == 0x06:  # OBJECT IDENTIFIER (ex.: sysObjectID - identifica a marca)
        return _decodificar_oid(dados)
    return dados.hex()


# Versão SNMP que cada impressora aceita. Começa por v2c; se a impressora só
# responder v1 (comum em Canon/Kyocera com "SNMPv1" habilitado de fábrica),
# o agente passa a usar v1 com ela daqui em diante.
_versao_snmp_por_ip = {}
_lock_versao_snmp = threading.Lock()


def _snmp_requisicao(ip, oid_str, community, timeout, porta, getnext, versao=None):
    """Envia GET ou GETNEXT e devolve (oid, valor) ou (None, None).
    Usa request-id aleatório e só aceita resposta vinda do IP consultado com o
    mesmo request-id - evita que um pacote forjado na rede altere contadores."""
    import socket
    if versao is None:
        with _lock_versao_snmp:
            versao = _versao_snmp_por_ip.get(ip, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        request_id = _novo_request_id()
        montar = _montar_pacote_snmp_getnext if getnext else _montar_pacote_snmp_get
        sock.sendto(montar(oid_str, community, request_id, versao), (ip, porta))
        resposta, origem = sock.recvfrom(8192)
        if origem[0] != ip:
            return None, None

        leitor = _LeitorBER(resposta)
        _, conteudo_msg = leitor.ler_tlv()  # SEQUENCE externa
        leitor_msg = _LeitorBER(conteudo_msg)
        leitor_msg.ler_tlv()  # versão
        leitor_msg.ler_tlv()  # community

        tag_pdu, conteudo_pdu = leitor_msg.ler_tlv()  # PDU de resposta (0xA2)
        if tag_pdu != 0xA2:
            return None, None
        leitor_pdu = _LeitorBER(conteudo_pdu)
        _, id_resposta = leitor_pdu.ler_tlv()  # request-id
        if _decodificar_inteiro(id_resposta) != request_id:
            return None, None
        _, erro_status = leitor_pdu.ler_tlv()
        if _decodificar_inteiro(erro_status) != 0:
            return None, None
        leitor_pdu.ler_tlv()  # error-index

        _, varbind_list = leitor_pdu.ler_tlv()
        leitor_vbl = _LeitorBER(varbind_list)
        _, varbind = leitor_vbl.ler_tlv()
        leitor_vb = _LeitorBER(varbind)
        _, oid_bytes = leitor_vb.ler_tlv()
        tag_valor, valor_bytes = leitor_vb.ler_tlv()
        if tag_valor in (0x80, 0x81, 0x82):
            return None, None
        return _decodificar_oid(oid_bytes), _decodificar_valor_snmp(tag_valor, valor_bytes)
    except (socket.timeout, OSError, IndexError, ValueError):
        return None, None
    finally:
        sock.close()


def _snmp_getnext(ip, oid_str, community="public", timeout=2, porta=161):
    """Um único GETNEXT. Retorna (oid_retornado, valor_decodificado) ou (None, None)."""
    return _snmp_requisicao(ip, oid_str, community, timeout, porta, getnext=True)


OID_TIPO_SUFIXO = "5"         # prtMarkerSuppliesType (3=toner, 4=toner usado, 5=tinta, 9=cilindro...)
OID_COLORANTE_SUFIXO = "3"    # prtMarkerSuppliesColorantIndex -> tabela de cores
OID_CORES_BASE = "1.3.6.1.2.1.43.12.1.1.4"  # prtMarkerColorantValue ("black", "cyan"...)

_TIPOS_SUPRIMENTO = {3: "toner", 4: "residuo", 5: "tinta", 6: "tinta", 9: "cilindro", 10: "revelador",
                     15: "fusor", 20: "cilindro", 21: "residuo"}

# Palavras que aparecem nas descrições/cores de HP, Canon, Kyocera, Ricoh, Brother...
_PADROES_COR = (
    ("ciano", ("cyan", "ciano", " c ", "(c)")),
    ("magenta", ("magenta", " m ", "(m)")),
    ("amarelo", ("yellow", "amarelo", " y ", "(y)")),
    ("preto", ("black", "preto", "negro", " bk", " k ", "(k)", "mono")),
)


def _identificar_cor(*textos):
    """Primeiro texto que identificar a cor vence (a cor oficial da tabela de
    colorantes vem antes da descrição livre)."""
    for t in textos:
        if not isinstance(t, str) or not t.strip():
            continue
        texto = " " + t.lower().replace("-", " ").replace("_", " ") + " "
        for cor, termos in _PADROES_COR:
            if any(termo in texto for termo in termos):
                return cor
        # Códigos de cartucho que terminam na letra da cor: TK-5232K, TN-247C, 046Y...
        m = re.search(r"\d([kcmy])\b", texto)
        if m:
            return {"k": "preto", "c": "ciano", "m": "magenta", "y": "amarelo"}[m.group(1)]
    return None


def snmp_walk_suprimentos(ip, community="public", timeout=2, max_passos=60):
    """Lê a tabela padrão de suprimentos (Printer-MIB) - funciona em HP, Canon,
    Kyocera, Ricoh, Brother, Lexmark, Xerox... Cada item volta com descrição,
    nível em %, cor (preto/ciano/magenta/amarelo) e tipo (toner/tinta/cilindro).
    O nível é calculado assim (RFC 3805):
      - máximo > 0            -> nivel / máximo
      - máximo -2 e nível 0..100 -> o próprio nível já é % (comum em Canon)
      - nível -3              -> "há material" (sem % exata): status "ok"
    """
    colunas = {}
    for sufixo in (OID_DESCRICAO_SUFIXO, OID_MAX_SUFIXO, OID_NIVEL_SUFIXO, OID_TIPO_SUFIXO, OID_COLORANTE_SUFIXO):
        colunas[sufixo] = _snmp_walk_tabela(ip, f"{OID_SUPRIMENTOS_BASE}.{sufixo}", community, timeout, max_passos)

    descricoes = colunas[OID_DESCRICAO_SUFIXO]
    if not descricoes:
        return []
    cores_tabela = _snmp_walk_tabela(ip, OID_CORES_BASE, community, timeout, 20) if colunas[OID_COLORANTE_SUFIXO] else {}

    suprimentos = []
    for indice, descricao in descricoes.items():
        nivel_atual = colunas[OID_NIVEL_SUFIXO].get(indice)
        maximo = colunas[OID_MAX_SUFIXO].get(indice)
        nivel_percentual = None
        status = None
        if isinstance(nivel_atual, int) and isinstance(maximo, int):
            if maximo > 0 and nivel_atual >= 0:
                nivel_percentual = round(min(nivel_atual / maximo, 1) * 100, 1)
            elif maximo in (-2, -1, 100) and 0 <= nivel_atual <= 100:
                nivel_percentual = float(nivel_atual)
            elif nivel_atual == -3:
                status = "ok"
        elif isinstance(nivel_atual, int) and 0 <= nivel_atual <= 100:
            nivel_percentual = float(nivel_atual)

        # A tabela de cores usa o mesmo prefixo de dispositivo do suprimento
        # (ex.: suprimento "1.3" -> cor "1.<colorante>").
        nome_cor = None
        idx_cor = colunas[OID_COLORANTE_SUFIXO].get(indice)
        if isinstance(idx_cor, int) and idx_cor > 0:
            prefixo = indice.split('.')[0]
            nome_cor = cores_tabela.get(f"{prefixo}.{idx_cor}")

        tipo_num = colunas[OID_TIPO_SUFIXO].get(indice)
        descricao_txt = descricao if isinstance(descricao, str) else str(descricao)
        item = {
            "descricao": descricao_txt or f"Suprimento {indice}",
            "nivel_percentual": nivel_percentual,
            "cor": _identificar_cor(nome_cor, descricao_txt),
            "tipo": _TIPOS_SUPRIMENTO.get(tipo_num, "outro") if isinstance(tipo_num, int) else None,
        }
        if status:
            item["status"] = status
        suprimentos.append(item)

    return suprimentos


def _montar_pacote_snmp_get(oid_str, community="public", request_id=1, versao=1):
    varbind = _ber_codificar_sequence(_ber_codificar_oid(oid_str) + _ber_codificar_null())
    varbind_list = _ber_codificar_sequence(varbind)
    pdu_conteudo = (
        _ber_codificar_inteiro(request_id) +
        _ber_codificar_inteiro(0) +
        _ber_codificar_inteiro(0) +
        varbind_list
    )
    pdu = b'\xa0' + _ber_codificar_tamanho(len(pdu_conteudo)) + pdu_conteudo  # 0xA0 = GetRequest
    mensagem_conteudo = (
        _ber_codificar_inteiro(versao) +  # 1 = SNMPv2c, 0 = SNMPv1
        _ber_codificar_octet_string(community) +
        pdu
    )
    return _ber_codificar_sequence(mensagem_conteudo)


def _snmp_get(ip, oid_str, community="public", timeout=2, porta=161):
    """GET direto (não anda a árvore) - usado pros OIDs privados de fabricante,
    que geralmente são escalares num índice fixo. Retorna o valor (número,
    texto ou OID) ou None."""
    _, valor = _snmp_requisicao(ip, oid_str, community, timeout, porta, getnext=False)
    return valor


# OIDs privados de fabricante pro contador total de páginas - só são usados
# quando o padrão (Printer-MIB) não responde. São os valores mais citados em
# ferramentas de monitoramento de impressoras da comunidade; podem variar por
# modelo/firmware específico - se não bater com seu equipamento, o log vai
# mostrar "contador indisponível" e dá pra ajustar a partir daí.
OIDS_CONTADOR_FABRICANTE = [
    ("Kyocera", "1.3.6.1.4.1.1347.42.2.1.1.1.6.1.1"),
    ("Kyocera (alternativo)", "1.3.6.1.4.1.1347.43.10.1.1.12.1.1"),
    ("Ricoh", "1.3.6.1.4.1.367.3.2.1.2.19.1.4.1.1"),
    ("Ricoh (alternativo)", "1.3.6.1.4.1.367.3.2.1.2.1.4.1.0"),
    ("Canon", "1.3.6.1.4.1.1602.1.11.1.3.1.4.101"),
    ("HP", "1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2.5.0"),
]


def snmp_ler_contador_paginas(ip, community="public", timeout=2, max_passos=5):
    """Lê o contador TOTAL de páginas já impressas na vida da impressora
    (prtMarkerLifeCount) - é o valor que operadoras de locação usam pra cobrar,
    já que é um contador de hardware, não depende de qual software mandou
    imprimir. Faz um walk (o índice varia por modelo/fabricante) e usa o
    primeiro valor numérico válido encontrado. Se o padrão não responder,
    tenta OIDs privados conhecidos de Kyocera/Ricoh como fallback."""
    oid_atual = OID_CONTADOR_PAGINAS
    for _ in range(max_passos):
        oid_retornado, valor = _snmp_getnext(ip, oid_atual, community, timeout)
        if oid_retornado is None or not oid_retornado.startswith(OID_CONTADOR_PAGINAS + "."):
            break
        if isinstance(valor, int) and valor >= 0:
            return valor
        oid_atual = oid_retornado

    for fabricante, oid in OIDS_CONTADOR_FABRICANTE:
        valor = _snmp_get(ip, oid, community, timeout)
        if isinstance(valor, int) and valor >= 0:
            logging.info(f"[leitura] Contador de páginas obtido via OID específico ({fabricante}).")
            return valor

    return None


def _snmp_walk_tabela(ip, oid_base, community="public", timeout=2, max_passos=40):
    """Walk genérico de uma coluna de tabela SNMP - retorna {índice: valor}."""
    resultado = {}
    oid_atual = oid_base
    for _ in range(max_passos):
        oid_retornado, valor = _snmp_getnext(ip, oid_atual, community, timeout)
        if oid_retornado is None or not oid_retornado.startswith(oid_base + "."):
            break
        indice = oid_retornado[len(oid_base) + 1:]
        resultado[indice] = valor
        oid_atual = oid_retornado
    return resultado


# Tabela privada Ricoh de contadores "distintivos" (descrição + valor, no mesmo
# padrão da tabela de suprimentos que já usamos pro toner) - documentada em
# ferramentas de monitoramento SNMP de impressoras da comunidade. Cada linha
# tem uma descrição (ex.: "Total B&W", "Total Full Color") e um valor - lemos
# as duas colunas e casamos pelo texto, não por índice fixo (mais robusto
# entre variações de firmware).
OID_RICOH_CONTADOR_DESCRICAO = "1.3.6.1.4.1.367.3.2.1.2.19.5.1.4"
OID_RICOH_CONTADOR_VALOR = "1.3.6.1.4.1.367.3.2.1.2.19.5.1.9"


def snmp_ler_contadores_pb_colorido(ip, community="public", timeout=2):
    """Tenta separar o contador Preto&Branco do Colorido.

    IMPORTANTE (limitação honesta): não existe um OID padrão universal pra essa
    separação - cada fabricante faz do seu jeito. Isso aqui usa a tabela privada
    da Ricoh (descrição + valor, documentada pela comunidade de monitoramento
    de impressoras). Pra outras marcas (incluindo Kyocera, que não tem uma
    tabela nomeada tão bem documentada), pode não funcionar - retorna (None, None)
    nesse caso, e só o contador TOTAL (via snmp_ler_contador_paginas) fica
    disponível. Se testar numa Kyocera e não vier nada, me manda o log que eu
    calibro pro modelo exato."""
    try:
        descricoes = _snmp_walk_tabela(ip, OID_RICOH_CONTADOR_DESCRICAO, community, timeout)
        valores = _snmp_walk_tabela(ip, OID_RICOH_CONTADOR_VALOR, community, timeout)
    except Exception as e:
        logging.error(f"[leitura] Erro ao ler tabela de contadores PB/Colorido: {e}")
        return None, None

    contador_pb = None
    contador_colorido = None

    for indice, descricao in descricoes.items():
        if not isinstance(descricao, str):
            continue
        desc_lower = descricao.lower()
        valor = valores.get(indice)
        if not isinstance(valor, int):
            continue

        eh_colorido = any(termo in desc_lower for termo in ("color", "colour", "colorido"))
        eh_pb = any(termo in desc_lower for termo in ("black", "b&w", "bw", "mono", "preto"))

        if eh_colorido and contador_colorido is None:
            contador_colorido = valor
        elif eh_pb and contador_pb is None:
            contador_pb = valor

    if contador_pb is not None or contador_colorido is not None:
        logging.info(
            f"[leitura] Contadores PB/Colorido separados via tabela de descrição: "
            f"PB={contador_pb if contador_pb is not None else 'N/D'}, "
            f"Colorido={contador_colorido if contador_colorido is not None else 'N/D'}."
        )
    elif descricoes:
        # Achou a tabela mas nenhuma descrição bateu com os termos esperados -
        # loga o que achou, útil pra eu calibrar depois se me mandar o log.
        logging.info(f"[leitura] Tabela de contadores encontrada mas sem match PB/Colorido. "
                      f"Descrições encontradas: {list(descricoes.values())[:10]}")

    return contador_pb, contador_colorido


# ------------------------------------------------------------------------------
# Contadores por marca: P&B, Colorido e CÓPIAS (HP, Canon, Kyocera, Ricoh).
# Não existe OID padrão para separar cor/cópia - cada fabricante usa a sua
# árvore privada. A marca é descoberta pelo sysObjectID (número da empresa no
# IANA: 11 = HP, 1602 = Canon, 1347 = Kyocera, 367 = Ricoh).
# ------------------------------------------------------------------------------
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
_MARCAS_IANA = {11: "HP", 1602: "Canon", 1347: "Kyocera", 367: "Ricoh", 2435: "Brother", 1248: "Epson",
                253: "Xerox", 18334: "Konica Minolta", 641: "Lexmark", 236: "Samsung", 2001: "OKI", 1129: "Toshiba",
}

OID_CANON_CONTADORES = "1.3.6.1.4.1.1602.1.11.1.3.1.4"  # .<código do contador> (101 = total)
OID_KYOCERA_POR_FUNCAO = "1.3.6.1.4.1.1347.42.3.1.2.1.1"  # .<função>.<modo de cor>
OID_KYOCERA_COPIAS_TOTAL = "1.3.6.1.4.1.1347.42.3.1.1.1.1.2"
OID_KYOCERA_PB_SIMPLES = "1.3.6.1.4.1.1347.42.2.2.1.1.3.1.1"      # impressoras (não multifuncionais)
OID_KYOCERA_COLOR_SIMPLES = "1.3.6.1.4.1.1347.42.2.2.1.1.3.1.2"
OID_HP_TOTAL_MONO = "1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2.6.0"
OID_HP_TOTAL_COLOR = "1.3.6.1.4.1.11.2.3.9.4.2.1.4.1.2.7.0"


def snmp_identificar_marca(ip, community="public", timeout=2):
    oid_obj = _snmp_get(ip, OID_SYS_OBJECT_ID, community, timeout)
    if isinstance(oid_obj, str) and oid_obj.startswith("1.3.6.1.4.1."):
        try:
            empresa = int(oid_obj.split(".")[6])
            if empresa in _MARCAS_IANA:
                return _MARCAS_IANA[empresa]
        except (IndexError, ValueError):
            pass
    descr = _snmp_get(ip, OID_SYS_DESCR, community, timeout)
    if isinstance(descr, str):
        d = descr.lower()
        for nome in ("HP", "Canon", "Kyocera", "Ricoh", "Brother", "Epson", "Xerox", "Lexmark", "Samsung", "Konica"):
            if nome.lower() in d or (nome == "HP" and ("hewlett" in d or "laserjet" in d)):
                return nome
    return None


def _somar(*valores):
    numeros = [v for v in valores if isinstance(v, int) and v >= 0]
    return sum(numeros) if numeros else None


def _primeiro(*valores):
    for v in valores:
        if isinstance(v, int) and v >= 0:
            return v
    return None


def _contadores_canon(ip, community, timeout):
    brutos = _snmp_walk_tabela(ip, OID_CANON_CONTADORES, community, timeout, max_passos=250)
    c = {}
    for indice, valor in brutos.items():
        try:
            c[int(str(indice).split(".")[-1])] = valor
        except ValueError:
            continue
    if not c:
        return None, None, None
    total = _primeiro(c.get(101), c.get(102))
    # 112/113 = P&B (grande/pequeno); 108/109 = P&B 1/2 conforme o modelo
    pb = _primeiro(_somar(c.get(112), c.get(113)), c.get(108), c.get(109))
    # 122/123 = Colorido total (cor completa + cor única, grande/pequeno)
    color = _primeiro(_somar(c.get(122), c.get(123)), c.get(105), _somar(c.get(120), c.get(121)), c.get(106))
    if color is None and isinstance(total, int) and isinstance(pb, int) and total >= pb:
        color = total - pb
    if pb is None and isinstance(total, int) and isinstance(color, int) and total >= color:
        pb = total - color
    # 2xx = cópias (201 = Cópia total 1; 203 + 204 = cópia grande + pequena)
    copias = _primeiro(c.get(201), _somar(c.get(203), c.get(204)), c.get(202))
    logging.info(f"[leitura] {ip} Canon: contadores encontrados {sorted(c)[:40]}")
    return pb, color, copias


def _contadores_kyocera(ip, community, timeout):
    brutos = _snmp_walk_tabela(ip, OID_KYOCERA_POR_FUNCAO, community, timeout, max_passos=40)
    pb = color = copias_por_funcao = None
    if brutos:
        pb_lista, color_lista, copia_lista = [], [], []
        for indice, valor in brutos.items():
            partes = str(indice).split(".")
            if len(partes) < 2 or not isinstance(valor, int):
                continue
            funcao, modo = partes[-2], partes[-1]
            if modo == "1":
                pb_lista.append(valor)
            elif modo in ("2", "3"):  # 2 = cor única, 3 = cor completa
                color_lista.append(valor)
            if funcao == "2":  # 2 = cópia
                copia_lista.append(valor)
        pb = sum(pb_lista) if pb_lista else None
        color = sum(color_lista) if color_lista else None
        copias_por_funcao = sum(copia_lista) if copia_lista else None
    if pb is None:
        pb = _snmp_get(ip, OID_KYOCERA_PB_SIMPLES, community, timeout)
        pb = pb if isinstance(pb, int) else None
    if color is None:
        color = _snmp_get(ip, OID_KYOCERA_COLOR_SIMPLES, community, timeout)
        color = color if isinstance(color, int) else None
    copias = _snmp_get(ip, OID_KYOCERA_COPIAS_TOTAL, community, timeout)
    copias = _primeiro(copias, copias_por_funcao)
    return pb, color, copias


def _contadores_hp(ip, community, timeout):
    pb = _snmp_get(ip, OID_HP_TOTAL_MONO, community, timeout)
    color = _snmp_get(ip, OID_HP_TOTAL_COLOR, community, timeout)
    return (pb if isinstance(pb, int) else None), (color if isinstance(color, int) else None), None


def snmp_ler_contadores_detalhados(ip, community="public", timeout=2):
    """Retorna (marca, contador_pb, contador_colorido, contador_copias). Qualquer
    valor pode vir None quando o modelo não expõe aquele contador."""
    marca = None
    try:
        marca = snmp_identificar_marca(ip, community, timeout)
    except Exception as e:
        logging.warning(f"[leitura] {ip}: não foi possível identificar a marca ({e}).")

    pb = color = copias = None
    try:
        if marca == "Canon":
            pb, color, copias = _contadores_canon(ip, community, timeout)
        elif marca == "Kyocera":
            pb, color, copias = _contadores_kyocera(ip, community, timeout)
        elif marca == "HP":
            pb, color, copias = _contadores_hp(ip, community, timeout)
    except Exception as e:
        logging.error(f"[leitura] {ip}: erro ao ler contadores da {marca}: {e}")

    if pb is None and color is None:
        # Ricoh e marcas sem tabela própria acima: tabela descrição + valor
        pb, color = snmp_ler_contadores_pb_colorido(ip, community, timeout)

    logging.info(f"[leitura] {ip} marca={marca or 'desconhecida'} PB={pb} Color={color} Copias={copias}")
    return marca, pb, color, copias


OID_GRUPO_SYSTEM = "1.3.6.1.2.1.1"  # qualquer agente SNMP responde ao GETNEXT daqui (sysDescr)


def snmp_impressora_responde(ip, community="public", timeout=1.5):
    """Teste rápido: a impressora tem SNMP ativo e está ligada? Tenta SNMPv2c e,
    sem resposta, SNMPv1 (algumas Canon/Kyocera vêm só com v1 ligado). A versão
    que responder fica guardada para as próximas consultas desse IP.
    Se nenhuma responder, pulamos as consultas seguintes (impressora desligada)."""
    for versao in (1, 0):
        oid, _ = _snmp_requisicao(ip, OID_GRUPO_SYSTEM, community, timeout, 161, getnext=True, versao=versao)
        if oid is not None:
            with _lock_versao_snmp:
                _versao_snmp_por_ip[ip] = versao
            return True
    return False


LEITURA_VAZIA = (None, None, None, None, {})


# ------------------------------------------------------------------------------
# Nº de série (1.2.0). Primeiro o padrão das impressoras de rede (Printer-MIB,
# prtGeneralSerialNumber); se a impressora não responder, tenta os OIDs
# privados conhecidos de cada fabricante. Lido 1x por IP enquanto o serviço
# roda (o nº de série não muda).
# ------------------------------------------------------------------------------
OID_SERIAL_PADRAO = "1.3.6.1.2.1.43.5.1.1.17.1"
OIDS_SERIAL_FABRICANTE = {
    "HP": ["1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0"],
    "Ricoh": ["1.3.6.1.4.1.367.3.2.1.2.1.4.0"],
    "Kyocera": ["1.3.6.1.4.1.1347.43.5.1.1.28.1"],
    "Brother": ["1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.1.0"],
    "Canon": ["1.3.6.1.4.1.1602.1.2.1.4.0"],
    "Samsung": ["1.3.6.1.4.1.236.11.5.1.1.1.4.0"],
    "Epson": ["1.3.6.1.4.1.1248.1.2.2.1.1.1.5.1"],
}
_REGEX_SERIAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/-]{2,63}$")
_serial_por_ip = {}


def _limpar_serial(valor):
    if valor is None or isinstance(valor, (int, float)):
        return None
    if isinstance(valor, bytes):
        valor = valor.decode("ascii", errors="ignore")
    texto = "".join(ch for ch in str(valor) if ch.isprintable()).strip().strip("\x00").strip()
    if not _REGEX_SERIAL.match(texto) or texto.upper() in ("UNKNOWN", "N/A", "NONE", "0000000000"):
        return None
    return texto


def snmp_ler_numero_serie(ip, marca=None, community="public", timeout=2):
    """Retorna o nº de série (texto) ou None. Guarda o resultado por IP."""
    if ip in _serial_por_ip:
        return _serial_por_ip[ip]
    serial = _limpar_serial(_snmp_get(ip, OID_SERIAL_PADRAO, community, timeout))
    if not serial:
        candidatos = OIDS_SERIAL_FABRICANTE.get(marca or "", []) or [o for lista in OIDS_SERIAL_FABRICANTE.values() for o in lista]
        for oid in candidatos:
            serial = _limpar_serial(_snmp_get(ip, oid, community, timeout))
            if serial:
                break
    _serial_por_ip[ip] = serial
    return serial


def _ler_snmp_impressora(ip):
    """Faz TODA a leitura SNMP de um IP uma única vez. Retorna
    (suprimentos, contador_total, contador_pb, contador_colorido, extras) -
    extras = {"copias": ..., "marca": ..., "serial": ...}."""
    if not snmp_impressora_responde(ip):
        return LEITURA_VAZIA
    suprimentos = snmp_walk_suprimentos(ip, community="public", timeout=2)
    contador_paginas = snmp_ler_contador_paginas(ip, community="public", timeout=2)
    marca, contador_pb, contador_colorido, copias = snmp_ler_contadores_detalhados(ip, community="public", timeout=2)

    if contador_paginas is None and (contador_pb is not None or contador_colorido is not None):
        contador_paginas = _somar(contador_pb, contador_colorido)

    # Impressora monocromática (sem toner ciano/magenta/amarelo) que não separa
    # contadores: tudo o que ela imprime é P&B.
    tem_toner_colorido = any((s or {}).get("cor") in ("ciano", "magenta", "amarelo") for s in (suprimentos or []))
    if contador_pb is None and contador_colorido is None and contador_paginas is not None and not tem_toner_colorido:
        contador_pb, contador_colorido = contador_paginas, 0

    try:
        serial = snmp_ler_numero_serie(ip, marca, community="public", timeout=2)
    except Exception as e:
        logging.info(f"[leitura] {ip}: nº de série indisponível ({e}).")
        serial = None
    return suprimentos, contador_paginas, contador_pb, contador_colorido, {"copias": copias, "marca": marca, "serial": serial}




# ------------------------------------------------------------------------------
# Leitura RÁPIDA só dos contadores (total, P&B, Color) - usada pelo agente para
# medir cada trabalho de impressão: lê antes de liberar e depois que termina.
# A marca de cada IP fica em cache (não muda) para a leitura levar ~0,1-1 s.
# ------------------------------------------------------------------------------
_marca_por_ip = {}


def ler_contadores_rapido(ip, community="public", timeout=1.5):
    """Retorna {"total": int|None, "pb": int|None, "color": int|None} ou None se
    a impressora não responder pela rede."""
    if not ip or not snmp_impressora_responde(ip, community, timeout):
        return None
    if ip not in _marca_por_ip:
        try:
            _marca_por_ip[ip] = snmp_identificar_marca(ip, community, timeout)
        except Exception:
            _marca_por_ip[ip] = None
    marca = _marca_por_ip[ip]
    pb = color = None
    try:
        if marca == "Canon":
            pb, color, _ = _contadores_canon(ip, community, timeout)
        elif marca == "Kyocera":
            pb, color, _ = _contadores_kyocera(ip, community, timeout)
        elif marca == "HP":
            pb, color, _ = _contadores_hp(ip, community, timeout)
        if pb is None and color is None:
            pb, color = snmp_ler_contadores_pb_colorido(ip, community, timeout)
    except Exception as e:
        logging.debug(f"[rede] {ip}: contadores P&B/Color indisponíveis ({e})")
    total = snmp_ler_contador_paginas(ip, community, timeout)
    if total is None:
        total = _somar(pb, color)
    return {"total": total, "pb": pb, "color": color}


_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def extrair_ip(porta):
    """Porta do Windows -> IPv4 ("IP_192.168.0.5", "192.168.0.5:9100",
    "192.168.0.5"). USB/LPT/arquivo -> None (não dá para medir pela rede)."""
    if not porta:
        return None
    texto = str(porta).strip()
    for parte in re.split(r"[\s,;_:/]+", texto):
        if _IPV4.match(parte) and all(0 <= int(x) <= 255 for x in parte.split(".")):
            return parte
    return None


# Exporta também os nomes com "_" (o monitor_control_service usa vários).
__all__ = [n for n in dir() if not n.startswith("__")]
