# -*- coding: utf-8 -*-
"""Identidade da máquina (equivalentes Linux do serial do disco, MAC, IP e domínio)."""
import os
import re
import time
import uuid
import socket
import threading

_cache = {}
_trava = threading.Lock()
_REGEX_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _com_cache(chave, ttl, funcao):
    agora = time.time()
    with _trava:
        item = _cache.get(chave)
        if item and (ttl is None or agora - item[1] < ttl):
            return item[0]
    valor = funcao()
    with _trava:
        _cache[chave] = (valor, agora)
    return valor


def _ler_machine_id():
    for caminho in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(caminho, "r", encoding="ascii") as f:
                valor = f.read().strip()
            if re.fullmatch(r"[0-9a-f]{32}", valor):
                return valor
        except OSError:
            continue
    return None


def obter_id_maquina():
    """Identificador estável desta instalação do Linux (/etc/machine-id). Ocupa o
    lugar do serial do disco que o agente Windows usa (coluna id_hd)."""
    def ler():
        mid = _ler_machine_id()
        return ("MID-" + mid.upper()) if mid else ("HD-" + socket.gethostname().upper())
    return _com_cache("id", None, ler)


def obter_mac(separador="-"):
    n = uuid.getnode()
    return separador.join(f"{(n >> s) & 0xff:02X}" for s in range(40, -1, -8))


def _ler_ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def obter_ip_local():
    return _com_cache("ip", 300, _ler_ip_local)


def obter_nome_maquina():
    try:
        return socket.gethostname()
    except Exception:
        return "Maquina_Desconhecida"


def _ler_dominio():
    try:
        fqdn = socket.getfqdn()
        if "." in fqdn and not fqdn.endswith(".localdomain") and not _REGEX_IPV4.fullmatch(fqdn):
            return fqdn.split(".", 1)[1]
    except Exception:
        pass
    # Máquina no AD (realmd/sssd): o realm padrão do Kerberos
    try:
        with open("/etc/krb5.conf", "r", encoding="utf-8", errors="ignore") as f:
            m = re.search(r"default_realm\s*=\s*(\S+)", f.read())
            if m:
                return m.group(1).lower()
    except OSError:
        pass
    return "Desconhecido"


def obter_dominio():
    return _com_cache("dominio", 3600, _ler_dominio)


def extrair_ip_de_uri(uri):
    """IP da impressora a partir do device-uri do CUPS (socket://, ipp://, lpd://,
    http://...). Nomes são resolvidos pelo DNS (inclusive .local, se houver mDNS)."""
    if not uri:
        return None
    m = _REGEX_IPV4.search(uri)
    if m:
        return m.group(0)
    m = re.match(r"^[a-z0-9+]+://([^/:?@]+)", uri, re.I)
    if not m:
        return None
    host = m.group(1)
    if uri.lower().startswith(("usb:", "parallel:", "serial:", "file:", "dnssd:", "hp:", "cups-pdf:", "ipp://localhost")):
        return None
    try:
        return _com_cache("dns:" + host, 600, lambda: socket.gethostbyname(host))
    except Exception:
        return None
