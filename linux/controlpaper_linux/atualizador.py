# -*- coding: utf-8 -*-
"""
Atualização automática do agente Linux.

Duas partes, com privilégios separados:
  1) O serviço (usuário controlpaper, sem root) consulta a versão publicada no
     portal, baixa o pacote (.deb ou .rpm) só de domínios permitidos e só por HTTPS,
     confere o SHA-256 cadastrado e a assinatura GPG, e deixa um pedido em
     /var/lib/controlpaper/atualizacao/pedido.json.
  2) A unidade controlpaper-atualizar (root, disparada pelo systemd ao surgir o
     pedido) COPIA o pacote para uma pasta só do root, confere SHA-256 e assinatura
     DE NOVO (o serviço não é confiável para o root) e instala com o gerenciador
     de pacotes do sistema (apt/dnf/yum/zypper).
"""
import os
import json
import shutil
import hashlib
import logging
import tempfile
import subprocess
from urllib.parse import urlparse
from datetime import datetime, timezone, timedelta

from . import config

_ENV_C = dict(os.environ, LANG="C", LC_ALL="C")


def versao_tupla(v):
    try:
        return tuple(int(x) for x in str(v).strip().split("."))
    except Exception:
        return (0,)


def url_permitida(url):
    try:
        u = urlparse(url)
        host = (u.hostname or "").lower()
        return u.scheme == "https" and any(host == d.lstrip(".") or host.endswith(d) for d in config.DOMINIOS_ATUALIZACAO)
    except Exception:
        return False


def formato_do_sistema():
    """'deb' ou 'rpm': como o próprio Control Paper foi instalado nesta máquina."""
    if shutil.which("dpkg-query"):
        r = subprocess.run(["dpkg-query", "-W", "-f=${Status}", "controlpaper"], capture_output=True, text=True, env=_ENV_C)
        if r.returncode == 0 and "installed" in r.stdout:
            return "deb"
    if shutil.which("rpm"):
        r = subprocess.run(["rpm", "-q", "controlpaper"], capture_output=True, text=True, env=_ENV_C)
        if r.returncode == 0:
            return "rpm"
    return "deb" if shutil.which("dpkg") else "rpm"


def sha256_arquivo(caminho):
    h = hashlib.sha256()
    with open(caminho, "rb") as f:
        for bloco in iter(lambda: f.read(1024 * 1024), b""):
            h.update(bloco)
    return h.hexdigest()


def assinatura_valida(arquivo, assinatura, chaveiro=None):
    """gpgv com o chaveiro que vem no pacote: só aceita o que a chave da Control Paper assinou."""
    chaveiro = chaveiro or config.CHAVE_PUBLICA_GPG
    gpgv = shutil.which("gpgv") or shutil.which("gpgv2")
    if not gpgv or not os.path.exists(chaveiro) or not os.path.exists(assinatura):
        logging.error("[atualizacao] gpgv, chave pública ou assinatura ausente: atualização recusada.")
        return False
    r = subprocess.run([gpgv, "--keyring", chaveiro, assinatura, arquivo], capture_output=True, text=True, env=_ENV_C)
    if r.returncode != 0:
        logging.error(f"[atualizacao] Assinatura GPG inválida: {r.stderr.strip()[:300]}")
    return r.returncode == 0


def _baixar(sessao, url, destino, limite):
    total = 0
    with sessao.get(url, stream=True, timeout=60) as r:
        r.raise_for_status()
        with open(destino, "wb") as f:
            for bloco in r.iter_content(chunk_size=256 * 1024):
                if not bloco:
                    continue
                total += len(bloco)
                if total > limite:
                    raise ValueError("arquivo maior que o limite permitido")
                f.write(bloco)


def _tentativa_recente(versao, horas):
    caminho = os.path.join(config.PASTA_ATUALIZACAO, "ultima.json")
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            d = json.load(f)
        if d.get("versao") == versao:
            return datetime.now(timezone.utc) - datetime.fromisoformat(d["quando"]) < timedelta(hours=horas)
    except Exception:
        pass
    return False


def _registrar_tentativa(versao, resultado):
    os.makedirs(config.PASTA_ATUALIZACAO, exist_ok=True)
    with open(os.path.join(config.PASTA_ATUALIZACAO, "ultima.json"), "w", encoding="utf-8") as f:
        json.dump({"versao": versao, "quando": datetime.now(timezone.utc).isoformat(), "resultado": resultado}, f)


def preparar(publicada, sessao, forcada=False):
    """Parte 1 (serviço). publicada = {versao, url, sha256, url_assinatura?}. Retorna um texto para o log."""
    if not publicada:
        return "nenhuma versão Linux publicada"
    if not (os.path.exists(config.CHAVE_PUBLICA_GPG) and os.path.getsize(config.CHAVE_PUBLICA_GPG) > 0):
        return "atualização automática desligada (pacote gerado sem chave GPG): instale a versão nova à mão"
    versao = str(publicada.get("versao") or "")
    if versao_tupla(versao) <= versao_tupla(config.VERSAO_AGENTE):
        return f"já atualizado ({config.VERSAO_AGENTE})"
    url = str(publicada.get("url") or "")
    url_sig = str(publicada.get("url_assinatura") or (url + ".asc"))
    sha = str(publicada.get("sha256") or "").lower()
    if not url_permitida(url) or not url_permitida(url_sig) or len(sha) != 64:
        return "recusada (link fora dos domínios permitidos ou SHA-256 inválido)"
    if _tentativa_recente(versao, 1 if forcada else 24):
        return f"versão {versao} já tentada há pouco"
    os.makedirs(config.PASTA_ATUALIZACAO, exist_ok=True)
    nome = os.path.basename(urlparse(url).path) or f"controlpaper_{versao}"
    destino = os.path.join(config.PASTA_ATUALIZACAO, nome)
    try:
        _baixar(sessao, url, destino, config.TAMANHO_MAXIMO_PACOTE)
        _baixar(sessao, url_sig, destino + ".asc", 64 * 1024)
        if sha256_arquivo(destino) != sha:
            raise ValueError("SHA-256 do arquivo baixado não confere com o publicado")
        if not assinatura_valida(destino, destino + ".asc"):
            raise ValueError("assinatura GPG inválida")
    except Exception as e:
        _registrar_tentativa(versao, f"falha: {e}")
        for arq in (destino, destino + ".asc"):
            try:
                os.remove(arq)
            except OSError:
                pass
        return f"falha: {e}"
    pedido = {"versao": versao, "arquivo": destino, "sha256": sha, "pedido_em": datetime.now(timezone.utc).isoformat()}
    tmp = config.PEDIDO_ATUALIZACAO + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(pedido, f)
    os.replace(tmp, config.PEDIDO_ATUALIZACAO)   # o systemd (controlpaper-atualizar.path) vê o arquivo e instala
    _registrar_tentativa(versao, "pedido de instalação gravado")
    return f"versão {versao} conferida; instalação pedida ao sistema"


def instalar_pedido():
    """Parte 2 (root). Chamada pela unidade controlpaper-atualizar.service."""
    if os.geteuid() != 0:
        print("Precisa ser root.")
        return 2
    try:
        with open(config.PEDIDO_ATUALIZACAO, "r", encoding="utf-8") as f:
            pedido = json.load(f)
    except FileNotFoundError:
        return 0
    except Exception as e:
        logging.error(f"[atualizacao] Pedido ilegível: {e}")
        os.remove(config.PEDIDO_ATUALIZACAO)
        return 1
    finally:
        pass
    try:
        os.remove(config.PEDIDO_ATUALIZACAO)
    except OSError:
        pass
    origem = os.path.realpath(str(pedido.get("arquivo") or ""))
    pasta_ok = os.path.realpath(config.PASTA_ATUALIZACAO) + os.sep
    if not origem.startswith(pasta_ok) or not origem.endswith((".deb", ".rpm")):
        logging.error(f"[atualizacao] Caminho de pacote recusado: {origem}")
        return 1
    sha = str(pedido.get("sha256") or "").lower()
    privada = tempfile.mkdtemp(prefix="controlpaper-atualizacao-")   # 0700, só root
    try:
        copia = os.path.join(privada, os.path.basename(origem))
        shutil.copyfile(origem, copia)
        shutil.copyfile(origem + ".asc", copia + ".asc")
        if len(sha) != 64 or sha256_arquivo(copia) != sha:
            logging.error("[atualizacao] SHA-256 não confere na conferência do root. Nada instalado.")
            return 1
        if not assinatura_valida(copia, copia + ".asc"):
            logging.error("[atualizacao] Assinatura GPG inválida na conferência do root. Nada instalado.")
            return 1
        comando = _comando_instalar(copia)
        if not comando:
            logging.error("[atualizacao] Nenhum gerenciador de pacotes encontrado.")
            return 1
        logging.warning(f"[atualizacao] Instalando {os.path.basename(copia)}: {' '.join(comando)}")
        r = subprocess.run(comando, capture_output=True, text=True, env=dict(_ENV_C, DEBIAN_FRONTEND="noninteractive"), timeout=900)
        logging.info(f"[atualizacao] Saída ({r.returncode}): {(r.stdout + r.stderr)[-2000:]}")
        return r.returncode
    finally:
        shutil.rmtree(privada, ignore_errors=True)
        for arq in (origem, origem + ".asc"):
            try:
                os.remove(arq)
            except OSError:
                pass


def _comando_instalar(arquivo):
    if arquivo.endswith(".deb"):
        if shutil.which("apt-get"):
            return ["apt-get", "install", "-y", "--allow-downgrades", "-o", "Dpkg::Options::=--force-confold", arquivo]
        return ["dpkg", "-i", arquivo]
    for gerenciador in ("dnf", "yum"):
        if shutil.which(gerenciador):
            return [gerenciador, "install", "-y", arquivo]
    if shutil.which("zypper"):
        return ["zypper", "--non-interactive", "install", "--allow-unsigned-rpm", arquivo]
    if shutil.which("rpm"):
        return ["rpm", "-Uvh", arquivo]
    return None
