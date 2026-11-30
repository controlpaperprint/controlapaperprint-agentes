# -*- coding: utf-8 -*-
"""Configuração do agente Control Paper para Linux."""
import os

VERSAO_AGENTE = "1.2.1"

PORTAL_URL = os.environ.get("CP_PORTAL_URL", "https://app.controlpaper.com.br").rstrip("/")
VERCEL_CONFIG_URL = PORTAL_URL + "/api/config"
AGENT_LOGIN_URL = PORTAL_URL + "/api/agent-login"
API_SERVIDOR = PORTAL_URL + "/api/agente-servidor"

# O segredo NÃO fica no código-fonte: o build (GitHub Actions) gera o módulo
# segredos_build.py a partir do Secret CP_AGENT_SECRET. Para testes locais,
# use a variável de ambiente CP_AGENT_SECRET.
try:
    from segredos_build import AGENT_SECRET  # type: ignore  # noqa: F401
except Exception:  # pragma: no cover - fora do build oficial
    AGENT_SECRET = os.environ.get("CP_AGENT_SECRET", "")

# Pastas (o systemd cria com StateDirectory/LogsDirectory/RuntimeDirectory)
PASTA_ESTADO = os.environ.get("CP_PASTA_ESTADO", "/var/lib/controlpaper")
PASTA_LOG = os.environ.get("CP_PASTA_LOG", "/var/log/controlpaper")
PASTA_RUN = os.environ.get("CP_PASTA_RUN", "/run/controlpaper")
PASTA_CONFIG = os.environ.get("CP_PASTA_CONFIG", "/etc/controlpaper")

ARQUIVO_CONFIG = os.path.join(PASTA_CONFIG, "agente.conf")
ARQUIVO_BANCO_ESTACAO = os.path.join(PASTA_ESTADO, "estacao.db")
ARQUIVO_BANCO_SERVIDOR = os.path.join(PASTA_ESTADO, "servidor.db")
ARQUIVO_LOG = os.path.join(PASTA_LOG, "agente.log")
SOCKET_SESSAO = os.path.join(PASTA_RUN, "sessao.sock")
ARQUIVO_ESTADO_PUBLICO = os.path.join(PASTA_RUN, "estado.json")
PASTA_ATUALIZACAO = os.path.join(PASTA_ESTADO, "atualizacao")
PEDIDO_ATUALIZACAO = os.path.join(PASTA_ATUALIZACAO, "pedido.json")

# Chave pública GPG que assina os pacotes (o atualizador só instala o que ela assinou)
CHAVE_PUBLICA_GPG = os.environ.get("CP_CHAVE_GPG", "/usr/share/controlpaper/controlpaper-pacotes.gpg")

# Domínios de onde a atualização pode ser baixada (iguais aos do agente Windows)
DOMINIOS_ATUALIZACAO = (".supabase.co", "app.controlpaper.com.br")
TAMANHO_MAXIMO_PACOTE = 300 * 1024 * 1024

NOME_POLITICA_CUPS = "controlpaper"

MODOS = ("estacao", "servidor")


def ler_configuracao():
    """/etc/controlpaper/agente.conf, formato CHAVE=valor (escrito pelo instalador)."""
    cfg = {"MODO": "estacao"}
    try:
        with open(ARQUIVO_CONFIG, "r", encoding="utf-8") as f:
            for linha in f:
                linha = linha.strip()
                if not linha or linha.startswith("#") or "=" not in linha:
                    continue
                k, v = linha.split("=", 1)
                cfg[k.strip().upper()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    if cfg.get("MODO") not in MODOS:
        cfg["MODO"] = "estacao"
    return cfg


def gravar_configuracao(cfg):
    os.makedirs(PASTA_CONFIG, exist_ok=True)
    tmp = ARQUIVO_CONFIG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("# Control Paper - configuração do agente (gerada pelo comando 'controlpaper')\n")
        for k in sorted(cfg):
            f.write(f"{k}={cfg[k]}\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, ARQUIVO_CONFIG)
