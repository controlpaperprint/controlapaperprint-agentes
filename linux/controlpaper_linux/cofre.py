# -*- coding: utf-8 -*-
"""
Cofre da máquina: o equivalente Linux do DPAPI (escopo da máquina) do agente Windows.

- Uma chave aleatória de 32 bytes por computador.
- Quando o systemd tem "systemd-creds", o instalador guarda essa chave CIFRADA com
  a chave do host (e com o chip TPM2, se existir) e o systemd só entrega a chave
  ao serviço na hora de iniciar ($CREDENTIALS_DIRECTORY). O arquivo copiado para
  outro computador não abre.
- Sem systemd-creds: arquivo com permissão 0600, só o usuário do serviço lê.
- Segredos (token, senha salva, refresh token) são cifrados com AES-256-GCM.
- O HMAC do cache offline usa uma chave derivada desta (nunca o AGENT_SECRET).
"""
import os
import hmac
import base64
import hashlib
import logging
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

NOME_CREDENCIAL = "chave-maquina"
PREFIXO = "v1:"
_AAD = b"controlpaper"


class ErroCofre(Exception):
    pass


class Cofre:
    def __init__(self, arquivo=None):
        self.arquivo = arquivo or os.path.join(config.PASTA_ESTADO, NOME_CREDENCIAL)
        self._chave = None

    # ------------------------------------------------------------------ chave
    def _ler_credencial_systemd(self):
        pasta = os.environ.get("CREDENTIALS_DIRECTORY")
        if pasta:
            caminho = os.path.join(pasta, NOME_CREDENCIAL)
            if os.path.exists(caminho):
                with open(caminho, "rb") as f:
                    return f.read()
        return None

    def _ler_ou_criar_arquivo(self):
        if os.path.exists(self.arquivo):
            st = os.stat(self.arquivo)
            if st.st_mode & 0o077:
                logging.warning(f"[cofre] {self.arquivo} com permissão aberta demais ({oct(st.st_mode & 0o777)}); corrigindo para 0600.")
                try:
                    os.chmod(self.arquivo, 0o600)
                except OSError:
                    pass
            with open(self.arquivo, "rb") as f:
                return f.read()
        os.makedirs(os.path.dirname(self.arquivo), exist_ok=True)
        nova = secrets.token_bytes(32)
        fd = os.open(self.arquivo, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, nova)
        finally:
            os.close(fd)
        logging.info("[cofre] Chave desta máquina gerada (arquivo 0600).")
        return nova

    def chave(self):
        if self._chave is None:
            bruta = self._ler_credencial_systemd() or self._ler_ou_criar_arquivo()
            if len(bruta) < 32:
                raise ErroCofre("chave da máquina inválida (menos de 32 bytes)")
            self._chave = hashlib.sha256(b"controlpaper-cofre|" + bruta).digest()
        return self._chave

    def chave_hmac(self):
        return hmac.new(self.chave(), b"controlpaper-hmac-cache", hashlib.sha256).digest()

    # ------------------------------------------------------------------ cifra
    def proteger(self, dados: bytes) -> str:
        if isinstance(dados, str):
            dados = dados.encode("utf-8")
        nonce = secrets.token_bytes(12)
        cifrado = AESGCM(self.chave()).encrypt(nonce, dados, _AAD)
        return PREFIXO + base64.b64encode(nonce + cifrado).decode("ascii")

    def abrir(self, texto: str) -> bytes:
        if not texto or not str(texto).startswith(PREFIXO):
            raise ErroCofre("valor não foi cifrado por este cofre")
        bruto = base64.b64decode(str(texto)[len(PREFIXO):])
        return AESGCM(self.chave()).decrypt(bruto[:12], bruto[12:], _AAD)

    # atalhos para texto
    def proteger_texto(self, texto):
        return self.proteger(texto.encode("utf-8")) if texto else None

    def abrir_texto(self, valor):
        if not valor:
            return None
        try:
            return self.abrir(valor).decode("utf-8")
        except Exception as e:
            logging.error(f"[cofre] Não foi possível abrir um segredo ({e}). Banco copiado de outra máquina?")
            return None
