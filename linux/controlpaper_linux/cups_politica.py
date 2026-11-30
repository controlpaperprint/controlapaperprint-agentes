# -*- coding: utf-8 -*-
"""
Configuração do CUPS feita na instalação e na remoção do pacote (como root).

Instalar:
  1) Acrescenta a política <Policy controlpaper> ao cupsd.conf, entre marcadores.
     Igual à política padrão do CUPS, com UMA diferença: liberar, reiniciar,
     mover e mudar atributos de um trabalho passa a exigir o grupo de
     administração do CUPS. Assim o usuário não solta a própria impressão retida.
  2) Acrescenta o grupo "controlpaper" ao SystemGroup do cups-files.conf. Só o
     usuário do serviço está nesse grupo: ele ganha a administração do CUPS e
     nada mais (não usamos lpadmin/wheel/sudo).
  3) Confere a sintaxe (cupsd -t) antes de reiniciar; se der erro, volta o backup.
Remover:
  - Libera os trabalhos retidos (sem o agente, ninguém mais liberaria),
    devolve as filas à política padrão sem retenção, tira a política e o grupo.
"""
import os
import re
import shutil
import logging
import subprocess
from datetime import datetime

from . import config

CUPSD_CONF = "/etc/cups/cupsd.conf"
CUPS_FILES_CONF = "/etc/cups/cups-files.conf"
INICIO = "# >>> controlpaper (não edite entre estas linhas; o pacote controlpaper mantém)"
FIM = "# <<< controlpaper"
GRUPO = "controlpaper"
_ENV_C = dict(os.environ, LANG="C", LC_ALL="C")

BLOCO_POLITICA = f"""{INICIO}
<Policy {config.NOME_POLITICA_CUPS}>
  JobPrivateAccess default
  JobPrivateValues default
  SubscriptionPrivateAccess default
  SubscriptionPrivateValues default
  <Limit Create-Job Print-Job Print-URI Validate-Job>
    Order deny,allow
  </Limit>
  <Limit Send-Document Send-URI Hold-Job Purge-Jobs Create-Job-Subscription Renew-Subscription Cancel-Subscription Get-Notifications Cancel-Current-Job Suspend-Current-Job Cancel-My-Jobs Close-Job>
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit Release-Job Restart-Job Set-Job-Attributes Reprocess-Job Resume-Job CUPS-Move-Job>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit CUPS-Get-Document>
    AuthType Default
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit CUPS-Add-Modify-Printer CUPS-Delete-Printer CUPS-Add-Modify-Class CUPS-Delete-Class CUPS-Set-Default CUPS-Get-Devices>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit Pause-Printer Resume-Printer Enable-Printer Disable-Printer Pause-Printer-After-Current-Job Hold-New-Jobs Release-Held-New-Jobs Deactivate-Printer Activate-Printer Restart-Printer Shutdown-Printer Startup-Printer Promote-Job Schedule-Job-After Cancel-Jobs CUPS-Accept-Jobs CUPS-Reject-Jobs>
    AuthType Default
    Require user @SYSTEM
    Order deny,allow
  </Limit>
  <Limit Cancel-Job>
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit CUPS-Authenticate-Job>
    AuthType Default
    Require user @OWNER @SYSTEM
    Order deny,allow
  </Limit>
  <Limit All>
    Order deny,allow
  </Limit>
</Policy>
{FIM}
"""


def _ler(caminho):
    with open(caminho, "r", encoding="utf-8", errors="ignore") as f:
        return f.read()


def _gravar(caminho, texto):
    st = os.stat(caminho)
    tmp = caminho + ".controlpaper.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(texto)
    os.chmod(tmp, st.st_mode & 0o7777)
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.replace(tmp, caminho)


def _sem_bloco(texto):
    return re.sub(re.escape(INICIO) + r".*?" + re.escape(FIM) + r"\n?", "", texto, flags=re.S)


def com_politica(texto):
    texto = _sem_bloco(texto)
    if not texto.endswith("\n"):
        texto += "\n"
    return texto + BLOCO_POLITICA


def com_grupo(texto, adicionar=True):
    """Acrescenta (ou tira) o grupo controlpaper na linha SystemGroup do cups-files.conf."""
    linhas, achou = [], False
    for linha in texto.splitlines():
        partes = linha.split()
        if partes and partes[0] == "SystemGroup":
            achou = True
            grupos = [g for g in partes[1:] if g != GRUPO]
            if adicionar:
                grupos.append(GRUPO)
            linha = "SystemGroup " + " ".join(grupos) if grupos else "SystemGroup root"
        linhas.append(linha)
    if not achou and adicionar:
        # Sem SystemGroup explícito o CUPS usa o padrão da distribuição; mantemos o root
        # e os grupos de administração mais comuns que existirem, e acrescentamos o nosso.
        existentes = [g for g in ("lpadmin", "sys", "root") if _grupo_existe(g)]
        linhas.append("SystemGroup " + " ".join(existentes + [GRUPO]))
    return "\n".join(linhas) + "\n"


def _grupo_existe(nome):
    try:
        import grp
        grp.getgrnam(nome)
        return True
    except KeyError:
        return False


def _cupsd_valido():
    cupsd = shutil.which("cupsd") or "/usr/sbin/cupsd"
    r = subprocess.run([cupsd, "-t"], capture_output=True, text=True, env=_ENV_C)
    return r.returncode == 0, (r.stdout + r.stderr).strip()


def reiniciar_cups():
    for comando in (["systemctl", "try-restart", "cups.service"], ["systemctl", "try-restart", "cups"],
                    ["service", "cups", "restart"]):
        if shutil.which(comando[0]):
            r = subprocess.run(comando, capture_output=True, text=True, env=_ENV_C)
            if r.returncode == 0:
                return True
    return False


def configurar(reiniciar=True):
    if not os.path.exists(CUPSD_CONF):
        print("CUPS não encontrado (/etc/cups/cupsd.conf). Instale o pacote cups e rode: controlpaper cups-configurar")
        return 1
    marca = datetime.now().strftime("%Y%m%d%H%M%S")
    copias = {}
    for caminho, nova in ((CUPSD_CONF, com_politica(_ler(CUPSD_CONF))),
                          (CUPS_FILES_CONF, com_grupo(_ler(CUPS_FILES_CONF), True) if os.path.exists(CUPS_FILES_CONF) else None)):
        if nova is None:
            continue
        backup = f"{caminho}.antes-controlpaper.{marca}"
        shutil.copy2(caminho, backup)
        copias[caminho] = backup
        _gravar(caminho, nova)
    ok, saida = _cupsd_valido()
    if not ok:
        for caminho, backup in copias.items():
            shutil.copy2(backup, caminho)
        print(f"A configuração do CUPS não passou na conferência (cupsd -t). Nada foi mudado.\n{saida}")
        return 1
    if reiniciar:
        reiniciar_cups()
    print("CUPS configurado para o Control Paper (política 'controlpaper' e grupo de administração).")
    return 0


def remover(reiniciar=True, liberar_retidos=True):
    """Desfaz tudo. Chamado na remoção do pacote (não na atualização)."""
    try:
        from .cups_controle import ControleCups
        from .ipp import ClienteCups
        controle = ControleCups(ClienteCups(usuario="root"))
        if liberar_retidos:
            for t in controle.trabalhos_retidos():
                controle.liberar(t["id"])
        for fila in controle.filas():
            controle.tirar_do_controle(fila)
    except Exception as e:
        print(f"Aviso: não foi possível devolver as filas ao padrão automaticamente ({e}).")
    for caminho, funcao in ((CUPSD_CONF, _sem_bloco),
                            (CUPS_FILES_CONF, lambda t: com_grupo(t, False))):
        if os.path.exists(caminho):
            atual = _ler(caminho)
            novo = funcao(atual)
            if novo != atual:
                _gravar(caminho, novo)
    ok, saida = _cupsd_valido()
    if not ok:
        print(f"Atenção: confira o CUPS (cupsd -t): {saida}")
    if reiniciar:
        reiniciar_cups()
    print("Configuração do Control Paper retirada do CUPS.")
    return 0
