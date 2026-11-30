#!/bin/sh
# Control Paper - antes de instalar: cria o usuário do serviço (sem login, sem senha).
set -e
NOLOGIN="$(command -v nologin 2>/dev/null || echo /bin/false)"
if ! getent group controlpaper >/dev/null 2>&1; then
    groupadd --system controlpaper
fi
if ! getent passwd controlpaper >/dev/null 2>&1; then
    useradd --system --gid controlpaper --no-create-home \
        --home-dir /var/lib/controlpaper --shell "$NOLOGIN" \
        --comment "Control Paper (servico de impressao)" controlpaper
fi
# grupo lp: ler a fila do CUPS
if getent group lp >/dev/null 2>&1; then
    usermod -a -G lp controlpaper || true
fi
exit 0
