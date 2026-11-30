#!/bin/sh
# Control Paper - antes de remover.
#   .deb: $1 = remove | upgrade | deconfigure | failed-upgrade
#   .rpm: $1 = 0 (remoção) ou 1+ (atualização: NÃO desfaz nada)
set +e
case "$1" in
    remove|deconfigure|0) ;;
    *) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
    systemctl disable --now controlpaper-atualizar.path controlpaper.service >/dev/null 2>&1
fi
# libera os trabalhos retidos, devolve as filas ao padrão e tira a política do CUPS
/opt/controlpaper/controlpaper cups-remover
exit 0
