#!/bin/sh
# Control Paper - depois de remover.
#   .deb: $1 = remove | purge | upgrade | ...
#   .rpm: $1 = 0 (remoção) ou 1+ (atualização)
set +e
case "$1" in
    remove|0)
        rm -f /etc/systemd/system/controlpaper.service.d/10-credencial.conf
        rmdir /etc/systemd/system/controlpaper.service.d 2>/dev/null
        [ -d /run/systemd/system ] && systemctl daemon-reload
        ;;
    purge)
        rm -rf /etc/systemd/system/controlpaper.service.d /etc/controlpaper \
               /var/lib/controlpaper /var/log/controlpaper
        [ -d /run/systemd/system ] && systemctl daemon-reload
        getent passwd controlpaper >/dev/null && userdel controlpaper
        getent group controlpaper >/dev/null && groupdel controlpaper
        ;;
esac
exit 0
