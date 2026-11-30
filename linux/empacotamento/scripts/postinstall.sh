#!/bin/sh
# Control Paper - depois de instalar/atualizar.
#   .deb: $1 = configure (e $2 = versão antiga, se for atualização)
#   .rpm: $1 = 1 (instalação) ou 2+ (atualização)
# Variáveis opcionais na instalação:  CP_MODO=servidor  CP_CHAVE=CP-SRV-...
set -e
BIN=/opt/controlpaper/controlpaper
CONF_DIR=/etc/controlpaper
CRED=$CONF_DIR/chave-maquina.cred
DROPIN_DIR=/etc/systemd/system/controlpaper.service.d
TEM_SYSTEMD=0
[ -d /run/systemd/system ] && TEM_SYSTEMD=1

ATUALIZACAO=0
case "$1" in
    configure) [ -n "$2" ] && ATUALIZACAO=1 ;;
    [2-9]*) ATUALIZACAO=1 ;;
esac

install -d -m 0755 -o root -g root "$CONF_DIR"
install -d -m 0700 -o controlpaper -g controlpaper /var/lib/controlpaper
install -d -m 0750 -o controlpaper -g controlpaper /var/log/controlpaper
install -d -m 0750 -o controlpaper -g controlpaper /var/lib/controlpaper/atualizacao

# ---- modo (estação é o padrão; servidor CUPS: sudo controlpaper modo servidor)
if [ ! -f "$CONF_DIR/agente.conf" ]; then
    MODO="${CP_MODO:-estacao}"
    case "$MODO" in estacao|servidor) ;; *) MODO=estacao ;; esac
    printf 'MODO=%s\n' "$MODO" > "$CONF_DIR/agente.conf"
    chmod 0644 "$CONF_DIR/agente.conf"
fi

# ---- chave da máquina guardada pelo systemd (cifrada com a chave do host / TPM2)
VER_SYSTEMD=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2}' | tr -cd '0-9')
if [ ! -f "$CRED" ] && command -v systemd-creds >/dev/null 2>&1 && [ "${VER_SYSTEMD:-0}" -ge 250 ]; then
    ANTIGA=/var/lib/controlpaper/chave-maquina
    TMP=$(mktemp)
    chmod 0600 "$TMP"
    if [ -f "$ANTIGA" ]; then
        cat "$ANTIGA" > "$TMP"                     # mantém a mesma chave (segredos já cifrados continuam abrindo)
    else
        head -c 32 /dev/urandom > "$TMP"
    fi
    if systemd-creds encrypt --name=chave-maquina "$TMP" "$CRED" >/dev/null 2>&1; then
        chmod 0600 "$CRED"
        [ -f "$ANTIGA" ] && { shred -u "$ANTIGA" 2>/dev/null || rm -f "$ANTIGA"; }
        echo "Control Paper: chave da máquina protegida pelo systemd-creds."
    else
        rm -f "$CRED"
        echo "Control Paper: systemd-creds indisponível; a chave fica em arquivo 0600."
    fi
    shred -u "$TMP" 2>/dev/null || rm -f "$TMP"
fi
if [ -f "$CRED" ] && [ ! -f "$DROPIN_DIR/10-credencial.conf" ]; then
    install -d -m 0755 "$DROPIN_DIR"
    printf '[Service]\nLoadCredentialEncrypted=chave-maquina:%s\n' "$CRED" > "$DROPIN_DIR/10-credencial.conf"
fi

# ---- CUPS: política que segura os trabalhos até o agente decidir
if [ "$TEM_SYSTEMD" = 1 ]; then
    systemctl enable cups.service >/dev/null 2>&1 || true
    systemctl start cups.service >/dev/null 2>&1 || true
fi
if ! "$BIN" cups-configurar; then
    echo "ATENÇÃO: não consegui configurar o CUPS agora. Depois rode: sudo controlpaper cups-configurar" >&2
fi

# ---- serviço
if [ "$TEM_SYSTEMD" = 1 ]; then
    systemctl daemon-reload || true
    systemctl enable controlpaper.service controlpaper-atualizar.path >/dev/null 2>&1 || true
    if [ "$ATUALIZACAO" = 1 ]; then
        systemctl restart controlpaper.service || true
    else
        systemctl start controlpaper.service || true
    fi
    systemctl start controlpaper-atualizar.path >/dev/null 2>&1 || true

    # registro opcional do servidor já na instalação
    if [ -n "$CP_CHAVE" ] && grep -q '^MODO=servidor' "$CONF_DIR/agente.conf"; then
        i=0
        while [ ! -S /run/controlpaper/sessao.sock ] && [ $i -lt 20 ]; do sleep 1; i=$((i+1)); done
        "$BIN" registrar "$CP_CHAVE" || echo "Registre depois com: sudo controlpaper registrar CHAVE" >&2
    fi
fi

if [ "$ATUALIZACAO" = 0 ]; then
    echo ""
    echo "Control Paper instalado. Modo: $(sed -n 's/^MODO=//p' "$CONF_DIR/agente.conf")"
    echo "  Conferir:            controlpaper diagnostico"
    echo "  Servidor de impressão: sudo controlpaper modo servidor && sudo controlpaper registrar CP-SRV-..."
fi
exit 0
