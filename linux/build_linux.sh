#!/usr/bin/env bash
# =============================================================================
# Control Paper - build do agente Linux (.deb e .rpm)
#
# Normalmente quem roda é o GitHub Actions (.github/workflows/linux.yml).
# Para rodar à mão (Ubuntu/Debian com python3.12-venv):
#     export CP_AGENT_SECRET='...'          # o mesmo AGENT_SECRET da Vercel
#     ./linux/build_linux.sh                # gera linux/dist/*.deb e *.rpm
#
# Variáveis:
#   CP_AGENT_SECRET     obrigatório: o MESMO AGENT_SECRET da Vercel / agente Windows (>= 16, A-Z a-z 0-9 _ -)
#   VERSAO              opcional (padrão: VERSAO_AGENTE do config.py)
#   PYTHON              opcional (padrão: python3.12, senão python3)
#   NFPM                opcional (padrão: nfpm do PATH)
#   NFPM_RPM_KEY_FILE   opcional: chave GPG privada (arquivo) para assinar o .rpm
#   NFPM_RPM_PASSPHRASE opcional: senha dessa chave
# =============================================================================
set -euo pipefail
umask 077

AQUI="$(cd "$(dirname "$0")" && pwd)"
TRABALHO="$AQUI/build"
DIST="$AQUI/dist"
PYTHON="${PYTHON:-$(command -v python3.12 || command -v python3)}"
NFPM="${NFPM:-nfpm}"

falhar() { echo "ERRO: $*" >&2; exit 1; }
limpar() { rm -f "$TRABALHO/src/segredos_build.py"; }
trap limpar EXIT

# ---- 1. segredo (nunca fica no repositório)
SEGREDO="${CP_AGENT_SECRET:-}"
[ -n "$SEGREDO" ] || falhar "CP_AGENT_SECRET não definido."
[ "${#SEGREDO}" -ge 16 ] || falhar "CP_AGENT_SECRET muito curto (mínimo 16)."
[[ "$SEGREDO" =~ ^[A-Za-z0-9_-]+$ ]] || falhar "CP_AGENT_SECRET com caracteres inválidos (use A-Z a-z 0-9 _ -)."

# ---- 2. versão e arquitetura
if [ -z "${VERSAO:-}" ]; then
    VERSAO="$(sed -n 's/^VERSAO_AGENTE *= *"\([0-9.]*\)".*/\1/p' "$AQUI/controlpaper_linux/config.py")"
fi
[[ "$VERSAO" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || falhar "Versão inválida: '$VERSAO'"
case "$(uname -m)" in
    x86_64) ARQ=amd64 ;;
    aarch64) ARQ=arm64 ;;
    *) falhar "Arquitetura não suportada: $(uname -m)" ;;
esac
export VERSAO ARQ
echo "== Control Paper Linux $VERSAO ($ARQ)"

# ---- 3. código-fonte do build (+ módulos comuns com o agente Windows, em linux/compartilhado)
rm -rf "$TRABALHO" "$DIST"
mkdir -p "$TRABALHO/src" "$DIST"
cp -r "$AQUI/controlpaper_linux" "$TRABALHO/src/"
cp "$AQUI/controlpaper_main.py" "$TRABALHO/src/"
cp "$AQUI"/compartilhado/*.py "$TRABALHO/src/"
find "$TRABALHO/src" -name __pycache__ -prune -exec rm -rf {} +
sed -i "s/^VERSAO_AGENTE *= *\"[0-9.]*\"/VERSAO_AGENTE = \"$VERSAO\"/" "$TRABALHO/src/controlpaper_linux/config.py"
printf '# Gerado pelo build. NÃO versionar.\nAGENT_SECRET = "%s"\n' "$SEGREDO" > "$TRABALHO/src/segredos_build.py"

# ---- 4. ambiente isolado + PyInstaller
"$PYTHON" -m venv "$TRABALHO/venv"
"$TRABALHO/venv/bin/pip" install --quiet --disable-pip-version-check -r "$AQUI/requirements-linux.txt"
( cd "$TRABALHO/src" && "$TRABALHO/venv/bin/pyinstaller" --noconfirm --clean --log-level WARN \
    --onedir --name controlpaper \
    --paths . \
    --hidden-import segredos_build \
    --hidden-import politica_impressao --hidden-import snmp_rede \
    --hidden-import servidor_nucleo --hidden-import medidor_cor \
    --distpath "$TRABALHO/pyi-dist" --workpath "$TRABALHO/pyi-work" --specpath "$TRABALHO" \
    controlpaper_main.py )
limpar
mkdir -p "$AQUI/dist"
rm -rf "$AQUI/dist/controlpaper"
mv "$TRABALHO/pyi-dist/controlpaper" "$AQUI/dist/controlpaper"
chmod -R u=rwX,go=rX "$AQUI/dist/controlpaper"

# ---- 5. conferências do binário
SAIDA="$("$AQUI/dist/controlpaper/controlpaper" versao)"
echo "   binário: $SAIDA"
[[ "$SAIDA" == *"$VERSAO"* ]] || falhar "o binário não mostra a versão $VERSAO"
if grep -rqs --include='*.py' "$SEGREDO" "$AQUI/dist" ; then falhar "segredo em texto puro em .py no dist"; fi

# ---- 6. pacotes
if ! command -v "$NFPM" >/dev/null 2>&1; then
    echo "nfpm não encontrado: binário pronto em $AQUI/dist/controlpaper (sem pacotes)."
    exit 0
fi
if [ ! -s "$AQUI/empacotamento/controlpaper-pacotes.gpg" ]; then
    # Sem chave GPG o pacote instala normalmente, mas a ATUALIZAÇÃO AUTOMÁTICA fica desligada
    # (o atualizador recusa qualquer pacote sem assinatura válida).
    echo "AVISO: sem chave GPG; atualização automática desligada neste pacote." >&2
    : > "$AQUI/empacotamento/controlpaper-pacotes.gpg"
fi
export NFPM_RPM_KEY_FILE="${NFPM_RPM_KEY_FILE:-}"
( cd "$AQUI/empacotamento"
  "$NFPM" package --config nfpm.yaml --packager deb --target "$DIST/"
  "$NFPM" package --config nfpm.yaml --packager rpm --target "$DIST/" )
( cd "$DIST" && ls -1 -- *.deb *.rpm && sha256sum -- *.deb *.rpm > SHA256SUMS )
echo "== pronto: $DIST"
