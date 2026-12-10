#!/usr/bin/env bash
# Ghost-Recon Installer v3.0.0
# By Gh0st-Bx1 | github.com/Ghost-Bx1
set -euo pipefail

G="\033[92m"; Y="\033[93m"; R="\033[91m"; C="\033[96m"
W="\033[97m"; D="\033[2m"; N="\033[1m"; X="\033[0m"
EQ="════════════════════════════════════════════════════════════════════"
HL="────────────────────────────────────────────────────────────────────"

VERSAO="3.0.0"
AUTO_INSTALL=0
UNINSTALL=0
QUIET=0

usage() {
    echo -e "Uso: $0 [opcoes]"
    echo -e "  ${W}--auto-install${X}   Instalar dependencias Python automaticamente (pip)"
    echo -e "  ${W}--uninstall${X}      Remover ghost-recon do sistema"
    echo -e "  ${W}--quiet${X}          Suprimir banner"
    echo -e "  ${W}--help${X}           Mostrar esta ajuda"
    exit 0
}

for arg in "$@"; do
    case "$arg" in
        --auto-install) AUTO_INSTALL=1 ;;
        --uninstall)    UNINSTALL=1 ;;
        --quiet)        QUIET=1 ;;
        --help|-h)      usage ;;
        *) echo -e "  ${Y}[~]${X} Opcao desconhecida: $arg (ignorada)" ;;
    esac
done

banner() {
    echo -e "${G}╔${EQ}╗${X}"
    echo -e "${G}║${X}                                                                    ${G}║${X}"
    echo -e "${G}║${X}       ${G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠛⠛⠛⠿⠟⠉⠛⠻⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿${X}       ${G}║${X}"
    echo -e "${G}║${X}       ${G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⠉⢀⣠⣤⣶⣶⣶⣶⣶⣶⣤⣀⠢⢝⠻⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿${X}       ${G}║${X}"
    echo -e "${G}║${X}       ${G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⠟⡡⢀⣴⡿⢋⡴⢿⣿⣿⣿⣿⣿⣿⣿⢷⣦⡑⠈⡛⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿${X}       ${G}║${X}"
    echo -e "${G}║${X}       ${G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡏⡜⢠⣾⣿⣤⣋⣴⣿⣿⣿⣿⣿⣿⣿⣿⣷⣌⠻⣶⣦⣤⣤⣀⠉⠻⣿⣿⣿⡿⠿⢛⢛⡻⠿⣿⣿⣿⣿${X}       ${G}║${X}"
    echo -e "${G}║${X}       ${G}⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿${X}       ${G}║${X}"
    echo -e "${G}║${X}                                                                    ${G}║${X}"
    echo -e "${G}║${X}  ${G}${N}GHOST-RECON INSTALLER${X}                                             ${G}║${X}"
    echo -e "${G}║${X}  ${C}v${VERSAO}  ${D}Offensive Reconnaissance Framework${X}                     ${G}║${X}"
    echo -e "${G}║${X}  ${D}${HL:0:44}${X}                      ${G}║${X}"
    echo -e "${G}║${X}  ${W}By Gh0st-Bx1  ${D}|  github.com/Ghost-Bx1${X}                             ${G}║${X}"
    echo -e "${G}║${X}  ${D}${HL:0:44}${X}                      ${G}║${X}"
    echo -e "${G}║${X}                                                                    ${G}║${X}"
    echo -e "${G}╚${EQ}╝${X}"
    echo
}

info()  { echo -e "  ${C}[*]${X} $*"; }
ok()    { echo -e "  ${G}[+]${X} $*"; }
warn()  { echo -e "  ${Y}[~]${X} $*"; }
err()   { echo -e "  ${R}[!]${X} $*"; }
step()  { echo -e "\n${G}  >${X} ${W}${N}$*${X}"; }
die()   { err "$*"; exit 1; }

[[ $QUIET -eq 0 ]] && banner

# ==============================================================================
# UNINSTALL
# ==============================================================================
if [[ $UNINSTALL -eq 1 ]]; then
    step "Desinstalando ghost-recon..."
    REMOVED=0
    for f in "/opt/ghost-recon" "$HOME/.local/share/ghost-recon"; do
        if [[ -d "$f" ]]; then
            rm -rf "$f" && ok "Removido: $f" && REMOVED=1
        fi
    done
    for b in "/usr/local/bin/ghost-recon" "$HOME/.local/bin/ghost-recon"; do
        if [[ -f "$b" ]]; then
            rm -f "$b" && ok "Removido: $b" && REMOVED=1
        fi
    done
    if [[ $REMOVED -eq 0 ]]; then
        warn "Nenhuma instalacao encontrada"
    else
        ok "ghost-recon removido com sucesso"
    fi
    exit 0
fi

# ==============================================================================
# DETECCAO DO SISTEMA
# ==============================================================================
step "Detectando sistema..."

OS="unknown"
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    OS="${ID:-unknown}"
fi
ARCH=$(uname -m)
info "Sistema: $(uname -s) ($ARCH)"
[[ "$OS" != "unknown" ]] && info "Distro: $OS $VERSION_ID"

# Privilegios
IS_ROOT=0
[[ $EUID -eq 0 ]] && IS_ROOT=1

if [[ $IS_ROOT -eq 1 ]]; then
    INSTALL_DIR="/opt/ghost-recon"
    INSTALL_BIN="/usr/local/bin/ghost-recon"
else
    warn "Nao e root - instalando em ~/.local"
    INSTALL_DIR="$HOME/.local/share/ghost-recon"
    INSTALL_BIN="$HOME/.local/bin/ghost-recon"
    mkdir -p "$HOME/.local/bin"
fi
info "Diretorio de instalacao: $INSTALL_DIR"
info "Binario: $INSTALL_BIN"

# ==============================================================================
# VERIFICACAO PYTHON
# ==============================================================================
step "Verificando Python..."

PYTHON=""
for py in python3 python python3.12 python3.11 python3.10 python3.9; do
    if command -v "$py" &>/dev/null; then
        PYTHON=$(command -v "$py")
        break
    fi
done

[[ -z "$PYTHON" ]] && die "Python 3 nao encontrado. Instale com: sudo apt install python3  ou  brew install python3"

PY_VER=$("$PYTHON" -c "import sys; print('{}.{}'.format(*sys.version_info[:2]))")
PY_MAJOR=$("$PYTHON" -c "import sys; print(sys.version_info[0])")
PY_MINOR=$("$PYTHON" -c "import sys; print(sys.version_info[1])")

if [[ $PY_MAJOR -lt 3 ]] || { [[ $PY_MAJOR -eq 3 ]] && [[ $PY_MINOR -lt 8 ]]; }; then
    err "Python $PY_VER encontrado, mas requer Python 3.8+"
    err "Atualize com: sudo apt install python3  ou  brew install python3"
    exit 1
fi

ok "Python $PY_VER ($PYTHON)"

# Verificar pip
PIP=""
for p in pip3 pip; do
    if "$PYTHON" -m pip --version &>/dev/null 2>&1; then
        PIP="$PYTHON -m pip"
        break
    elif command -v "$p" &>/dev/null; then
        PIP="$p"
        break
    fi
done
if [[ -z "$PIP" ]]; then
    warn "pip nao encontrado - instalacao automatica de pacotes desabilitada"
else
    info "pip: $($PIP --version 2>&1 | head -1)"
fi

# ==============================================================================
# VERIFICACAO DE DEPENDENCIAS PYTHON
# ==============================================================================
step "Verificando dependencias Python..."

MISSING_PKGS=()
OPTIONAL_PKGS=()

check_py_pkg() {
    local pkg="$1"
    local import_name="${2:-$1}"
    local required="${3:-optional}"
    if "$PYTHON" -c "import $import_name" 2>/dev/null; then
        ok "$pkg - disponivel"
        return 0
    else
        if [[ "$required" == "required" ]]; then
            err "$pkg - FALTANDO (obrigatorio)"
            MISSING_PKGS+=("$pkg")
        else
            warn "$pkg - nao instalado (opcional, melhora funcionalidades)"
            OPTIONAL_PKGS+=("$pkg")
        fi
        return 1
    fi
}

# Stdlib (sempre disponivel se Python 3.8+)
for mod in ssl socket json threading urllib; do
    "$PYTHON" -c "import $mod" 2>/dev/null && ok "$mod (stdlib) - ok" || err "$mod ausente na stdlib (Python corrompido?)"
done

echo
info "Pacotes opcionais:"
check_py_pkg "requests"  "requests"  "optional"
check_py_pkg "dnspython" "dns.resolver" "optional"

# Auto-install
if [[ ${#OPTIONAL_PKGS[@]} -gt 0 ]] && [[ -n "$PIP" ]]; then
    if [[ $AUTO_INSTALL -eq 1 ]]; then
        step "Instalando pacotes opcionais..."
        for pkg in "${OPTIONAL_PKGS[@]}"; do
            info "Instalando $pkg..."
            if [[ $IS_ROOT -eq 1 ]]; then
                $PIP install "$pkg" --quiet && ok "$pkg instalado" || warn "Falha ao instalar $pkg"
            else
                $PIP install --user "$pkg" --quiet && ok "$pkg instalado (--user)" || warn "Falha ao instalar $pkg"
            fi
        done
    else
        echo
        warn "Para instalar os opcionais automaticamente, re-execute com:"
        echo -e "       ${W}$0 --auto-install${X}"
        echo -e "  Ou instale manualmente: ${C}${PIP} install ${OPTIONAL_PKGS[*]}${X}"
    fi
fi

if [[ ${#MISSING_PKGS[@]} -gt 0 ]]; then
    die "Dependencias obrigatorias ausentes: ${MISSING_PKGS[*]}"
fi

# ==============================================================================
# VERIFICACAO DE FERRAMENTAS DO SISTEMA
# ==============================================================================
step "Verificando ferramentas do sistema..."

SYS_TOOLS=(
    "curl:curl (HTTP requests - fallback)"
    "dig:dnsutils/bind-utils (DNS queries)"
    "whois:whois (WHOIS lookups)"
    "nmap:nmap (port scanning - opcional)"
    "jq:jq (JSON processing - opcional)"
    "openssl:openssl (SSL certificate info)"
    "git:git (version control)"
)

MISSING_SYS=()
for entry in "${SYS_TOOLS[@]}"; do
    cmd="${entry%%:*}"
    desc="${entry#*:}"
    if command -v "$cmd" &>/dev/null; then
        ver=$(command "$cmd" --version 2>&1 | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
        ok "$cmd ${ver:+(v$ver)} - disponivel"
    else
        warn "$cmd nao encontrado - $desc"
        MISSING_SYS+=("$cmd")
    fi
done

if [[ ${#MISSING_SYS[@]} -gt 0 ]]; then
    echo
    info "Para instalar ferramentas ausentes:"
    if command -v apt-get &>/dev/null; then
        echo -e "       ${C}sudo apt-get install -y ${MISSING_SYS[*]}${X}"
    elif command -v brew &>/dev/null; then
        echo -e "       ${C}brew install ${MISSING_SYS[*]}${X}"
    elif command -v yum &>/dev/null; then
        echo -e "       ${C}sudo yum install -y ${MISSING_SYS[*]}${X}"
    elif command -v pacman &>/dev/null; then
        echo -e "       ${C}sudo pacman -S ${MISSING_SYS[*]}${X}"
    fi
fi

# ==============================================================================
# VERIFICACAO DE CONECTIVIDADE (opcional)
# ==============================================================================
step "Verificando conectividade de rede..."
if "$PYTHON" -c "
import urllib.request, ssl, sys
ctx = ssl.create_default_context()
try:
    urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx)).open('https://1.1.1.1', timeout=5)
    sys.exit(0)
except:
    sys.exit(1)
" 2>/dev/null; then
    ok "Conectividade HTTPS - ok"
else
    warn "Sem conectividade HTTPS (alguns modulos exigem rede)"
fi

if "$PYTHON" -c "
import socket
try:
    socket.getaddrinfo('example.com', 80)
    exit(0)
except:
    exit(1)
" 2>/dev/null; then
    ok "Resolucao DNS - ok"
else
    warn "Resolucao DNS falhou - verifique /etc/resolv.conf"
fi

# ==============================================================================
# INSTALACAO
# ==============================================================================
step "Instalando ghost-recon v${VERSAO}..."

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ ! -f "$SCRIPT_DIR/ghost-recon.py" ]] && die "ghost-recon.py nao encontrado em $SCRIPT_DIR"

mkdir -p "$INSTALL_DIR"
cp "$SCRIPT_DIR/ghost-recon.py" "$INSTALL_DIR/ghost-recon.py"
chmod +x "$INSTALL_DIR/ghost-recon.py"
ok "Copiado: ghost-recon.py -> $INSTALL_DIR/"

# Copiar README e LICENSE se existirem
for extra in README.md LICENSE; do
    [[ -f "$SCRIPT_DIR/$extra" ]] && cp "$SCRIPT_DIR/$extra" "$INSTALL_DIR/" && info "Copiado: $extra"
done

# Criar wrapper
mkdir -p "$(dirname "$INSTALL_BIN")"
cat > "$INSTALL_BIN" << WRAPPER
#!/usr/bin/env bash
exec "${PYTHON}" "${INSTALL_DIR}/ghost-recon.py" "\$@"
WRAPPER
chmod +x "$INSTALL_BIN"
ok "Wrapper criado: $INSTALL_BIN"

# Verificar PATH
if [[ $IS_ROOT -eq 0 ]]; then
    if ! echo "$PATH" | grep -q "$HOME/.local/bin"; then
        echo
        warn "~/.local/bin nao esta no PATH"
        warn "Adicione ao ~/.bashrc ou ~/.zshrc:"
        echo -e "       ${C}export PATH=\"\$HOME/.local/bin:\$PATH\"${X}"
    fi
fi

# ==============================================================================
# VERIFICACAO FINAL
# ==============================================================================
step "Verificando instalacao..."

if "$PYTHON" "$INSTALL_DIR/ghost-recon.py" --no-banner --help &>/dev/null; then
    ok "ghost-recon.py executa corretamente"
else
    warn "ghost-recon.py retornou erro (pode ser normal se modulos opcionais ausentes)"
fi

# Teste de sintaxe
if "$PYTHON" -m py_compile "$INSTALL_DIR/ghost-recon.py" 2>/dev/null; then
    ok "Sintaxe Python valida"
else
    err "Erro de sintaxe no ghost-recon.py - instalacao pode estar corrompida"
fi

# Versao instalada
INST_VER=$("$PYTHON" "$INSTALL_DIR/ghost-recon.py" --no-banner --help 2>&1 | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || echo "?")
ok "Versao instalada: ${INST_VER}"

# ==============================================================================
# RESUMO
# ==============================================================================
echo
echo -e "${G}  ╔══════════════════════════════════════════════════╗${X}"
echo -e "${G}  ║${X}  ${G}${N}Instalacao concluida!${X}                           ${G}║${X}"
echo -e "${G}  ╠══════════════════════════════════════════════════╣${X}"
echo -e "${G}  ║${X}  ${D}Binario :${X} ${W}${INSTALL_BIN}${X}"
echo -e "${G}  ║${X}  ${D}Arquivos:${X} ${W}${INSTALL_DIR}/${X}"
echo -e "${G}  ╠══════════════════════════════════════════════════╣${X}"
echo -e "${G}  ║${X}  ${C}Uso rapido:${X}                                     ${G}║${X}"
echo -e "${G}  ║${X}  ${W}ghost-recon -d example.com --completo${X}            ${G}║${X}"
echo -e "${G}  ║${X}  ${W}ghost-recon -d example.com --dns --ssl --waf${X}     ${G}║${X}"
echo -e "${G}  ║${X}  ${W}ghost-recon -d example.com --cloud --graphql${X}     ${G}║${X}"
echo -e "${G}  ║${X}  ${W}ghost-recon -d example.com --completo --html-output report.html${X}"
echo -e "${G}  ╠══════════════════════════════════════════════════╣${X}"
echo -e "${G}  ║${X}  ${D}Desinstalar:${X} ${W}$0 --uninstall${X}             ${G}║${X}"
echo -e "${G}  ╚══════════════════════════════════════════════════╝${X}"
echo
