#!/bin/sh
set -e

REPO_RAW_URL="${CHATGPT_TOOLS_RAW_URL:-https://raw.githubusercontent.com/sumitvoid/chatgpt-tools/main}"

# Detect if invoked from a local checkout
LOCAL_DIR=""
if [ -n "$0" ] && [ -f "$0" ]; then
    CAND_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)
    if [ -n "$CAND_DIR" ] && [ -f "$CAND_DIR/scripts/run.py" ] && [ -f "$CAND_DIR/requirements.txt" ]; then
        LOCAL_DIR="$CAND_DIR"
    fi
fi

if [ -n "$LOCAL_DIR" ]; then
    INSTALL_DIR="$LOCAL_DIR"
elif [ "$(basename "$(pwd)")" = "chatgpt-tools" ]; then
    INSTALL_DIR="$(pwd)"
else
    INSTALL_DIR="$(pwd)/chatgpt-tools"
fi

BIN_DIR="${HOME}/.local/bin"
LAUNCHER="${BIN_DIR}/chatgpt"

mkdir -p "${INSTALL_DIR}/scripts" "${INSTALL_DIR}/cookies" "${BIN_DIR}"
touch "${INSTALL_DIR}/cookies/.gitkeep"

if [ -z "$LOCAL_DIR" ]; then
    echo "Downloading chatgpt-tools into ${INSTALL_DIR}..."
    curl -fsSL "${REPO_RAW_URL}/requirements.txt" -o "${INSTALL_DIR}/requirements.txt"
    curl -fsSL "${REPO_RAW_URL}/README.md" -o "${INSTALL_DIR}/README.md" 2>/dev/null || true
    curl -fsSL "${REPO_RAW_URL}/scripts/check_chatgpt_cookies.py" -o "${INSTALL_DIR}/scripts/check_chatgpt_cookies.py"
    curl -fsSL "${REPO_RAW_URL}/scripts/proxy_pool.py" -o "${INSTALL_DIR}/scripts/proxy_pool.py"
    curl -fsSL "${REPO_RAW_URL}/scripts/run.py" -o "${INSTALL_DIR}/scripts/run.py"
fi

if command -v python3 >/dev/null 2>&1; then
    python3 -m pip install -q -r "${INSTALL_DIR}/requirements.txt" --break-system-packages 2>/dev/null || \
    python3 -m pip install -q -r "${INSTALL_DIR}/requirements.txt" --user 2>/dev/null || true
fi

cat > "${LAUNCHER}" <<EOF
#!/bin/sh
exec python3 "${INSTALL_DIR}/scripts/run.py" "\$@"
EOF

chmod +x "${LAUNCHER}"
echo "Installed 'chatgpt' command at ${LAUNCHER}"
echo "Run 'chatgpt' to start."
