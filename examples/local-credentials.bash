# Source once from the project's root in a dedicated Bash shell. No secret is exported.
set +x
set +a
unset -v MEMOMIND_ADMIN_TOKEN MEMOMIND_READ_TOKEN _memo_admin _memo_read || return 1
: "${MEMOMIND_PYTHON:=$PWD/.venv/bin/python}"
: "${MEMOMIND_PORT:=18790}"
_memo_admin=$("$MEMOMIND_PYTHON" -I -B -c 'import secrets; print(secrets.token_urlsafe(32))') || return 1
_memo_read=$("$MEMOMIND_PYTHON" -I -B -c 'import secrets; print(secrets.token_urlsafe(32))') || return 1

# Run as `memo_serve ... &` or `(memo_serve ...)`: exec keeps the bridge PID as the job PID.
memo_serve() {
    set +x
    MEMOMIND_ADMIN_TOKEN="$_memo_admin" MEMOMIND_READ_TOKEN="$_memo_read" \
        exec "$MEMOMIND_PYTHON" -B -m memomind_bridge --port "$MEMOMIND_PORT" serve "$@"
}

memo_admin() (
    set +x
    case "$1" in
        pair-start|pair-access|pending|approve|revoke|status) ;;
        *) return 2 ;;
    esac
    unset -v MEMOMIND_READ_TOKEN || return 1
    MEMOMIND_ADMIN_TOKEN="$_memo_admin" \
        exec "$MEMOMIND_PYTHON" -B -m memomind_bridge --port "$MEMOMIND_PORT" "$@"
)

memo_read_run() (
    set +x
    unset -v MEMOMIND_ADMIN_TOKEN _memo_admin || return 1
    export -n _memo_read || return 1
    MEMOMIND_READ_TOKEN="$_memo_read" exec "$@"
)
