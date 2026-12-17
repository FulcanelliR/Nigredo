#!/usr/bin/env bash
#
# nigredo, convenience launcher
#
# Wraps the run command so you don't have to type the uv incantation by hand.
# It does exactly this, nothing hidden:
#
#     uv run --active python run.py <subcommand>
#     uv run --active python -m prima_materia.adjudicator <args>
#
# nigredo runs as a NORMAL USER, no sudo. Raw nmap scans work because setup.sh
# grants nmap the cap_net_raw capability (see ./setup.sh). Running as the user
# means nothing can be escalated to root, your ~/.config tool settings (e.g.
# subfinder API keys) are read normally, and output files are owned by you.
# Everything runs inside uv's managed virtual environment.
#
# If you ever WANT to run under root instead (e.g. nmap has no capability set),
# just prefix the command yourself:  sudo -E env "PATH=$PATH" ./nigredo.sh start
#
# Usage:
#     ./nigredo.sh init                    # set up the engagement + enter targets
#     ./nigredo.sh start                   # start the run
#     ./nigredo.sh tools                   # install missing external tools
#     ./nigredo.sh adjudicator --folder P  # score a finished run (--audit-only ok)
#
set -euo pipefail

# run from the tool's own directory, wherever it was invoked from
cd "$(dirname "$(readlink -f "$0")")"

# Activate the venv setup.sh created. `uv run` only auto-discovers a venv named
# `.venv`; ours is nigredo-venv (and there is no pyproject.toml for uv to bind a
# project env to), so without this `uv run` would fall back to the system
# interpreter and miss every installed dep. We activate the venv and pass
# `uv run --active` so uv uses this exact environment.
VENV_DIR="nigredo-venv"
if [ -f "$VENV_DIR/bin/activate" ]; then
    # shellcheck disable=SC1091
    source "$VENV_DIR/bin/activate"
else
    echo "[nigredo] venv '$VENV_DIR' not found; run ./setup.sh first." >&2
    exit 1
fi

usage() {
    echo "Usage: ./nigredo.sh <command> [args]"
    echo
    echo "  Single engagement (one target set, one run):"
    echo "    init                     set up the engagement and enter targets"
    echo "    start                    start the run"
    echo
    echo "  Campaign (several clients, each configured, run in parallel):"
    echo "    campaign-init <c1> <c2>  create a folder per client (or run with no"
    echo "                             names to be prompted for them)"
    echo "    campaign-configure       set each client's scan settings"
    echo "                             (add --mode each | --mode same)"
    echo "    campaign-run --all       run every ready client in parallel"
    echo "                             (or name clients; --max-parallel N, --dry-run)"
    echo "    campaign-status          show which clients are ready/running/done"
    echo
    echo "  Other:"
    echo "    tools                    install missing external tools (interactive)"
    echo "                             (alias: install-missing)"
    echo "    adjudicator --folder P   score/adjudicate a finished run's results"
    echo "                             (add --audit-only for a verdict-only pass;"
    echo "                              any extra flags are forwarded as-is)"
    echo
    exit 1
}

[ $# -ge 1 ] || usage

CMD="$1"; shift || true
case "$CMD" in
    init)   MODE="run";    SUBCMD="engagement-init" ;;
    start)  MODE="run";    SUBCMD="engagement" ;;
    campaign-init)      MODE="run"; SUBCMD="campaign init" ;;
    campaign-configure) MODE="run"; SUBCMD="campaign configure" ;;
    campaign-run)       MODE="run"; SUBCMD="campaign run" ;;
    campaign-status)    MODE="run"; SUBCMD="campaign status" ;;
    tools|install-missing)
            MODE="run";    SUBCMD="install-missing" ;;
    adjudicator|adjudicate)
            MODE="module"; SUBCMD="prima_materia.adjudicator" ;;
    -h|--help|help) usage ;;
    *) echo "Unknown command: $CMD"; echo; usage ;;
esac

# nigredo runs as the current user, NO auto-sudo. nmap's cap_net_raw (granted
# by setup.sh) covers raw scans; nothing else in the pipeline needs root. If
# you deliberately launched this under sudo, it still runs fine (caps are moot
# as root). Extra args ("$@"), e.g. the adjudicator's --folder / --audit-only , 
# are forwarded verbatim.
if [ "$MODE" = "module" ]; then
    exec uv run --active python -m "$SUBCMD" "$@"
else
    # $SUBCMD is intentionally UNQUOTED here: campaign commands set it to two
    # tokens ("campaign init") that must split into two argv words. The other
    # subcommands are single tokens with no spaces, so word-splitting is a no-op
    # for them. Extra user args ("$@") stay quoted and are forwarded verbatim.
    exec uv run --active python run.py $SUBCMD "$@"
fi
