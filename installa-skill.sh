#!/usr/bin/env bash
# Installa la skill antibot-ia per Claude Code e per Codex (e per ogni agente che legge ~/.agents/skills).
# Uso:  ./installa-skill.sh            → per il tuo utente (~/.claude/skills, ~/.codex/skills, ~/.agents/skills)
#       ./installa-skill.sh progetto   → solo nel progetto corrente (./.claude/skills, ./.agents/skills)
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
if [ "${1:-}" = "progetto" ]; then
  DESTS=("$PWD/.claude/skills/antibot-ia" "$PWD/.agents/skills/antibot-ia")
else
  DESTS=("$HOME/.claude/skills/antibot-ia" "$HOME/.codex/skills/antibot-ia" "$HOME/.agents/skills/antibot-ia")
fi
for d in "${DESTS[@]}"; do
  mkdir -p "$d"
  cp "$SRC/skill/antibot-ia/SKILL.md" "$d/"
  cp -r "$SRC/nginx" "$SRC/node" "$SRC/python" "$SRC/firewall" "$SRC/pagine" "$SRC/prove" "$d/"
  mkdir -p "$d/docs"                      # la nota sul rafforzamento, citata nella skill
  cp "$SRC/docs/rafforzamento-controlli.md" "$d/docs/"
  echo "installata in $d"
done
echo "Claude Code: la trovi con /antibot-ia (o la usa da sola quando serve). Codex: riavvialo per vederla."
