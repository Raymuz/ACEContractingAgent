#!/usr/bin/env bash
set -euo pipefail
: "${ACE_INTERNAL_API_TOKEN:?HF secret ACE_INTERNAL_API_TOKEN required}"
export ACE_DEV_MODE=0
export ACE_BACKEND_URL=http://127.0.0.1:7861
export ACE_MODEL_REGISTRY=/opt/ace/backend/MODEL_REGISTRY.json
export ACE_ADAPTERS_ROOT=/opt/ace/models/adapters
export ACE_BASE_MODEL_PATH=/opt/ace/models/base

# ACE R5 Release 1: CPU + server-side GPT, not native GPU model serving.
export ACE_C2_CONTROLLER_ENABLED=1
export ACE_C2_MODEL_ENABLED=1
export ACE_OPENAI_MODEL="${ACE_OPENAI_MODEL:-gpt-4.1-mini}"
export ACE_GPU_CHAT_ENABLED=0
export ACE_MAX_GPT_REQUESTS_PER_MINUTE="${ACE_MAX_GPT_REQUESTS_PER_MINUTE:-8}"
export ACE_PUBLIC_ASK_ENABLED=1
export ACE_08F_RESEARCH_ENABLED=1
python -m gunicorn --chdir /opt/ace/backend --bind 127.0.0.1:7861 --workers 1 --threads 2 --timeout 180 app:app &
BACKEND_PID=$!
python -m gunicorn --chdir /opt/ace/frontend --bind 0.0.0.0:7860 --workers 2 --threads 2 --timeout 180 app:app &
FRONTEND_PID=$!
cleanup() { kill "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT TERM INT
wait -n "$BACKEND_PID" "$FRONTEND_PID"
# ACE R5 Release 2: official-source drafting; citations remain non-authoritative on applicability.
