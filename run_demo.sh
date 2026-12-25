#!/usr/bin/env bash
cd "$(dirname "$0")"
python3 -m aegis_soc demo
echo "Open aegis_state/reports/dashboard.html"
