#!/bin/sh
set -e
cd "$(dirname "$0")"
echo "START build of snimirage from src/snimirage"
find src -name __pycache__ -type d -prune -exec rm -rf {} +
python3 -m zipapp src -c -m "snimirage.cli:main" -p "/usr/bin/env python3" -o snimirage
python3 -m zipapp src -c -m "snimirage.easy:main" -p "/usr/bin/env python3" -o easy-mirage
ls -l snimirage easy-mirage
chmod +x snimirage easy-mirage
echo "..."
echo "run it with: ./snimirage help"

