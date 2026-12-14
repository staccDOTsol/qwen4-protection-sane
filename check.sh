#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 -m unittest -v
node --check site/install.js
node --check site/protection.js
node --test tests/site.test.cjs
