#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
python_bin=${PYTHON_BIN:-python3}
key=anonymization.key
rotate=false
while (($#)); do
 case "$1" in
 --key-file) key="${2:?Missing key path}"; shift 2;;
 --offline) shift;; # always offline
 --rotate-key) rotate=true; shift;;
 -h|--help) echo 'Usage: ./install.sh [--key-file PATH] [--offline] [--rotate-key]'; exit 0;;
 *) echo 'Unknown installer option' >&2; exit 2;;
 esac
done
command -v "$python_bin" >/dev/null || { echo 'Python interpreter not found' >&2; exit 1; }
"$python_bin" -c 'import sys; sys.exit(0 if sys.version_info >= (3,7) else "Python 3.7+ required")'
"$python_bin" sanitize_diag.py --help >/dev/null
if $rotate; then
 read -r -p 'Changing the key changes pseudonyms. Type ROTATE to confirm: ' answer
 [[ "$answer" == ROTATE ]] || exit 1
fi
"$python_bin" - "$key" "$rotate" <<'PY'
import os, pathlib, re, secrets, sys, tempfile
p=pathlib.Path(sys.argv[1]); rotate=sys.argv[2]=='true'
if p.is_symlink() or (p.exists() and not p.is_file()): sys.exit('Key must be a regular non-symlink file')
if p.exists() and not rotate:
    if not re.fullmatch(rb'[0-9a-fA-F]{64}',p.read_bytes().strip()): sys.exit('Invalid existing key; use --rotate-key to replace it explicitly')
    p.chmod(0o600); print('Existing key preserved')
else:
    fd,name=tempfile.mkstemp(prefix='.key-',dir=str(p.parent))
    try:
        with os.fdopen(fd,'w') as f: f.write(secrets.token_hex(32)+'\n')
        if rotate: os.replace(name,str(p))
        else: os.link(name,str(p))
        print('Key generated')
    finally:
        try: os.unlink(name)
        except FileNotFoundError: pass
PY
printf 'diag_sanitizer v0.16 installation complete. No npm, pip or Node.js required.\nPython: '
"$python_bin" --version
command -v ansible-inventory >/dev/null || echo 'Optional: use --inventory-json or install Ansible for native inventory resolution.'
