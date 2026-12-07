#!/usr/bin/env bash
# Generate the OpenPGP keys of the test users ada, betty and carol: Ed25519 primary key (sign,
# certify) + Curve25519 encryption subkey, as Passbolt 5 accepts them. TEST ONLY, never commit them.
#
# Usage: infra/gen_keys.sh [OUT_DIR]   (default: infra/keys, which must not hold keys yet)
#
# Passphrase of each key: $BENCH_PASSPHRASE_ADA, $BENCH_PASSPHRASE_BETTY, $BENCH_PASSPHRASE_CAROL
# when set, otherwise 24 random URL-safe characters. They are written to OUT_DIR/passphrases.json (mode
# 600, git-ignored), read by seed_data.py. gpg runs in a temporary GNUPGHOME, deleted on exit:
# the keyring of the user is never touched.
set -euo pipefail
out="${1:-$(cd "$(dirname "$0")" && pwd)/keys}"
mkdir -p "$out"
if compgen -G "$out/*.asc" >/dev/null || [[ -e "$out/passphrases.json" ]]; then
  echo "$out already holds keys: remove them first (and the snapshot, see down.sh --purge)" >&2
  exit 1
fi
GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT
chmod 700 "$GNUPGHOME"

umask 077
declare -A passes
for user in ada betty carol; do
  var="BENCH_PASSPHRASE_${user^^}"
  pass="${!var:-$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')}"
  uid="$user (SDK BENCH TEST ONLY) <$user@passbolt.test>"
  gpg --batch --quiet --pinentry-mode loopback --passphrase "$pass" \
    --quick-gen-key "$uid" ed25519 sign,cert never
  fpr="$(gpg --batch --with-colons --list-secret-keys "=$uid" | awk -F: '/^fpr:/ {print $10; exit}')"
  gpg --batch --quiet --pinentry-mode loopback --passphrase "$pass" \
    --quick-add-key "$fpr" cv25519 encr never
  gpg --batch --armor --export "$fpr" >"$out/${user}_public.asc"
  gpg --batch --armor --pinentry-mode loopback --passphrase "$pass" \
    --export-secret-keys "$fpr" >"$out/${user}_private.asc"
  passes[$user]="$pass"
  echo "$user: $fpr"
done
PASS_ADA="${passes[ada]}" PASS_BETTY="${passes[betty]}" PASS_CAROL="${passes[carol]}" python3 -c '
import json, os, sys
users = ("ada", "betty", "carol")
json.dump({u: os.environ["PASS_" + u.upper()] for u in users}, open(sys.argv[1], "w"), indent=2)
' "$out/passphrases.json"
chmod 644 "$out"/*_public.asc
echo "keys and passphrases written to $out"
