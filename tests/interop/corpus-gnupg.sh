#!/bin/sh
# Add to the corpus corpus.mjs wrote the messages GnuPG writes for its keys, listed in its
# manifest.json. Argument: the directory corpus.mjs wrote to. Needs gpg and jq.
#
# GnuPG only encrypts here: it would need an agent and the private keys to sign.
set -eu

directory=$1
manifest="$directory/manifest.json"
# A keyring of its own: GNUPGHOME if set (an empty directory), else a temporary one.
if [ -z "${GNUPGHOME:-}" ]; then
  GNUPGHOME=$(mktemp -d)
  trap 'rm -rf "$GNUPGHOME"' EXIT
fi
export GNUPGHOME

version=$(gpg --version | head -n 1 | sed 's/.* //')
jq --arg gnupg "GnuPG $version" '.writers.gnupg = $gnupg | .messages |= map(select(.writer != "gnupg"))' \
  "$manifest" > "$manifest.new"
mv "$manifest.new" "$manifest"
for public in "$directory"/keys/*_public.asc; do
  name=$(basename "$public" _public.asc)
  gpg --batch --quiet --import "$public"
  for compression in zlib uncompressed; do
    if [ "$compression" = zlib ]; then
      algorithm=zlib kind=encrypted_zlib
    else
      algorithm=none kind=encrypted
    fi
    text=$(printf 'Passbolt corpus, %s, GnuPG %s\nline two' "$name" "$kind")
    file="${name}_gnupg_${kind}.asc"
    printf '%s' "$text" | gpg --batch --quiet --trust-model always --compress-algo "$algorithm" \
      --recipient "$name@corpus.passbolt.test" --armor --encrypt 2>/dev/null \
      > "$directory/messages/$file"
    jq --arg file "$file" --arg key "$name" --arg compression "$compression" --arg text "$text" \
      '.messages += [{file: $file, key: $key, writer: "gnupg", compression: $compression, signed: false, text: $text}]' \
      "$manifest" > "$manifest.new"
    mv "$manifest.new" "$manifest"
  done
done
