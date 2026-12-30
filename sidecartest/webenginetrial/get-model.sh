#!/bin/sh
# get-model.sh <work folder> web             Google's web file of Gemma 4 E2B, by its commit; resumes where it stopped. Slowly: 4 MB a
#                                          second, or RATE. Not with 45 GB or less free on /.
# get-model.sh <work folder> general <path>  the apps' file, cloned from where this computer has it
# Either is checked against its SHA-256 and gets its chunk index.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "${1:?the work folder}" && pwd)
case ${2:?web or general} in
  web) name=gemma-4-E2B-it-gpu.litertlm size=2386877044 sum=3128b3d7ac7f261fce24d69fb25f1c6138be9abda54f54d6693c759564121396 ;;
  general) name=gemma-4-E2B-it.litertlm size=2481831936 sum=3bbd6af6e175fec302cf1a0ebbbf13a0dd15a446215e20abec980042d9f27415 from=${3:?the file} ;;
  *) echo "web or general" >&2; exit 2 ;;
esac
mkdir -p "$work/models"
cd "$work/models"
if [ ! -f "$name" ]; then
  if [ "$2" = general ]; then
    /bin/cp -c "$from" "$name.part"
  else
    free=$(/bin/df -g / | awk 'NR == 2 { print $4 }')
    [ "$free" -gt 45 ] || { echo "only $free GB are free" >&2; exit 1; }
    nice curl -sSfL --limit-rate "${RATE:-4M}" --proto '=https' --retry 3 -C - -o "$name.part" \
      "https://huggingface.co/litert-community/gemma-4-E2B-it-litert-lm/resolve/c6a1202a829ddd234650c1adaebfa7215c935c8b/$name"
  fi
  [ "$(/usr/bin/stat -f %z "$name.part")" = "$size" ] || { echo "the size is wrong" >&2; exit 1; }
  echo "$sum  $name.part" | nice shasum -a 256 -c -
  mv "$name.part" "$name"
fi
nice node "$here/trial.mjs" index "$work/models/$name"
