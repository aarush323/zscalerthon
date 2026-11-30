#!/bin/sh
# Download and verify every artefact in deploy/models.lock into a target directory.
# Usage: deploy/fetch-models.sh <target-dir>
# Files found in deploy/cache/ by name are used instead of downloading. Fails on any checksum mismatch. Idempotent: files that already match their checksum are kept.
set -eu

target=${1:?usage: fetch-models.sh <target-dir>}
lock=$(dirname "$0")/models.lock
mkdir -p "$target"

verify() { # <file> <sha256>
	[ -f "$1" ] && [ "$(sha256sum "$1" | cut -d' ' -f1)" = "$2" ]
}

grep -v '^#' "$lock" | while read -r dest sum src; do
	[ -n "$dest" ] || continue
	out="$target/$dest"
	if verify "$out" "$sum"; then
		echo "ok      $dest"
		continue
	fi
	mkdir -p "$(dirname "$out")"
	case "$src" in
	extract:*)
		rest=${src#extract:}
		archive=$target/${rest%%:*}
		member=${rest#*:}
		unzip -p "$archive" "$member" >"$out.tmp"
		;;
	untar:*)
		rest=${src#untar:}
		archive=$target/${rest%%:*}
		member=${rest#*:}
		tar -xzOf "$archive" "$member" >"$out.tmp"
		;;
	*)
		# A copy in deploy/cache/ (gitignored) is used before the network, e.g. for offline builds; it is verified
		# like a download.
		cached=$(dirname "$0")/cache/$(basename "$dest")
		if [ -f "$cached" ]; then
			cp "$cached" "$out.tmp"
		else
			curl -fsSL --retry 3 -o "$out.tmp" "$src"
		fi
		;;
	esac
	if ! verify "$out.tmp" "$sum"; then
		echo "checksum mismatch for $dest" >&2
		exit 1
	fi
	mv "$out.tmp" "$out"
	echo "fetched $dest"
done
