#!/bin/sh
# Writes the deterministic OCI layer for convexio/seriesgate-docs (serving
# https://docs.seriesgate.dev/) to $1: the static Docusaurus build under
# /usr/share/nginx/docs and the nginx configuration with fixed ownership and
# timestamps so identical builds produce byte-identical layers.
set -eu
out="$1"
site="$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
build="${SERIESGATE_BUILD_DIR:-$site/build}"
test -s "$build/index.html"

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/etc/nginx/conf.d" "$root/usr/share/nginx"
cp "$site/image/nginx.conf" "$root/etc/nginx/conf.d/default.conf"
chmod 0644 "$root/etc/nginx/conf.d/default.conf"
chmod -R u=rwX,go=rX "$root/usr"
mkdir -p "$(dirname -- "$out")"

gnu_tar=""
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
	gnu_tar=tar
elif command -v gtar >/dev/null 2>&1; then
	gnu_tar=gtar
fi

if [ -n "$gnu_tar" ]; then
	tar_common() {
		"$gnu_tar" --sort=name --mtime=@0 --numeric-owner --format=posix \
			--pax-option=delete=atime,delete=ctime --owner=0 --group=0 --mode='u=rwX,go=rX' "$@"
	}
	tar_common -C "$root" -cf "$out" etc usr
	tar_common -C "$build" --transform='s,^\.\(/\|$\),usr/share/nginx/docs\1,' -rf "$out" .
else
	python3 - "$root" "$build" "$out" <<'PY'
import os
import stat
import sys
import tarfile

root_dir, build_dir, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

def add_tree(tf: tarfile.TarFile, base_dir: str, prefix: str) -> None:
    entries = []
    for cur, dirs, files in os.walk(base_dir):
        dirs.sort()
        files.sort()
        rel_cur = os.path.relpath(cur, base_dir)
        arc_cur = prefix if rel_cur == "." else f"{prefix}/{rel_cur}".lstrip("/")
        if arc_cur:
            entries.append((cur, arc_cur, True))
        for name in files:
            full = os.path.join(cur, name)
            arc = f"{arc_cur}/{name}".lstrip("/")
            entries.append((full, arc, False))
    for full, arc, is_dir in entries:
        st = os.stat(full)
        info = tarfile.TarInfo(name=arc)
        info.mtime = 0
        info.uid = 0
        info.gid = 0
        info.uname = ""
        info.gname = ""
        if is_dir:
            info.type = tarfile.DIRTYPE
            info.mode = 0o755
            info.size = 0
            tf.addfile(info)
        else:
            info.type = tarfile.REGTYPE
            info.mode = 0o755 if (st.st_mode & stat.S_IXUSR) else 0o644
            info.size = st.st_size
            with open(full, "rb") as fh:
                tf.addfile(info, fh)

with tarfile.open(out_path, "w", format=tarfile.PAX_FORMAT) as tf:
    add_tree(tf, os.path.join(root_dir, "etc"), "etc")
    add_tree(tf, os.path.join(root_dir, "usr"), "usr")
    add_tree(tf, build_dir, "usr/share/nginx/docs")
PY
fi

if command -v sha256sum >/dev/null 2>&1; then
	digest="$(sha256sum "$out" | cut -d' ' -f1)"
else
	digest="$(shasum -a 256 "$out" | cut -d' ' -f1)"
fi
printf 'Layer %s: %s\n' "$out" "$digest"
