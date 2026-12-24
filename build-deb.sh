#!/bin/bash
# OMA-Sonic v24 .deb 빌드·설치 (sudo 없음, ~/.local 설치)
# 옛 패키지(bufflosonic)와 공존해 옛 앱이 실행되는 것을 막기 위해
# 1) 정확한 버전(0.24.0) deb만 고르고 2) 실행 중이어도 rename으로 원자 교체하고
# 3) 옛 메뉴 파일(BuffloSonic.desktop)은 백업 이름으로 옮긴다(삭제 아님).
set -e
cd "$(dirname "$0")"
cargo tauri build --bundles deb
deb=""
for d in "${CARGO_TARGET_DIR:-}" src-tauri/target target /mnt/data/z/.cache/cargo-target "$HOME/.cache/cargo-target"; do
  [ -n "$d" ] && [ -d "$d/release/bundle/deb" ] || continue
  f=$(find "$d/release/bundle/deb" -maxdepth 1 -name "*_0.24.0_*.deb" -type f | head -1)
  [ -n "$f" ] && { deb="$f"; break; }
done
[ -n "$deb" ] || { echo "오류: 0.24.0 deb를 못 찾았어요. 옛 deb를 설치하지 않고 멈춥니다."; exit 1; }
echo "deb: $deb"
dpkg-deb -f "$deb" Package Version
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
dpkg-deb -x "$deb" "$tmp"
bin="$tmp/usr/bin/omasonic"
[ -f "$bin" ] || { echo "오류: deb 안에 usr/bin/omasonic이 없어요."; exit 1; }
opt="$HOME/.local/opt/omasonic"
mkdir -p "$opt" "$HOME/.local/bin" "$HOME/.local/share/applications"
install -m 755 "$bin" "$opt/.omasonic.new"
mv -f "$opt/.omasonic.new" "$opt/omasonic"   # 실행 중이어도 교체됨 (Text file busy 회피)
ln -sfn "$opt/omasonic" "$HOME/.local/bin/omasonic"
cp -f "$deb" "$opt/"
if [ -d "$tmp/usr/lib/OMA-Sonic/resources" ]; then
  mkdir -p "$opt/resources"; cp -r "$tmp/usr/lib/OMA-Sonic/resources/." "$opt/resources/"
fi
desk=$(find "$tmp/usr/share/applications" -maxdepth 1 -name '*.desktop' | head -1)
if [ -n "$desk" ]; then
  sed "s|^Exec=.*|Exec=$opt/omasonic %F|" "$desk" > "$HOME/.local/share/applications/$(basename "$desk")"
fi
old="$HOME/.local/share/applications/BuffloSonic.desktop"
if [ -f "$old" ]; then mv -f "$old" "$old.old-backup"; echo "옛 메뉴 파일 백업 이동: $old.old-backup"; fi
if [ -d "$tmp/usr/share/icons" ]; then mkdir -p "$HOME/.local/share/icons"; cp -r "$tmp/usr/share/icons/." "$HOME/.local/share/icons/" 2>/dev/null || true; fi
echo "설치 완료: $opt/omasonic (v24 · v0.24.0)"
