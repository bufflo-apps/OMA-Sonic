# OMA-Sonic v23 (v0.23.0) — 서버 전용 음악 플레이어

![OMA-Sonic screenshot](docs/screenshot.png)

내부서버와 외부서버 곡만 재생하는 플레이어예요. 로컬 폴더 스캔·로컬 플레이리스트는 없어요 (그건 OMA-MP3 몫이에요).

- **내부서버**: 앱 안에 Tocata(OpenSubsonic, GPL-3.0)가 들어 있어요. 앱을 켜면 음악 폴더(서버 컬렉션 폴더)로 자동 실행·접속해요 (http://127.0.0.1:4224 고정). 폴더·계정은 ⚙ 설정 → 내부서버 탭에서 바꿔요. 웹 설정(관리 패널)도 설정 팝업 안에서 열려요.
- **외부서버**: Navidrome · Gonic · Airsonic 등 OpenSubsonic 서버에 연결해요. ⚙ 설정 → 외부서버 탭에 주소·아이디·비밀번호를 넣어요.
- 화면: 플레이리스트(왼쪽) / 재생목록(가운데) / Queue(오른쪽, 재생목록과 같은 곡·순서), 앨범사진 클릭 재생, 마우스오버 큰 표지 팝업, 다음곡 10곡, 스마트/동적리스트·유사곡, 장르·폴더 보기, 테마 8종(기본 카페 카라멜).
- 하단 버전: omasonic-v23 · v0.23.0

## v23에서 뭐가 좋아졌는지 (OMA-MP3와 분리)

예전에는 OMA-Sonic과 OMA-MP3가 같은 코드·같은 설정 폴더를 써서 사실상 똑같은 앱이었어요. v23부터 완전히 나눴어요.

- 뺀 것: 로컬 폴더 스캔, 로컬 라이브러리, 로컬 플레이리스트 저장, DLNA(VuIO), LMS. 설정의 로컬 칸도 없어요 (일반 탭은 테마·통계·로그만).
- 정체성 분리: identifier `com.bufflo.omasonic`, 설정 `~/.config/omasonic/state.json`, 내부서버 데이터 `~/.local/share/omasonic/tocata`, 로그 `~/.local/share/omasonic/player.log`. OMA-MP3를 같이 켜도 설정·Queue가 섞이지 않아요.
- 데이터 이어받기: 처음 켤 때 옛 설정(`~/.config/buffloplayer/`)에서 서버 항목만 가져와요 — 내부서버 계정, 외부서버 설정, 서버 Queue, 스마트/동적리스트, 볼륨·테마. 내부서버 데이터(DB·계정)도 옛 폴더에서 새 폴더로 복사해요. 원본은 지우지 않아요. 로컬 폴더·로컬 플레이리스트는 가져오지 않아요.
- Queue 저장·선택곡 저장은 서버 플레이리스트로만 저장해요.

## 빌드 (Ubuntu/Arch)

```bash
./build-appimage.sh --install-deps --install
```

새 폴더에 풀어서 빌드하세요. 하단 버전 omasonic-v23 · v0.23.0 확인. **v22 이하는 빌드하지 마세요** (OMA-MP3와 섞이는 옛 버전이에요).

재생에는 GStreamer 플러그인이 필요해요 (`--install-deps`가 설치해요).

- Ubuntu: `sudo apt install -y gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-plugins-bad gstreamer1.0-plugins-ugly gstreamer1.0-libav gstreamer1.0-pulseaudio gstreamer1.0-tools`
- Arch: `sudo pacman -S --needed gst-plugins-base gst-plugins-good gst-plugins-bad gst-plugins-ugly gst-libav gst-plugin-pipewire`
- 확인: `gst-inspect-1.0 appsink` 와 `gst-inspect-1.0 autoaudiosink` 가 나와야 해요.

빠른 테스트: `./build-release.sh --run` (빌드+실행), `./build-release.sh --run-only` (실행만)

## 참고

- 앱 코드는 MIT(LICENSE), 내장 Tocata는 GPL-3.0(`licenses/Tocata-GPL-3.0.txt`, `src-tauri/tocata/LICENSE`).
- 공통 테마·레이아웃 파일은 `themes/bufflo-themes.css` + `themes/bufflo-mp3-layout.css` + `themes/THEMES.md`.
- 실제 PC 빌드/실행은 아직 확인 전이에요.
