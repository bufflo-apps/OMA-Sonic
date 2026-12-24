// OMA-Sonic 서버 제어: 내부서버 Tocata + 외부서버 OpenSubsonic(Gonic·Navidrome 등) 재생 전용
// (외부 음악 서비스 OAuth·동기화와 서버 곡 다운로드는 BuffloDownload 몫이라 제거)
// OpenSubsonic 경로만 남겼다 (서버 전용 분리).
// HTTP는 네이티브 소켓/curl. 비밀번호·토큰은 argv/로그에 남기지 않는다
// (curl 설정 파일을 0600 임시 파일로 넘기고 바로 지운다).

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- 공통 도우미 ----------

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !filled {
        // 폴백: 시간+pid 기반 xorshift (salt/state 용도)
        let mut x = (now_secs() ^ ((std::process::id() as u64) << 32) ^ 0x9e3779b97f4a7c15).max(1);
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xff) as u8;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}




/// MD5 (Subsonic 토큰 인증용 직접 구현)
pub(crate) fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend(bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

/// 오류 메시지에 섞일 수 있는 쿼리스트링(토큰 등) 제거
fn scrub(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '?' {
            out.push(c);
            // 공백/따옴표 전까지 버린다
            let mut skipped = false;
            while let Some(&n) = chars.peek() {
                if n.is_whitespace() || n == '"' || n == '\'' {
                    break;
                }
                chars.next();
                skipped = true;
            }
            if skipped {
                out.push_str("…");
            }
        } else {
            out.push(c);
        }
    }
    let t = out.trim().to_string();
    if t.chars().count() > 600 {
        t.chars().take(600).collect::<String>() + "…"
    } else {
        t
    }
}

static CURL_SEQ: AtomicU64 = AtomicU64::new(0);


/// Android에는 curl이 없다. http:// 주소(내장 Tocata 127.0.0.1 포함)는
/// TcpStream으로 직접 요청한다. https는 기존 curl 경로를 쓴다.
fn http_request_native(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout_secs: u64,
) -> Option<Result<(u16, String), String>> {
    http_request_native_inner(method, url, headers, body, timeout_secs, 0)
}

fn http_request_native_inner(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout_secs: u64,
    depth: u8,
) -> Option<Result<(u16, String), String>> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => {
            (h.trim_matches(['[', ']']).to_string(), p.parse::<u16>().unwrap_or(80))
        }
        _ => (authority.trim_matches(['[', ']']).to_string(), 80),
    };
    let addr = (host.as_str(), port).to_socket_addrs().ok()?.next()?;
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let mut stream = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return Some(Err(format!("연결 실패: {e}"))),
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: OMA-Sonic/0.23\r\nAccept: */*\r\nConnection: close\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return Some(Err("요청 전송 실패".into()));
    }
    if let Some(b) = body {
        if stream.write_all(b.as_bytes()).is_err() {
            return Some(Err("요청 전송 실패".into()));
        }
    }
    let mut raw = Vec::new();
    if stream.read_to_end(&mut raw).is_err() && raw.is_empty() {
        return Some(Err("응답 읽기 실패".into()));
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut payload = raw[split + 4..].to_vec();
    let code = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let lower = head.to_lowercase();
    // 리다이렉트 따라가기 (http 주소만; https로 넘어가면 curl 경로가 처리)
    if [301u16, 302, 303, 307, 308].contains(&code) && depth < 5 {
        if let Some(loc) = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("location") { Some(v.trim().to_string()) } else { None }
        }) {
            let next = if loc.starts_with("http://") {
                loc
            } else if loc.starts_with('/') {
                format!("http://{authority}{loc}")
            } else {
                String::new()
            };
            if !next.is_empty() {
                let m = if code == 303 { "GET" } else { method };
                return http_request_native_inner(m, &next, headers, body, timeout_secs, depth + 1);
            }
        }
    }
    if lower.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest2: &[u8] = &payload;
        loop {
            let Some(nl) = rest2.windows(2).position(|w| w == b"\r\n") else { break };
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest2[..nl]).trim().split(';').next().unwrap_or("0"),
                16,
            )
            .unwrap_or(0);
            if size == 0 || rest2.len() < nl + 2 + size { break; }
            out.extend_from_slice(&rest2[nl + 2..nl + 2 + size]);
            rest2 = &rest2[nl + 2 + size..];
            if rest2.starts_with(b"\r\n") { rest2 = &rest2[2..]; }
        }
        payload = out;
    } else if let Some(cl) = lower.lines().find_map(|l| {
        l.strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok())
    }) {
        payload.truncate(cl);
    }
    Some(Ok((code, String::from_utf8_lossy(&payload).into_owned())))
}

/// curl 실행. 설정(URL·헤더·본문)은 0600 임시 파일로 넘겨 argv에 비밀이 남지 않게 한다.
/// 반환: (HTTP 상태코드, 본문)
fn curl_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: Option<&str>,
    timeout_secs: u64,
) -> Result<(u16, String), String> {
    // Android(curl 없음)와 내장 Tocata(http://127.0.0.1)는 직접 HTTP로.
    if cfg!(target_os = "android") || url.starts_with("http://127.0.0.1") || url.starts_with("http://localhost") {
        if let Some(r) = http_request_native(method, url, headers, body, timeout_secs) {
            return r;
        }
    }
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let mut cfg = String::new();
    // 리버스 프록시의 http→https 등 리다이렉트를 따라간다 (외부서버 필수)
    cfg.push_str("silent\nshow-error\nlocation\nmax-redirs = 5\n");
    cfg.push_str(&format!("max-time = {timeout_secs}\n"));
    cfg.push_str("write-out = \"\\n%{http_code}\"\n");
    cfg.push_str(&format!("request = \"{}\"\n", esc(method)));
    cfg.push_str(&format!("url = \"{}\"\n", esc(url)));
    cfg.push_str("user-agent = \"OMA-Sonic/0.23\"\n");
    for (k, v) in headers {
        cfg.push_str(&format!("header = \"{}: {}\"\n", esc(k), esc(v)));
    }
    if let Some(b) = body {
        cfg.push_str(&format!("data-binary = \"{}\"\n", esc(b)));
    }

    let seq = CURL_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!(
        ".omasonic-curl-{}-{}-{}.cfg",
        std::process::id(),
        seq,
        random_hex(6)
    ));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| format!("curl 설정 파일 생성 실패: {e}"))?;
        f.write_all(cfg.as_bytes())
            .map_err(|e| format!("curl 설정 파일 쓰기 실패: {e}"))?;
    }
    let output = Command::new("curl")
        .arg("-K")
        .arg(&tmp)
        .stdin(Stdio::null())
        .output();
    let _ = std::fs::remove_file(&tmp);
    let output = output.map_err(|e| format!("curl 실행 실패: {e} (curl 설치 확인)"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let msg = scrub(&stderr);
        return Err(if msg.is_empty() {
            format!("curl 오류 (종료 코드 {:?})", output.status.code())
        } else {
            msg
        });
    }
    // 마지막 줄이 상태코드
    let (body_text, code) = match stdout.rsplit_once('\n') {
        Some((b, c)) => (b.to_string(), c.trim().parse::<u16>().unwrap_or(0)),
        None => (stdout, 0),
    };
    Ok((code, body_text))
}

/// JSON 응답 본문에서 서버 오류 메시지 뽑기


// ---------- 요청 파라미터 도우미 ----------

struct Cfg {
    kind: String,
    url: String,
    user: String,
    pass: String,
    action: String,
    params: Value,
}

fn parse_cfg(req_json: &str) -> Result<Cfg, String> {
    let req: Value = serde_json::from_str(req_json).map_err(|e| format!("요청 해석 실패: {e}"))?;
    let get = |k: &str| {
        req.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let kind_raw = get("kind").to_lowercase();
    // Navidrome도 Subsonic API라 gonic 경로로 처리한다 (화면에는 종류를 따로 표시)
    let kind = match kind_raw.as_str() {
        "gonic" | "navidrome" | "subsonic" => "gonic".to_string(),
        _ => return Err(format!("kind가 올바르지 않아요: {kind_raw} (gonic|navidrome|subsonic)")),
    };
    let action = get("action");
    if action.is_empty() {
        return Err("action이 비어 있어요".into());
    }
    Ok(Cfg {
        kind,
        url: get("url"),
        user: get("user"),
        pass: req
            .get("pass")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        action,
        params: req.get("params").cloned().unwrap_or_else(|| json!({})),
    })
}

fn p_str(params: &Value, keys: &[&str]) -> String {
    for k in keys {
        match params.get(*k) {
            Some(Value::String(s)) if !s.trim().is_empty() => return s.trim().to_string(),
            Some(Value::Number(n)) => return n.to_string(),
            _ => {}
        }
    }
    String::new()
}

fn p_i64(params: &Value, keys: &[&str]) -> Option<i64> {
    for k in keys {
        match params.get(*k) {
            Some(Value::Number(n)) => {
                if let Some(i) = n.as_i64() {
                    return Some(i);
                }
                if let Some(f) = n.as_f64() {
                    return Some(f as i64);
                }
            }
            Some(Value::String(s)) => {
                if let Ok(i) = s.trim().parse::<i64>() {
                    return Some(i);
                }
                if let Ok(f) = s.trim().parse::<f64>() {
                    return Some(f as i64);
                }
            }
            _ => {}
        }
    }
    None
}


fn p_bool(params: &Value, keys: &[&str]) -> Option<bool> {
    for k in keys {
        match params.get(*k) {
            Some(Value::Bool(b)) => return Some(*b),
            Some(Value::Number(n)) => return Some(n.as_i64().unwrap_or(0) != 0),
            Some(Value::String(s)) => {
                return Some(matches!(
                    s.trim().to_lowercase().as_str(),
                    "1" | "true" | "on" | "yes"
                ))
            }
            _ => {}
        }
    }
    None
}

fn p_str_list(params: &Value, keys: &[&str]) -> Vec<String> {
    for k in keys {
        match params.get(*k) {
            Some(Value::Array(arr)) => {
                return arr
                    .iter()
                    .filter_map(|v| match v {
                        Value::String(s) => {
                            let t = s.trim().to_string();
                            if t.is_empty() {
                                None
                            } else {
                                Some(t)
                            }
                        }
                        Value::Number(n) => Some(n.to_string()),
                        Value::Object(o) => o
                            .get("id")
                            .or_else(|| o.get("path"))
                            .and_then(|x| x.as_str())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        _ => None,
                    })
                    .collect();
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                return s
                    .split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect();
            }
            _ => {}
        }
    }
    Vec::new()
}

// ---------- 서버 곡 다운로드 도우미 ----------

fn track_json(
    id: &str,
    title: &str,
    artist: &str,
    album: &str,
    genre: &str,
    year: i64,
    duration: f64,
    path: &str,
) -> Value {
    json!({
        "id": id,
        "title": title,
        "artist": artist,
        "album": album,
        "genre": genre,
        "year": year,
        "duration": (duration * 10.0).round() / 10.0,
        "path": path,
    })
}

fn v_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn v_i64(v: &Value, key: &str) -> i64 {
    match v.get(key) {
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<f64>().map(|f| f as i64).unwrap_or(0),
        _ => 0,
    }
}

fn v_f64(v: &Value, key: &str) -> f64 {
    match v.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    }
}

/// 주소 정규화 (v0.15.0): 스킴 없으면 http:// 붙이고, 쿼리/프래그먼트와
/// 끝 슬래시를 제거한다. "192.168.0.10:4747", "https://host:4533/",
/// "http://host/navidrome"(리버스 프록시 하위 경로) 모두 그대로 쓸 수 있다.
fn normalize_base(raw: &str, default: &str) -> String {
    let mut u = raw.trim().trim_matches('"').trim().to_string();
    if u.is_empty() {
        u = default.to_string();
    }
    // 쿼리/프래그먼트는 서버 주소가 아니다 (붙여넣은 API 주소 정리)
    if let Some(i) = u.find(['?', '#']) {
        u.truncate(i);
    }
    if let Some(rest) = u.strip_prefix("//") {
        u = format!("http://{rest}");
    } else if !u.contains("://") {
        u = format!("http://{u}");
    }
    // 스킴은 소문자로 (HTTP://... 붙여넣기 허용)
    if let Some(i) = u.find("://") {
        u = format!("{}{}", u[..i].to_lowercase(), &u[i..]);
    }
    while u.ends_with('/') {
        u.pop();
    }
    u
}

// ---------- Gonic (Subsonic API) ----------

fn gonic_base(cfg: &Cfg) -> String {
    let mut base = normalize_base(&cfg.url, "http://127.0.0.1:4747");
    // 사용자가 ".../rest", ".../rest/", ".../rest/ping.view"까지 붙여 넣어도
    // /rest가 중복되지 않게 API 접두사를 걷어낸다. 하위 경로(/navidrome/rest)도 같다.
    loop {
        let lower = base.to_lowercase();
        if lower.ends_with("/rest") {
            base.truncate(base.len() - 5);
            while base.ends_with('/') {
                base.pop();
            }
            continue;
        }
        if let Some(i) = lower.rfind("/rest/") {
            let tail = &lower[i + 6..];
            if tail.ends_with(".view") && !tail.contains('/') {
                base.truncate(i);
                continue;
            }
        }
        break;
    }
    base
}

/// 외부서버 주소/계정 기본 검증. 빈 주소로 엉뚱한 localhost를 찌르지 않는다.
fn gonic_validate(cfg: &Cfg) -> Result<String, String> {
    if cfg.url.trim().is_empty() {
        return Err("서버 주소가 비어 있어요. ⚙ 설정 → 외부서버 탭에서 주소·아이디·비밀번호를 넣어 주세요.".into());
    }
    let base = gonic_base(cfg);
    let lower = base.to_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(format!("주소는 http:// 또는 https:// 로 시작해야 해요: {}", scrub(&base)));
    }
    let host = base.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    if host.is_empty() {
        return Err("주소에 서버 이름/IP가 없어요. 예: http://192.168.0.10:4747".into());
    }
    if cfg.user.trim().is_empty() {
        return Err("아이디가 비어 있어요. 외부서버 계정 아이디를 넣어 주세요.".into());
    }
    Ok(base)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GonicAuth { Token, Password, EncPassword }

// 서버마다 지원하는 인증이 달라 성공한 방식을 기억한다.
// Gonic은 토큰 인증을 거부하고 오류 42를 줄 수 있어 비밀번호 방식으로 넘어간다.
fn gonic_auth_cache() -> &'static Mutex<HashMap<String, GonicAuth>> {
    static CACHE: OnceLock<Mutex<HashMap<String, GonicAuth>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}
fn gonic_auth_key(cfg: &Cfg) -> String { format!("{}|{}", gonic_base(cfg), cfg.user) }
fn gonic_preferred_auth(cfg: &Cfg) -> GonicAuth {
    if let Some(a) = gonic_auth_cache().lock().ok()
        .and_then(|m| m.get(&gonic_auth_key(cfg)).copied()) { return a; }
    // 내장 Tocata(127.0.0.1:4224)는 토큰 인증을 거부한다(오류 42, 실제 바이너리로 확인).
    // 처음부터 비밀번호 인증으로 가야 스트림 주소도 바로 재생된다.
    let base = gonic_base(cfg).to_lowercase();
    if base.contains("127.0.0.1:4224") || base.contains("localhost:4224") {
        GonicAuth::Password
    } else { GonicAuth::Token }
}
fn gonic_remember_auth(cfg: &Cfg, auth: GonicAuth) {
    if let Ok(mut m) = gonic_auth_cache().lock() { m.insert(gonic_auth_key(cfg), auth); }
}

fn gonic_auth_query_with(cfg: &Cfg, extra: &[(String, String)], json_format: bool, auth: GonicAuth) -> String {
    let mut pairs: Vec<(String, String)> = vec![("u".into(), cfg.user.clone())];
    match auth {
        GonicAuth::Token => {
            let salt = random_hex(12);
            let token = md5_hex(format!("{}{}", cfg.pass, salt).as_bytes());
            pairs.push(("t".into(), token));
            pairs.push(("s".into(), salt));
        }
        GonicAuth::Password => pairs.push(("p".into(), cfg.pass.clone())),
        GonicAuth::EncPassword => {
            let hex: String = cfg.pass.bytes().map(|b| format!("{b:02x}")).collect();
            pairs.push(("p".into(), format!("enc:{hex}")));
        }
    }
    pairs.push(("v".into(), "1.16.1".into()));
    pairs.push(("c".into(), "OMA-Sonic".into()));
    if json_format {
        pairs.push(("f".into(), "json".into()));
    }
    pairs.extend(extra.iter().cloned());
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn gonic_auth_query(cfg: &Cfg, extra: &[(String, String)], json_format: bool) -> String {
    gonic_auth_query_with(cfg, extra, json_format, gonic_preferred_auth(cfg))
}

/// /rest/<method>.view 호출. 토큰 인증이 거부되면(오류 40/42, HTTP 401/403)
/// 비밀번호 인증, enc: 비밀번호 인증 순으로 다시 시도한다.
/// v0.15.0: HTTP 오류 코드와 함께 오는 Subsonic 오류(JSON)도 읽어서 인증
/// 폴백이 실제로 돌게 했고, HTML 로그인 페이지 같은 비-Subsonic 응답은
/// 주소 확인 안내로 바꿔 보여준다. 연결 자체가 안 되면 인증을 바꿔 재시도하지 않는다.
fn gonic_call(cfg: &Cfg, method: &str, extra: &[(String, String)]) -> Result<Value, String> {
    let base = gonic_validate(cfg)?;
    let preferred = gonic_preferred_auth(cfg);
    let mut order = vec![preferred];
    for a in [GonicAuth::Token, GonicAuth::Password, GonicAuth::EncPassword] {
        if a != preferred { order.push(a); }
    }
    let mut last_err = String::new();
    for (idx, auth) in order.iter().enumerate() {
        let url = format!(
            "{}/rest/{}.view?{}",
            base,
            method,
            gonic_auth_query_with(cfg, extra, true, *auth)
        );
        let (code, text) = curl_request("GET", &url, &[], None, 30).map_err(|e| {
            format!("서버에 연결하지 못했어요 ({base}): {} — 주소·포트와 서버가 켜져 있는지 확인해 주세요.", scrub(&e))
        })?;
        let parsed = serde_json::from_str::<Value>(&text).ok();
        let resp = parsed.as_ref().and_then(|v| v.get("subsonic-response")).cloned();
        let Some(resp) = resp else {
            // Subsonic JSON이 아니다: 주소가 웹 UI/다른 서비스를 가리키거나 프록시 로그인 페이지
            if (code == 401 || code == 403) && idx + 1 < order.len() {
                last_err = format!("서버가 인증을 거부했어요 (HTTP {code}). 아이디·비밀번호를 확인해 주세요.");
                continue;
            }
            return Err(format!(
                "서버 응답이 OpenSubsonic 형식이 아니에요 (HTTP {code}, {base}). 주소 끝의 /rest는 빼고 서버 주소만 넣었는지, Navidrome/Gonic 같은 Subsonic 서버가 맞는지 확인해 주세요."
            ));
        };
        if v_str(&resp, "status").to_lowercase() == "ok" {
            gonic_remember_auth(cfg, *auth);
            return Ok(resp);
        }
        let (ecode, msg) = match resp.get("error") {
            Some(e) => (v_i64(e, "code"), v_str(e, "message")),
            None => (0, String::new()),
        };
        last_err = if msg.is_empty() {
            format!("서버 API 응답이 실패했어요 (HTTP {code})")
        } else if ecode == 40 {
            format!("아이디 또는 비밀번호가 맞지 않아요 (오류 40: {})", scrub(&msg))
        } else {
            format!("서버 오류 {ecode}: {}", scrub(&msg))
        };
        // 42=인증 방식 미지원, 40=인증 실패, HTTP 401/403일 때만 다른 방식을 시도한다.
        if ecode != 42 && ecode != 40 && code != 401 && code != 403 {
            return Err(last_err);
        }
    }
    Err(last_err)
}

fn gonic_track(song: &Value) -> Value {
    let id = v_str(song, "id");
    let artist = {
        let a = v_str(song, "displayArtist");
        if a.is_empty() {
            v_str(song, "artist")
        } else {
            a
        }
    };
    let album = {
        let a = v_str(song, "displayAlbum");
        if a.is_empty() {
            v_str(song, "album")
        } else {
            a
        }
    };
    let mut genre = v_str(song, "genre");
    if genre.is_empty() {
        if let Some(arr) = song.get("genres").and_then(|g| g.as_array()) {
            let names: Vec<String> = arr
                .iter()
                .map(|g| v_str(g, "name"))
                .filter(|s| !s.is_empty())
                .collect();
            genre = names.join("; ");
        }
    }
    let path = {
        let p = v_str(song, "path");
        if p.is_empty() {
            id.clone()
        } else {
            p
        }
    };
    let title = {
        let t = v_str(song, "title");
        if t.is_empty() {
            "(제목 없음)".into()
        } else {
            t
        }
    };
    let mut out = track_json(
        &id,
        &title,
        &artist,
        &album,
        &genre,
        v_i64(song, "year"),
        // v0.21.0: 서버가 duration을 안 주면 크기/비트레이트로 길이를 추정한다
        {
            let d = v_f64(song, "duration");
            if d > 0.0 { d } else {
                let size = v_i64(song, "size") as f64;
                let br = v_f64(song, "bitRate");
                if size > 0.0 && br > 0.0 { size * 8.0 / (br * 1000.0) } else { 0.0 }
            }
        },
        &path,
    );
    if let Some(o) = out.as_object_mut() {
        o.insert("coverArt".into(), json!(v_str(song, "coverArt")));
        o.insert("albumId".into(), json!(v_str(song, "albumId")));
        // v0.19.0: 즐겨찾기/무손실/컴필레이션 필터 판정용 메타를 버리지 않는다.
        // 예전에는 여기서 suffix/starred/albumArtist/isCompilation이 빠져서
        // 외부서버 곡은 무손실·컴필레이션 버튼에서 전부 탈락했다.
        let suffix = v_str(song, "suffix");
        if !suffix.is_empty() {
            o.insert("suffix".into(), json!(suffix));
        }
        let content_type = v_str(song, "contentType");
        if !content_type.is_empty() {
            o.insert("contentType".into(), json!(content_type));
        }
        if let Some(starred) = song.get("starred") {
            if !starred.is_null() {
                o.insert("starred".into(), starred.clone());
            }
        }
        let album_artist = {
            let a = v_str(song, "displayAlbumArtist");
            if a.is_empty() { v_str(song, "albumArtist") } else { a }
        };
        if !album_artist.is_empty() {
            o.insert("albumArtist".into(), json!(album_artist));
        }
        if let Some(comp) = song.get("isCompilation") {
            if comp.as_bool() == Some(true) {
                o.insert("isCompilation".into(), json!(true));
            }
        }
        let size = v_i64(song, "size");
        if size > 0 {
            o.insert("size".into(), json!(size));
        }
    }
    out
}

fn gonic_songs(resp: &Value, container: &str, key: &str) -> Vec<Value> {
    resp.get(container)
        .and_then(|c| c.get(key))
        .and_then(|a| a.as_array())
        .map(|arr| arr.iter().map(gonic_track).collect())
        .unwrap_or_default()
}

/// 플레이리스트 id가 이름으로 왔으면 id로 바꿔준다.
fn gonic_resolve_playlist(cfg: &Cfg, id_or_name: &str) -> Result<String, String> {
    let resp = gonic_call(cfg, "getPlaylists", &[])?;
    let list = resp
        .get("playlists")
        .and_then(|p| p.get("playlist"))
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default();
    for p in &list {
        if v_str(p, "id") == id_or_name {
            return Ok(id_or_name.to_string());
        }
    }
    for p in &list {
        if v_str(p, "name").eq_ignore_ascii_case(id_or_name) {
            return Ok(v_str(p, "id"));
        }
    }
    Err(format!("Gonic 플레이리스트를 찾지 못했어요: {id_or_name}"))
}

fn gonic_cmd(cfg: &Cfg) -> Result<String, String> {
    let p = &cfg.params;
    let out: Value = match cfg.action.as_str() {
        "test" => {
            let resp = gonic_call(cfg, "ping", &[])?;
            let kind = {
                let t = v_str(&resp, "type");
                if t.is_empty() {
                    "gonic".into()
                } else {
                    t
                }
            };
            let ver = {
                let v = v_str(&resp, "serverVersion");
                if v.is_empty() {
                    v_str(&resp, "version")
                } else {
                    v
                }
            };
            json!({"ok": true, "message": format!("{kind} {ver} 연결 성공").trim().to_string(), "version": ver})
        }
        "library" => {
            // v2: 100~300곡 단위 페이지 로딩. 프론트가 스크롤할 때마다 offset을 올려 부른다.
            // params.offset / params.limit (기본 200, 50~500). 옛 호출(offset 없음)도 첫 페이지만 준다.
            let req_offset = p_i64(p, &["offset"]).unwrap_or(0).max(0) as usize;
            let limit = (p_i64(p, &["limit", "count"]).unwrap_or(200).clamp(50, 500)) as usize;
            let mut tracks: Vec<Value> = Vec::new();
            let mut search_ok = true;
            match gonic_call(
                cfg,
                "search3",
                &[
                    ("query".into(), "".into()),
                    ("songCount".into(), limit.to_string()),
                    ("songOffset".into(), req_offset.to_string()),
                    ("albumCount".into(), "0".into()),
                    ("artistCount".into(), "0".into()),
                ],
            ) {
                Ok(resp) => {
                    tracks = gonic_songs(&resp, "searchResult3", "song");
                }
                Err(_) => {
                    search_ok = false;
                }
            }
            if !search_ok || (tracks.is_empty() && req_offset == 0) {
                // 빈 검색을 지원하지 않는 서버는 앨범 방식으로 되돌아간다.
                // 이 경우에도 offset+limit까지만 모아 해당 페이지만 잘라 준다.
                let want = req_offset + limit;
                let mut all: Vec<Value> = Vec::new();
                let page = 500;
                let mut offset = 0;
                'outer: loop {
                    let resp = gonic_call(
                        cfg,
                        "getAlbumList2",
                        &[
                            ("type".into(), "alphabeticalByName".into()),
                            ("size".into(), page.to_string()),
                            ("offset".into(), offset.to_string()),
                        ],
                    )?;
                    let albums = resp
                        .get("albumList2")
                        .and_then(|a| a.get("album"))
                        .and_then(|a| a.as_array())
                        .cloned()
                        .unwrap_or_default();
                    if albums.is_empty() {
                        break;
                    }
                    for chunk in albums.chunks(16) {
                        let results: Vec<Vec<Value>> = std::thread::scope(|scope| {
                            let handles: Vec<_> = chunk
                                .iter()
                                .map(|al| {
                                    let album_id = v_str(al, "id");
                                    scope.spawn(move || {
                                        match gonic_call(cfg, "getAlbum", &[("id".into(), album_id)]) {
                                            Ok(r) => gonic_songs(&r, "album", "song"),
                                            Err(_) => Vec::new(),
                                        }
                                    })
                                })
                                .collect();
                            handles
                                .into_iter()
                                .map(|h| h.join().unwrap_or_default())
                                .collect()
                        });
                        for mut set in results {
                            all.append(&mut set);
                            if all.len() >= want {
                                break 'outer;
                            }
                        }
                    }
                    if albums.len() < page {
                        break;
                    }
                    offset += page;
                }
                tracks = all.into_iter().skip(req_offset).take(limit).collect();
            }
            let got = tracks.len();
            let has_more = got >= limit;
            json!({"tracks": tracks, "count": got, "offset": req_offset, "limit": limit,
                   "nextOffset": req_offset + got, "hasMore": has_more,
                   "truncated": has_more})
        }
        "playlists" => {
            let resp = gonic_call(cfg, "getPlaylists", &[])?;
            let list = resp
                .get("playlists")
                .and_then(|x| x.get("playlist"))
                .and_then(|a| a.as_array())
                .cloned()
                .unwrap_or_default();
            let playlists: Vec<Value> = list
                .iter()
                .map(|pl| {
                    json!({
                        "id": v_str(pl, "id"),
                        "name": v_str(pl, "name"),
                        "count": v_i64(pl, "songCount"),
                    })
                })
                .collect();
            json!({"playlists": playlists})
        }
        "playlist_tracks" => {
            let id = p_str(p, &["id", "playlistId", "name"]);
            if id.is_empty() {
                return Err("플레이리스트 id가 없어요".into());
            }
            let resp = gonic_call(cfg, "getPlaylist", &[("id".into(), id)])?;
            let tracks = gonic_songs(&resp, "playlist", "entry");
            json!({"tracks": tracks, "count": tracks.len()})
        }
        "create_playlist" => {
            let name = p_str(p, &["name"]);
            if name.is_empty() {
                return Err("플레이리스트 이름이 비어 있어요".into());
            }
            let raw_ids = p_str_list(p, &["trackIds", "ids", "tracks", "songIds"]);
            let mut seen = std::collections::HashSet::new();
            let mut ids: Vec<String> = Vec::new();
            for tid in &raw_ids {
                let tid = strip_prefix_id(tid);
                if !tid.is_empty() && seen.insert(tid.clone()) {
                    ids.push(tid);
                }
            }
            // songId를 한 번에 다 실으면 GET URL이 길어져 일부만 저장될 수 있다.
            // 빈 플레이리스트를 만들고 100곡씩 나눠 넣은 뒤 실제로 들어갔는지 확인한다.
            let resp = gonic_call(cfg, "createPlaylist", &[("name".into(), name.clone())])?;
            let id = resp
                .get("playlist")
                .map(|pl| v_str(pl, "id"))
                .filter(|s| !s.is_empty())
                .or_else(|| gonic_resolve_playlist(cfg, &name).ok())
                .unwrap_or_default();
            if !ids.is_empty() && !id.is_empty() {
                for chunk in ids.chunks(100) {
                    let mut extra: Vec<(String, String)> = vec![("playlistId".into(), id.clone())];
                    for tid in chunk {
                        extra.push(("songIdToAdd".into(), tid.clone()));
                    }
                    gonic_call(cfg, "updatePlaylist", &extra)?;
                }
            }
            let after: std::collections::HashSet<String> = if id.is_empty() {
                Default::default()
            } else {
                match gonic_call(cfg, "getPlaylist", &[("id".into(), id.clone())]) {
                    Ok(r) => gonic_songs(&r, "playlist", "entry")
                        .iter()
                        .map(|t| v_str(t, "id"))
                        .collect(),
                    Err(_) => Default::default(),
                }
            };
            let added = ids.iter().filter(|tid| after.contains(*tid)).count();
            json!({"ok": true, "id": id, "name": name, "added": added,
                   "skipped": raw_ids.len() - added, "total": after.len()})
        }
        "delete_playlist" => {
            let id = p_str(p, &["id", "playlistId", "name"]);
            if id.is_empty() {
                return Err("플레이리스트 id가 없어요".into());
            }
            let real = gonic_resolve_playlist(cfg, &id).unwrap_or(id);
            gonic_call(cfg, "deletePlaylist", &[("id".into(), real)])?;
            json!({"ok": true})
        }
        "add_to_playlist" => {
            let id = p_str(p, &["id", "playlistId", "name"]);
            let track_ids = p_str_list(p, &["trackIds", "ids", "tracks"]);
            if id.is_empty() || track_ids.is_empty() {
                return Err("플레이리스트 id 또는 곡 id가 없어요".into());
            }
            let real = gonic_resolve_playlist(cfg, &id)?;
            let existing: std::collections::HashSet<String> =
                match gonic_call(cfg, "getPlaylist", &[("id".into(), real.clone())]) {
                    Ok(r) => gonic_songs(&r, "playlist", "entry")
                        .iter()
                        .map(|t| v_str(t, "id"))
                        .collect(),
                    Err(_) => Default::default(),
                };
            let mut seen = existing.clone();
            let mut fresh: Vec<String> = Vec::new();
            for tid in &track_ids {
                let tid = strip_prefix_id(tid);
                if !tid.is_empty() && seen.insert(tid.clone()) {
                    fresh.push(tid);
                }
            }
            // 100곡씩 나눠 넣는다 (GET URL 길이로 일부만 저장되는 것 방지)
            for chunk in fresh.chunks(100) {
                let mut extra: Vec<(String, String)> = vec![("playlistId".into(), real.clone())];
                for tid in chunk {
                    extra.push(("songIdToAdd".into(), tid.clone()));
                }
                gonic_call(cfg, "updatePlaylist", &extra)?;
            }
            let after: std::collections::HashSet<String> =
                match gonic_call(cfg, "getPlaylist", &[("id".into(), real.clone())]) {
                    Ok(r) => gonic_songs(&r, "playlist", "entry")
                        .iter()
                        .map(|t| v_str(t, "id"))
                        .collect(),
                    Err(_) => Default::default(),
                };
            let added = fresh.iter().filter(|tid| after.contains(*tid)).count();
            json!({"ok": true, "added": added, "skipped": track_ids.len() - added,
                   "total": after.len()})
        }
        "remove_from_playlist" => {
            let id = p_str(p, &["id", "playlistId", "name"]);
            let index = p_i64(p, &["index"]).ok_or("index가 없어요")?;
            if id.is_empty() {
                return Err("플레이리스트 id가 없어요".into());
            }
            let real = gonic_resolve_playlist(cfg, &id)?;
            gonic_call(
                cfg,
                "updatePlaylist",
                &[
                    ("playlistId".into(), real),
                    ("songIndexToRemove".into(), index.to_string()),
                ],
            )?;
            json!({"ok": true})
        }
        "search" => {
            let q = p_str(p, &["query", "q", "name"]);
            if q.is_empty() {
                return Err("검색어가 비어 있어요".into());
            }
            let req_offset = p_i64(p, &["offset"]).unwrap_or(0).max(0) as usize;
            let limit = (p_i64(p, &["limit", "count"]).unwrap_or(200).clamp(50, 500)) as usize;
            let resp = gonic_call(
                cfg,
                "search3",
                &[
                    ("query".into(), q.clone()),
                    ("songCount".into(), limit.to_string()),
                    ("songOffset".into(), req_offset.to_string()),
                    ("albumCount".into(), "0".into()),
                    ("artistCount".into(), "0".into()),
                ],
            )?;
            let tracks = gonic_songs(&resp, "searchResult3", "song");
            let got = tracks.len();
            json!({"query": q, "tracks": tracks, "count": got, "offset": req_offset,
                   "limit": limit, "nextOffset": req_offset + got, "hasMore": got >= limit})
        }
        "genres" => {
            let resp = gonic_call(cfg, "getGenres", &[])?;
            let list = resp
                .get("genres")
                .and_then(|g| g.get("genre"))
                .and_then(|a| a.as_array())
                .cloned()
                .unwrap_or_default();
            let mut genres: Vec<Value> = list
                .iter()
                .map(|g| {
                    json!({
                        "id": v_str(g, "value"), "name": v_str(g, "value"),
                        "count": v_i64(g, "songCount"), "albumCount": v_i64(g, "albumCount"),
                    })
                })
                .filter(|g| !v_str(g, "name").is_empty())
                .collect();
            genres.sort_by(|a, b| {
                v_str(a, "name")
                    .to_lowercase()
                    .cmp(&v_str(b, "name").to_lowercase())
            });
            json!({"genres": genres, "count": genres.len()})
        }
        "genre_tracks" => {
            let genre = p_str(p, &["genre", "name", "id"]);
            if genre.is_empty() {
                return Err("장르 이름이 없어요".into());
            }
            let mut tracks: Vec<Value> = Vec::new();
            let mut offset = 0usize;
            loop {
                let resp = gonic_call(
                    cfg,
                    "getSongsByGenre",
                    &[
                        ("genre".into(), genre.clone()),
                        ("count".into(), "500".into()),
                        ("offset".into(), offset.to_string()),
                    ],
                )?;
                let got = gonic_songs(&resp, "songsByGenre", "song");
                let n = got.len();
                tracks.extend(got);
                if n < 500 || tracks.len() >= 5000 {
                    break;
                }
                offset += 500;
            }
            tracks.truncate(5000);
            json!({"genre": genre, "tracks": tracks, "count": tracks.len(),
                   "truncated": tracks.len() >= 5000})
        }
        "folders" => {
            let id = p_str(p, &["id", "path", "folderId"]);
            if id.is_empty() || id == "/" {
                let resp = gonic_call(cfg, "getMusicFolders", &[])?;
                let list = resp
                    .get("musicFolders")
                    .and_then(|m| m.get("musicFolder"))
                    .and_then(|a| a.as_array())
                    .cloned()
                    .unwrap_or_default();
                let folders: Vec<Value> = list
                    .iter()
                    .map(|f| {
                        json!({
                            "id": v_str(f, "id"), "name": v_str(f, "name"), "path": v_str(f, "id"),
                        })
                    })
                    .collect();
                json!({"path": "", "folders": folders, "tracks": [], "count": 0})
            } else {
                let resp = gonic_call(cfg, "getMusicDirectory", &[("id".into(), id.clone())])?;
                let dir = resp.get("directory").cloned().unwrap_or_else(|| json!({}));
                let children = dir
                    .get("child")
                    .and_then(|a| a.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut folders: Vec<Value> = Vec::new();
                let mut tracks: Vec<Value> = Vec::new();
                for ch in &children {
                    let is_dir = ch.get("isDir").and_then(|v| v.as_bool()).unwrap_or(false);
                    if is_dir {
                        let folder_name = {
                            let t = v_str(ch, "title");
                            if t.is_empty() {
                                v_str(ch, "name")
                            } else {
                                t
                            }
                        };
                        folders.push(json!({"id": v_str(ch, "id"), "name": folder_name, "path": v_str(ch, "id")}));
                    } else {
                        tracks.push(gonic_track(ch));
                    }
                }
                json!({"path": id, "name": v_str(&dir, "name"), "folders": folders,
                       "tracks": tracks, "count": tracks.len()})
            }
        }
        "settings" => {
            let ping = gonic_call(cfg, "ping", &[])?;
            let folders = gonic_call(cfg, "getMusicFolders", &[])
                .ok()
                .and_then(|r| {
                    r.get("musicFolders")
                        .and_then(|m| m.get("musicFolder"))
                        .and_then(|a| a.as_array())
                        .cloned()
                })
                .unwrap_or_default()
                .iter()
                .map(|f| json!({"id": v_str(f, "id"), "name": v_str(f, "name")}))
                .collect::<Vec<_>>();
            let scan = gonic_call(cfg, "getScanStatus", &[])
                .ok()
                .and_then(|r| r.get("scanStatus").cloned())
                .unwrap_or_else(|| json!({}));
            let user = if cfg.user.is_empty() {
                json!({})
            } else {
                gonic_call(cfg, "getUser", &[("username".into(), cfg.user.clone())])
                    .ok()
                    .and_then(|r| r.get("user").cloned())
                    .unwrap_or_else(|| json!({}))
            };
            json!({"kind": "gonic", "url": gonic_base(cfg), "user": cfg.user,
                   "version": v_str(&ping, "version"), "serverVersion": v_str(&ping, "serverVersion"),
                   "type": v_str(&ping, "type"), "musicFolders": folders,
                   "scanning": scan.get("scanning").cloned().unwrap_or(json!(false)),
                   "scanCount": v_i64(&scan, "count"), "account": user})
        }
        "rescan" => {
            let resp = gonic_call(cfg, "startScan", &[])?;
            let scan = resp.get("scanStatus").cloned().unwrap_or_else(|| json!({}));
            json!({"ok": true, "message": "Gonic 라이브러리 스캔을 시작했어요",
                   "scanning": scan.get("scanning").cloned().unwrap_or(json!(true)), "scanCount": v_i64(&scan, "count")})
        }
        "download" => return Err("서버 곡 다운로드는 BuffloDownload에서 해요 (OMA-Sonic은 재생 전용)".into()),
        "rename_playlist" => {
            let id = p_str(p, &["id", "playlistId"]);
            let name = p_str(p, &["name", "newName"]);
            if id.is_empty() || name.is_empty() {
                return Err("플레이리스트 id 또는 새 이름이 없어요".into());
            }
            let real = gonic_resolve_playlist(cfg, &id)?;
            gonic_call(
                cfg,
                "updatePlaylist",
                &[("playlistId".into(), real), ("name".into(), name.clone())],
            )?;
            json!({"ok": true, "name": name})
        }
        "favorites" => {
            let resp = gonic_call(cfg, "getStarred2", &[])?;
            let tracks = gonic_songs(&resp, "starred2", "song");
            let ids: Vec<String> = tracks.iter().map(|t| v_str(t, "id")).collect();
            json!({"tracks": tracks, "ids": ids, "count": tracks.len()})
        }
        "set_favorite" => {
            let tid = strip_prefix_id(&p_str(p, &["trackId", "id"]));
            if tid.is_empty() {
                return Err("곡 id가 없어요".into());
            }
            let on = p_bool(p, &["on", "favorite", "starred"]).unwrap_or(true);
            gonic_call(
                cfg,
                if on { "star" } else { "unstar" },
                &[("id".into(), tid)],
            )?;
            json!({"ok": true, "on": on})
        }
        "scrobble" => {
            let tid = strip_prefix_id(&p_str(p, &["trackId", "id"]));
            if tid.is_empty() {
                return Err("곡 id가 없어요".into());
            }
            gonic_call(
                cfg,
                "scrobble",
                &[("id".into(), tid), ("submission".into(), "true".into())],
            )?;
            json!({"ok": true})
        }
        "stream_url" => {
            let tid = strip_prefix_id(&p_str(p, &["trackId", "id"]));
            if tid.is_empty() {
                return Err("곡 id가 없어요".into());
            }
            // Queue 복원 등으로 아직 연결한 적 없으면 ping으로 서버가 받는
            // 인증 방식(토큰/비밀번호)을 먼저 확정한다. 안 그러면 Gonic처럼
            // 토큰을 거부하는 서버에서 스트림 주소만 만들어지고 재생이 안 된다.
            let known = gonic_auth_cache().lock().ok()
                .map(|m| m.contains_key(&gonic_auth_key(cfg))).unwrap_or(false);
            if !known {
                let _ = gonic_call(cfg, "ping", &[]);
            }
            let url = format!(
                "{}/rest/stream.view?{}",
                gonic_base(cfg),
                gonic_auth_query(cfg, &[("id".into(), tid)], false)
            );
            json!({"url": url})
        }
        "play" | "pause" | "stop" | "next" | "prev" | "seek" | "volume" | "status" | "queue"
        | "move_queue" | "modes" => {
            return Err(
                "Gonic은 서버 재생 제어를 지원하지 않아요 (stream_url로 재생하세요)".into(),
            );
        }
        other => return Err(format!("알 수 없는 action: {other}")),
    };
    Ok(out.to_string())
}

/// "gonic://song/<id>" 접두사 제거
fn strip_prefix_id(s: &str) -> String {
    let t = s.trim();
    for prefix in ["gonic://song/"] {
        if t.to_lowercase().starts_with(prefix) {
            return t[prefix.len()..].to_string();
        }
    }
    t.to_string()
}

#[tauri::command]
pub fn server_cmd(req_json: String) -> Result<String, String> {
    let cfg = parse_cfg(&req_json)?;
    // v0.15.0 외부서버 수정: 예전에는 여기서 내장 Tocata(127.0.0.1:4224) 주소가
    // 아니면 무조건 거부해서, 외부서버(Gonic/Navidrome 등)는 주소를 제대로 넣어도
    // 연결 테스트부터 항상 실패했다. 이제 내부/외부 모두 같은 Subsonic 경로로 연결한다.
    match cfg.kind.as_str() {
        "gonic" => gonic_cmd(&cfg),
        _ => Err(format!("kind가 올바르지 않아요: {}", cfg.kind)),
    }
}

