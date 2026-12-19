use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

use crate::control::ControlError;
use crate::i18n::{Locale, t};
use crate::interceptor::dispatcher::ProxyNodeEntry;
use crate::interceptor::process::{LocalTcpListener, ProcessTracker, list_local_tcp_listeners};
use crate::outbound::TargetAddr;
use crate::outbound::chain::parse_target_addr;

const MAX_SCAN_CANDIDATES: usize = 48;
const MAX_PROBE_PARALLELISM: usize = 16;
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const PROBE_IO_TIMEOUT: Duration = Duration::from_millis(300);
const TOTAL_SCAN_TIMEOUT: Duration = Duration::from_secs(3);
/// 哨兵挑战回显超时：v2rayN/Xray/sing-box/Mihomo 默认开启入站协议嗅探，
/// 对非 TLS/HTTP 载荷会等待 ~200ms 嗅探窗口后才转发，因此留出 450ms 裕量避免误超时。
const SENTINEL_CONN_TIMEOUT: Duration = Duration::from_millis(450);
/// HTTP `200 Connection Established` 兜底下的瞬闭拒绝窗口：
/// 要求从发出 `CONNECT`、收到 `200` 响应头及写完挑战字节起，连接均至少存活满 50ms 才允许走兜底，
/// 既拒绝即时 200 瞬断与“先延迟 50~299ms 再吐 200 并立即 FIN”的伪服务，
/// 又兼容低延迟真实 Clash/Mihomo Global 远端节点（典型远端 RTT 60~200ms 拒连后关闭隧道）。
const EAGER_CLOSE_REJECT_WINDOW: Duration = Duration::from_millis(50);
const SENTINEL_MAX_ACCEPTS: usize = 128;
/// 已退役哨兵端口的墓碑保留窗口：在 5 秒内由已克隆的 `std::net::TcpListener` 继续占位，
/// 既阻断慢速代理缓冲中的迟到 `CONNECT` 环回 FlowX，又从内核层面杜绝 OS 提前将该临时端口重分配给其它本地服务或测试；
/// 同时后台接受任务转为瞬断模式（立即关闭迟到直连，避免绕过 FlowX 的外部代理在 backlog 中悬等超时）。
const SENTINEL_TOMBSTONE_TTL: Duration = Duration::from_secs(5);

struct SentinelPortEntry {
    id: u64,
    port: u16,
    retired_at: Option<Instant>,
    loop_blocked: Arc<AtomicBool>,
    parked_listener: Option<std::net::TcpListener>,
    accept_abort: Option<tokio::task::AbortHandle>,
}

impl Drop for SentinelPortEntry {
    fn drop(&mut self) {
        if let Some(handle) = self.accept_abort.take() {
            handle.abort();
        }
        // parked_listener 随后自动释放
        drop(self.parked_listener.take());
    }
}

struct SentinelPortRegistry {
    ttl: Duration,
    count: AtomicUsize,
    entries: Mutex<Vec<SentinelPortEntry>>,
    condvar: Condvar,
}

impl SentinelPortRegistry {
    fn new() -> Self {
        Self::with_ttl(SENTINEL_TOMBSTONE_TTL)
    }

    fn with_ttl(ttl: Duration) -> Self {
        Self {
            ttl,
            count: AtomicUsize::new(0),
            entries: Mutex::new(Vec::new()),
            condvar: Condvar::new(),
        }
    }

    /// 在调用方已持有 `entries` 互斥锁时单次完成过期条目裁剪，并将过期条目移出交由调用方在锁外销毁。
    fn prune_locked(
        entries: &mut Vec<SentinelPortEntry>,
        count: &AtomicUsize,
        ttl: Duration,
        now: Instant,
    ) -> (Vec<SentinelPortEntry>, Option<Instant>) {
        let mut expired = Vec::new();
        let mut i = 0;
        while i < entries.len() {
            let is_expired = entries[i]
                .retired_at
                .is_some_and(|t| now.saturating_duration_since(t) >= ttl);
            if is_expired {
                expired.push(entries.swap_remove(i));
            } else {
                i += 1;
            }
        }
        count.store(entries.len(), Ordering::Release);
        let next_expiry = entries
            .iter()
            .filter_map(|e| e.retired_at.map(|t| t + ttl))
            .min();
        (expired, next_expiry)
    }

    fn register(
        &self,
        port: u16,
        parked_listener: Option<std::net::TcpListener>,
        now: Instant,
    ) -> (u64, Arc<AtomicBool>) {
        let id = SENTINEL_ENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
        let loop_blocked = Arc::new(AtomicBool::new(false));
        let expired = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let (exp, _) = Self::prune_locked(&mut guard, &self.count, self.ttl, now);
            guard.push(SentinelPortEntry {
                id,
                port,
                retired_at: None,
                loop_blocked: Arc::clone(&loop_blocked),
                parked_listener,
                accept_abort: None,
            });
            self.count.store(guard.len(), Ordering::Release);
            exp
        };
        drop(expired);
        (id, loop_blocked)
    }

    fn attach_accept_abort(&self, id: u64, abort_handle: tokio::task::AbortHandle) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.iter_mut().find(|e| e.id == id) {
            entry.accept_abort = Some(abort_handle);
        } else {
            drop(guard);
            abort_handle.abort();
        }
    }

    fn retire(&self, id: u64, now: Instant) {
        let expired = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.iter_mut().find(|e| e.id == id) {
                entry.retired_at = Some(now);
            }
            let (exp, _) = Self::prune_locked(&mut guard, &self.count, self.ttl, now);
            self.condvar.notify_one();
            exp
        };
        drop(expired);
    }

    /// 纯只读端口查询（不产生 `loop_blocked` 副作用），单次加锁清理过期项并返回结果。
    fn contains_port_at(&self, port: u16, now: Instant) -> bool {
        if self.count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let (found, expired) = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let (exp, _) = Self::prune_locked(&mut guard, &self.count, self.ttl, now);
            let hit = guard.iter().any(|e| e.port == port);
            (hit, exp)
        };
        drop(expired);
        found
    }

    /// 仅在调用方已确认目的地址为本机/回环自环后调用，单次加锁清理过期项且只标记尚未退役的活跃哨兵条目。
    fn mark_loop_blocked_at(&self, port: u16, now: Instant) -> bool {
        if self.count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let (marked, expired) = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let (exp, _) = Self::prune_locked(&mut guard, &self.count, self.ttl, now);
            let mut hit = false;
            for entry in guard.iter() {
                if entry.port == port && entry.retired_at.is_none() {
                    entry.loop_blocked.store(true, Ordering::Release);
                    hit = true;
                }
            }
            (hit, exp)
        };
        drop(expired);
        marked
    }

    /// 驱动一步 OS 线程墓碑回收循环：无退役条目时阻塞等待条件变量；有退役条目时按最早到期时间精确等待并在锁外销毁占位套接字。
    fn reap_step(&self, stop: Option<&AtomicBool>) -> bool {
        let (expired, should_continue) = {
            let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                let (exp, next_expiry) =
                    Self::prune_locked(&mut guard, &self.count, self.ttl, Instant::now());
                if !exp.is_empty() {
                    break (exp, true);
                }
                if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
                    break (Vec::new(), false);
                }
                if let Some(wake_at) = next_expiry {
                    let wait = wake_at
                        .saturating_duration_since(Instant::now())
                        .saturating_add(Duration::from_millis(15));
                    let (g2, _) = self
                        .condvar
                        .wait_timeout(guard, wait)
                        .unwrap_or_else(|e| e.into_inner());
                    guard = g2;
                } else {
                    guard = self.condvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                }
            }
        };
        drop(expired);
        should_continue
    }
}

static SENTINEL_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);
static SENTINEL_ENTRY_SEQ: AtomicU64 = AtomicU64::new(1);
static SENTINEL_REAPER_STARTED: Mutex<bool> = Mutex::new(false);
static ACTIVE_SENTINEL_REGISTRY: LazyLock<SentinelPortRegistry> =
    LazyLock::new(SentinelPortRegistry::new);

/// 启动进程级唯一后台 OS 墓碑回收线程（`Mutex + Condvar`），彻底脱离 Tokio runtime 销毁生命周期与布尔标志竞态；
/// 使用 `Mutex<bool>` 串行化启动尝试与失败回退，消除并发调用时的晚归零窗口。
fn ensure_global_sentinel_reaper_started() {
    let mut started = SENTINEL_REAPER_STARTED
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if *started {
        return;
    }
    if std::thread::Builder::new()
        .name("flowx-sentinel-reaper".to_string())
        .spawn(|| while ACTIVE_SENTINEL_REGISTRY.reap_step(None) {})
        .is_ok()
    {
        *started = true;
    }
}

/// 纯只读检查指定端口是否为当前进程内活跃或处于 5 秒占位墓碑窗口内的本机代理探测哨兵端口。
/// 当无活跃及墓碑条目时仅做单次 `Acquire` 原子读取，零锁开销且不会误污染 `loop_blocked`。
pub(crate) fn is_active_probe_sentinel_port(port: u16) -> bool {
    ACTIVE_SENTINEL_REGISTRY.contains_port_at(port, Instant::now())
}

/// 在 `StreamDispatcher` 或直连出站已确认目标 IP/主机为本机或回环后，标记对应活跃哨兵发生自环拦截。
pub(crate) fn mark_sentinel_loop_blocked(port: u16) {
    let _ = ACTIVE_SENTINEL_REGISTRY.mark_loop_blocked_at(port, Instant::now());
}

struct ActiveSentinelPortGuard {
    id: u64,
    loop_blocked: Arc<AtomicBool>,
}

impl ActiveSentinelPortGuard {
    fn register(port: u16, parked_listener: Option<std::net::TcpListener>) -> Self {
        let (id, loop_blocked) =
            ACTIVE_SENTINEL_REGISTRY.register(port, parked_listener, Instant::now());
        Self { id, loop_blocked }
    }

    fn attach_accept_abort(&self, abort_handle: tokio::task::AbortHandle) {
        ACTIVE_SENTINEL_REGISTRY.attach_accept_abort(self.id, abort_handle);
    }
}

impl Drop for ActiveSentinelPortGuard {
    fn drop(&mut self) {
        ensure_global_sentinel_reaper_started();
        ACTIVE_SENTINEL_REGISTRY.retire(self.id, Instant::now());
    }
}

/// 常见本地代理端口及默认应用提示（仅作为候选源与友好名称提示，最终以真实握手探测为准）。
const COMMON_PROXY_PORTS: &[(u16, Option<&str>)] = &[
    // Clash / Mihomo / Clash Verge / Nyanpasu / FlClash
    (7890, Some("Clash / Mihomo")),
    (7891, Some("Clash SOCKS5")),
    (7892, Some("Clash / Mihomo")),
    (7893, Some("Clash / Mihomo")),
    (7897, Some("Clash Verge")),
    (7898, Some("Clash / Mihomo")),
    (7899, Some("Clash / Mihomo")),
    // v2rayN / Xray / Qv2ray / Nekoray / Nekobox
    (10808, Some("v2rayN")),
    (10809, Some("v2rayN")),
    (10810, Some("v2rayN")),
    (10811, Some("v2rayN")),
    (2080, Some("Nekoray / sing-box")),
    (2081, Some("Nekoray / sing-box")),
    (10800, Some("Local Proxy")),
    (10801, Some("Local Proxy")),
    (10802, Some("Local Proxy")),
    // Shadowsocks / sing-box / v2rayA / Hiddify / Clash Party
    (1080, Some("SOCKS Proxy")),
    (1081, Some("Local Proxy")),
    (1082, Some("Local Proxy")),
    (1086, Some("Shadowsocks")),
    (1088, Some("Local Proxy")),
    (20170, Some("v2rayA")),
    (20171, Some("v2rayA")),
    (20172, Some("v2rayA")),
    (12334, Some("Hiddify")),
    (33210, Some("Clash Party")),
    // Surge / Privoxy / Fiddler / Charles / Tor / Generic HTTP
    (6152, Some("Surge / Local HTTP")),
    (6153, Some("Surge / Local SOCKS5")),
    (8118, Some("Privoxy")),
    (8123, Some("Polipo")),
    (8888, Some("Fiddler / Charles")),
    (8889, Some("Local HTTP Proxy")),
    (8080, None),
    (8081, None),
    (9050, Some("Tor")),
    (9150, Some("Tor Browser")),
];

/// 判断给定端口是否属于内置常见本机代理端口集合。
pub fn is_common_proxy_port(port: u16) -> bool {
    COMMON_PROXY_PORTS.iter().any(|&(p, _)| p == port)
}

/// 当系统 TCP 监听表不可用时的精简降级端口集（控制总耗时在 3 秒预算内）。
const FALLBACK_CORE_PORTS: &[u16] = &[
    7890, 7897, 7891, 10808, 10809, 2080, 1080, 1081, 10800, 12334, 20170, 8888,
];

struct KnownProxyProcessSpec {
    needle: &'static str,
    label: &'static str,
    /// 是否允许 `<needle>[-_.]<suffix>` 架构/版本后缀变体（对短/易冲突进程名关闭，避免误匹配无关软件）。
    allow_variant_suffix: bool,
    /// 是否属于高置信代理内核白名单，允许在无回显时走 Clash/Mihomo Global 模式 `200 Connection Established` 兜底。
    allow_global_http_fallback: bool,
}

impl KnownProxyProcessSpec {
    const fn core(needle: &'static str, label: &'static str, allow_variant_suffix: bool) -> Self {
        Self {
            needle,
            label,
            allow_variant_suffix,
            allow_global_http_fallback: true,
        }
    }

    const fn display_only(needle: &'static str, label: &'static str) -> Self {
        Self {
            needle,
            label,
            allow_variant_suffix: false,
            allow_global_http_fallback: false,
        }
    }
}

/// 已知本地代理客户端/内核进程名（不含 `.exe`，按 ASCII 大小写不敏感匹配）：
/// 拆分“名称展示提示”与“允许未验证 HTTP 200 兜底的高置信代理白名单”，长前缀/精确变体须置于短前缀之前。
const KNOWN_PROXY_PROCESSES: &[KnownProxyProcessSpec] = &[
    KnownProxyProcessSpec::core("verge-mihomo", "Clash Verge", true),
    KnownProxyProcessSpec::core("clash-verge", "Clash Verge", true),
    KnownProxyProcessSpec::core("clash-nyanpasu", "Clash Nyanpasu", true),
    KnownProxyProcessSpec::core("nyanpasu", "Clash Nyanpasu", true),
    KnownProxyProcessSpec::core("flclashcore", "FlClash", true),
    KnownProxyProcessSpec::core("flclash", "FlClash", true),
    KnownProxyProcessSpec::core("clash-party", "Clash Party", true),
    KnownProxyProcessSpec::core("clashparty", "Clash Party", true),
    KnownProxyProcessSpec::core("clash for windows", "Clash for Windows", false),
    KnownProxyProcessSpec::core("clash-meta", "Clash Meta", true),
    KnownProxyProcessSpec::core("clash.meta", "Clash Meta", true),
    KnownProxyProcessSpec::core("clash_meta", "Clash Meta", true),
    KnownProxyProcessSpec::core("mihomo", "Mihomo", true),
    KnownProxyProcessSpec::core("clash", "Clash", true),
    KnownProxyProcessSpec::core("v2rayn", "v2rayN", true),
    KnownProxyProcessSpec::core("v2raya", "v2rayA", true),
    KnownProxyProcessSpec::core("wv2ray", "V2Ray", true),
    KnownProxyProcessSpec::core("v2ray", "V2Ray", true),
    KnownProxyProcessSpec::core("xray", "Xray", true),
    KnownProxyProcessSpec::core("qv2ray", "Qv2ray", true),
    KnownProxyProcessSpec::core("sing-box", "sing-box", true),
    KnownProxyProcessSpec::core("singbox", "sing-box", true),
    KnownProxyProcessSpec::core("hiddifycli", "Hiddify", true),
    KnownProxyProcessSpec::core("hiddify", "Hiddify", true),
    KnownProxyProcessSpec::core("nekobox_core", "NekoBox", true),
    KnownProxyProcessSpec::core("nekobox", "NekoBox", true),
    KnownProxyProcessSpec::core("nekoray_core", "Nekoray", true),
    KnownProxyProcessSpec::core("nekoray", "Nekoray", true),
    KnownProxyProcessSpec::core("sslocal", "Shadowsocks", true),
    KnownProxyProcessSpec::core("ss-local", "Shadowsocks", true),
    KnownProxyProcessSpec::core("shadowsocksr", "ShadowsocksR", true),
    KnownProxyProcessSpec::core("shadowsocks", "Shadowsocks", true),
    KnownProxyProcessSpec::core("trojan-go", "Trojan-Go", true),
    KnownProxyProcessSpec::core("hysteria2", "Hysteria", true),
    KnownProxyProcessSpec::core("hysteria", "Hysteria", true),
    KnownProxyProcessSpec::core("privoxy", "Privoxy", false),
    KnownProxyProcessSpec::core("polipo", "Polipo", false),
    KnownProxyProcessSpec::core("squid", "Squid", false),
    KnownProxyProcessSpec::core("tinyproxy", "Tinyproxy", false),
    KnownProxyProcessSpec::core("fiddler", "Fiddler", true),
    KnownProxyProcessSpec::core("charles", "Charles", false),
    KnownProxyProcessSpec::core("mitmproxy", "mitmproxy", false),
    KnownProxyProcessSpec::core("mitmdump", "mitmproxy", false),
    KnownProxyProcessSpec::core("mitmweb", "mitmproxy", false),
    KnownProxyProcessSpec::core("proxyman", "Proxyman", false),
    // 仅作为名称提示（精确匹配，不扩展变体后缀、不解锁未验证 HTTP 200 兜底）
    KnownProxyProcessSpec::display_only("sparkle", "Sparkle"),
    KnownProxyProcessSpec::display_only("throne", "Throne"),
    KnownProxyProcessSpec::display_only("trojan", "Trojan"),
    KnownProxyProcessSpec::display_only("naive", "NaiveProxy"),
    KnownProxyProcessSpec::display_only("gost", "GOST"),
    KnownProxyProcessSpec::display_only("tuic", "TUIC"),
    KnownProxyProcessSpec::display_only("surge", "Surge"),
    KnownProxyProcessSpec::display_only("tor", "Tor"),
    KnownProxyProcessSpec::display_only("whistle", "Whistle"),
    KnownProxyProcessSpec::display_only("ssh", "SSH Tunnel"),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredProxy {
    pub server_addr: String,
    pub port: u16,
    pub protocol: String,
    pub supported_protocols: Vec<String>,
    pub is_mixed: bool,
    pub auth_required: bool,
    pub suggested_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_hint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// `"both"` | `"proxy_process"` | `"common_port"`
    pub source: String,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_node_id: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub existing_node_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverProxiesResponse {
    pub proxies: Vec<DiscoveredProxy>,
    pub scanned_candidates: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSource {
    Both,
    ProxyProcess,
    CommonPort,
}

impl CandidateSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::ProxyProcess => "proxy_process",
            Self::CommonPort => "common_port",
        }
    }

    fn priority(self) -> u8 {
        match self {
            Self::Both => 0,
            Self::ProxyProcess => 1,
            Self::CommonPort => 2,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ScanCandidate {
    pub(crate) port: u16,
    pub(crate) probe_addrs: Vec<SocketAddr>,
    pub(crate) pid: Option<u32>,
    pub(crate) process_name: Option<String>,
    pub(crate) app_hint: Option<String>,
    source: CandidateSource,
    /// 仅当系统 TCP 监听表不可用、走 `collect_fallback_candidates` 降级枚举时为 `true`。
    from_fallback: bool,
}

fn common_port_hint(port: u16) -> Option<Option<&'static str>> {
    COMMON_PROXY_PORTS
        .iter()
        .find(|(p, _)| *p == port)
        .map(|(_, hint)| *hint)
}

fn find_known_proxy_process_spec(process_name: &str) -> Option<&'static KnownProxyProcessSpec> {
    let trimmed = process_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 使用字节切片比较 `.exe`，确保在多字节 UTF-8 进程名上绝不触发字符边界切片 panic
    let bytes = trimmed.as_bytes();
    let stem = if bytes.len() > 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &trimmed[..bytes.len() - 4]
    } else {
        trimmed
    };
    let lower = stem.to_ascii_lowercase();
    KNOWN_PROXY_PROCESSES.iter().find(|spec| {
        lower == spec.needle
            || (spec.allow_variant_suffix
                && lower
                    .strip_prefix(spec.needle)
                    .and_then(|rest| rest.as_bytes().first().copied())
                    .is_some_and(|sep| matches!(sep, b'-' | b'_' | b'.')))
    })
}

pub(crate) fn match_known_proxy_process(process_name: &str) -> Option<&'static str> {
    find_known_proxy_process_spec(process_name).map(|spec| spec.label)
}

fn is_trusted_global_http_fallback_process(process_name: &str) -> bool {
    find_known_proxy_process_spec(process_name).is_some_and(|spec| spec.allow_global_http_fallback)
}

fn listener_connect_targets(local_addr: SocketAddr) -> Option<Vec<SocketAddr>> {
    let port = local_addr.port();
    if port == 0 {
        return None;
    }
    match local_addr.ip() {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                Some(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
            } else if v4.is_loopback() {
                Some(vec![SocketAddr::new(IpAddr::V4(v4), port)])
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                if mapped.is_unspecified() {
                    Some(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)])
                } else if mapped.is_loopback() {
                    Some(vec![SocketAddr::new(IpAddr::V4(mapped), port)])
                } else {
                    None
                }
            } else if v6.is_unspecified() {
                // 双栈 `[::]:port` 优先尝试 127.0.0.1（给出更通用的 IPv4 地址），若仅 V6 则回退 `[::1]`
                Some(vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
                ])
            } else if v6.is_loopback() {
                Some(vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)])
            } else {
                None
            }
        }
    }
}

fn format_server_addr(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => v4.to_string(),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopbackFamily {
    V4,
    V6,
    AnyHost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LoopbackEndpoint {
    family: LoopbackFamily,
    port: u16,
}

fn extract_loopback_endpoint(server_addr: &str) -> Option<LoopbackEndpoint> {
    let parsed = parse_target_addr(server_addr.trim()).ok()?;
    let port = parsed.port();
    if port == 0 {
        return None;
    }
    match parsed {
        TargetAddr::Ip(sa) => match sa.ip() {
            IpAddr::V4(v4) if v4.is_loopback() => Some(LoopbackEndpoint {
                family: LoopbackFamily::V4,
                port,
            }),
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) => {
                Some(LoopbackEndpoint {
                    family: LoopbackFamily::V4,
                    port,
                })
            }
            IpAddr::V6(v6) if v6.is_loopback() => Some(LoopbackEndpoint {
                family: LoopbackFamily::V6,
                port,
            }),
            _ => None,
        },
        TargetAddr::Domain(domain, _) => {
            let trimmed = domain.trim().trim_end_matches('.');
            if trimmed.eq_ignore_ascii_case("localhost") {
                Some(LoopbackEndpoint {
                    family: LoopbackFamily::AnyHost,
                    port,
                })
            } else {
                None
            }
        }
    }
}

fn loopback_endpoints_match(a: LoopbackEndpoint, b: LoopbackEndpoint) -> bool {
    a.port == b.port
        && (a.family == b.family
            || a.family == LoopbackFamily::AnyHost
            || b.family == LoopbackFamily::AnyHost)
}

/// 将配置中已保存节点的 `server_addr` 规范化提取为本机回环端口号（便于识别 `127.0.0.1` / `localhost` / `[::1]` 等价配置）。
#[cfg(test)]
pub(crate) fn extract_loopback_port(server_addr: &str) -> Option<u16> {
    extract_loopback_endpoint(server_addr).map(|ep| ep.port)
}

fn find_existing_node(
    existing_nodes: &[(u32, String, String)],
    server_addr: &str,
    port: u16,
) -> Option<(u32, String)> {
    // 1. 优先精确地址匹配（按节点 ID 升序确保确定性）
    if let Some((id, name, _)) = existing_nodes
        .iter()
        .find(|(_, _, addr)| addr.trim().eq_ignore_ascii_case(server_addr))
    {
        return Some((*id, name.clone()));
    }
    // 2. 按协议族隔离的回环匹配：`localhost:<port>` 可匹配 IPv4 或 IPv6，
    //    而 `127.0.0.1:<port>` 与 `[::1]:<port>` 互不穿透，确保同端口双栈独立监听可分别配置。
    let target_ep = extract_loopback_endpoint(server_addr).unwrap_or(LoopbackEndpoint {
        family: LoopbackFamily::AnyHost,
        port,
    });
    existing_nodes
        .iter()
        .find(|(_, _, addr)| {
            extract_loopback_endpoint(addr)
                .is_some_and(|ep| loopback_endpoints_match(ep, target_ep))
        })
        .map(|(id, name, _)| (*id, name.clone()))
}

fn collect_candidates_from_listeners(
    listeners: &[LocalTcpListener],
    self_ports: &HashSet<u16>,
    self_pid: u32,
) -> Vec<ScanCandidate> {
    let tracker = ProcessTracker::new();
    collect_candidates_from_listeners_with_resolver(listeners, self_ports, self_pid, |pid| {
        tracker.resolve_pid(pid).map(|info| info.name)
    })
}

fn collect_candidates_from_listeners_with_resolver<F>(
    listeners: &[LocalTcpListener],
    self_ports: &HashSet<u16>,
    self_pid: u32,
    mut resolve_pid_name: F,
) -> Vec<ScanCandidate>
where
    F: FnMut(u32) -> Option<String>,
{
    let mut pid_names: HashMap<u32, Option<String>> = HashMap::new();
    // 按 `(port, pid)` 分组：同一进程双栈监听（如 0.0.0.0 + [::]）合并为一个候选；
    // 不同进程共享同一端口（如 IPv4 普通进程与 IPv6 代理进程）保持独立，杜绝归属与地址混用。
    let mut by_port_pid: HashMap<(u16, Option<u32>), ScanCandidate> = HashMap::new();

    for listener in listeners {
        let port = listener.local_addr.port();
        if port == 0 || self_ports.contains(&port) || listener.pid == self_pid {
            continue;
        }
        let Some(targets) = listener_connect_targets(listener.local_addr) else {
            continue;
        };

        let common_entry = common_port_hint(port);
        let is_common = common_entry.is_some();

        // 非常见端口：跳过系统内核进程（pid <= 4）与特权保留端口（< 1024）
        if !is_common && (listener.pid <= 4 || port < 1024) {
            continue;
        }

        let pid_opt = (listener.pid > 4).then_some(listener.pid);
        let proc_name = if let Some(pid) = pid_opt {
            pid_names
                .entry(pid)
                .or_insert_with(|| resolve_pid_name(pid))
                .clone()
        } else {
            None
        };
        let known_proc_hint = proc_name
            .as_deref()
            .and_then(match_known_proxy_process)
            .map(ToString::to_string);

        let source = match (is_common, known_proc_hint.is_some()) {
            (true, true) => CandidateSource::Both,
            (false, true) => CandidateSource::ProxyProcess,
            (true, false) => CandidateSource::CommonPort,
            (false, false) => continue,
        };

        let app_hint = known_proc_hint.or_else(|| common_entry.flatten().map(ToString::to_string));

        match by_port_pid.get_mut(&(port, pid_opt)) {
            Some(existing) => {
                // 合并同一进程在同一端口的 IPv4/IPv6 监听地址，优先将 IPv4 放在前面
                for addr in targets {
                    if !existing.probe_addrs.contains(&addr) {
                        if addr.is_ipv4() {
                            existing.probe_addrs.insert(0, addr);
                        } else {
                            existing.probe_addrs.push(addr);
                        }
                    }
                }
                if source.priority() < existing.source.priority() {
                    existing.source = source;
                    existing.app_hint = app_hint;
                } else if existing.app_hint.is_none() && app_hint.is_some() {
                    existing.app_hint = app_hint;
                }
                if existing.process_name.is_none() && proc_name.is_some() {
                    existing.process_name = proc_name;
                }
            }
            None => {
                by_port_pid.insert(
                    (port, pid_opt),
                    ScanCandidate {
                        port,
                        probe_addrs: targets,
                        pid: pid_opt,
                        process_name: proc_name,
                        app_hint,
                        source,
                        from_fallback: false,
                    },
                );
            }
        }
    }

    let mut list: Vec<ScanCandidate> = by_port_pid.into_values().collect();
    list.sort_by_key(|c| (c.source.priority(), c.port, c.pid.unwrap_or(u32::MAX)));
    list.truncate(MAX_SCAN_CANDIDATES);
    list
}

fn collect_fallback_candidates(self_ports: &HashSet<u16>) -> Vec<ScanCandidate> {
    FALLBACK_CORE_PORTS
        .iter()
        .copied()
        .filter(|p| !self_ports.contains(p))
        .map(|port| ScanCandidate {
            port,
            probe_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)],
            pid: None,
            process_name: None,
            app_hint: common_port_hint(port).flatten().map(ToString::to_string),
            source: CandidateSource::CommonPort,
            from_fallback: true,
        })
        .collect()
}

#[derive(Clone)]
struct SentinelProbeInfo {
    port: u16,
    challenge: [u8; 8],
    ack: [u8; 8],
    loop_blocked: Arc<AtomicBool>,
}

/// 扫描期内专属的本机回环回显哨兵：
/// - 仅绑定 `127.0.0.1:0`，零外网出站流量；
/// - 活跃期收到本次探测唯一 8 字节挑战口令后回显对应 8 字节应答口令即关闭；
/// - `Drop` 时置 `retired = true` 令后台接受任务在 5 秒墓碑期内瞬断迟到直连（不回显、不在 backlog 悬等），
///   并由克隆占位 `std::net::TcpListener` + 独立 OS 回收线程在 5 秒到期后统一中止任务并归还端口。
struct LoopbackProbeSentinel {
    port: u16,
    challenge: [u8; 8],
    ack: [u8; 8],
    retired: Arc<AtomicBool>,
    port_guard: ActiveSentinelPortGuard,
}

impl LoopbackProbeSentinel {
    fn probe_info(&self) -> SentinelProbeInfo {
        SentinelProbeInfo {
            port: self.port,
            challenge: self.challenge,
            ack: self.ack,
            loop_blocked: Arc::clone(&self.port_guard.loop_blocked),
        }
    }

    async fn start() -> Option<Self> {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").ok()?;
        std_listener.set_nonblocking(true).ok()?;
        let port = std_listener.local_addr().ok()?.port();
        let parked_std = std_listener.try_clone().ok()?;
        let listener = TcpListener::from_std(std_listener).ok()?;
        // 先注册活跃哨兵端口（连同占位句柄）再启动 accept 任务，确保任何通过 FlowX 绕回的探测流均被自环防护立即拦截
        let port_guard = ActiveSentinelPortGuard::register(port, Some(parked_std));
        let seq = SENTINEL_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let mix = (seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ nanos
            ^ u64::from(std::process::id()).rotate_left(17)) as u32;
        let nb = mix.to_le_bytes();
        let challenge = [b'F', b'L', b'X', b'P', nb[0], nb[1], nb[2], nb[3]];
        let ack = [b'F', b'L', b'X', b'A', !nb[0], !nb[1], !nb[2], !nb[3]];
        let retired = Arc::new(AtomicBool::new(false));
        let retired_srv = Arc::clone(&retired);

        let handle = tokio::spawn(async move {
            let mut active_accepts = 0usize;
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err)
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::ConnectionAborted
                                | std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        // 瞬时资源耗尽（如 EMFILE/ENOBUFS）等可恢复错误短暂退避后继续泄流，
                        // 避免退出循环留下已注册 `parked_listener` 在 5 秒墓碑期内悬停 LISTEN backlog；
                        // 到期后 OS 回收线程会通过 `accept_abort.abort()` 终止本任务。
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if retired_srv.load(Ordering::Acquire) {
                    // 墓碑期内不再扣减活跃配额，持续瞬断任何迟到直连直至 5s 到期由 OS 回收线程 abort 收口
                    let _ = stream.shutdown().await;
                    drop(stream);
                    continue;
                }
                if active_accepts >= SENTINEL_MAX_ACCEPTS {
                    let _ = stream.shutdown().await;
                    drop(stream);
                    continue;
                }
                active_accepts += 1;
                tokio::spawn(async move {
                    let mut buf = [0u8; 8];
                    if tokio::time::timeout(SENTINEL_CONN_TIMEOUT, stream.read_exact(&mut buf))
                        .await
                        .is_ok_and(|r| r.is_ok())
                        && buf == challenge
                    {
                        let _ = tokio::time::timeout(SENTINEL_CONN_TIMEOUT, stream.write_all(&ack))
                            .await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        port_guard.attach_accept_abort(handle.abort_handle());

        Some(Self {
            port,
            challenge,
            ack,
            retired,
            port_guard,
        })
    }
}

impl Drop for LoopbackProbeSentinel {
    fn drop(&mut self) {
        self.retired.store(true, Ordering::Release);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtocolProbeHit {
    None,
    Confirmed { auth_required: bool },
}

async fn read_socks5_connect_reply(stream: &mut TcpStream) -> Option<u8> {
    let mut head = [0u8; 4];
    tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read_exact(&mut head))
        .await
        .ok()?
        .ok()?;
    if head[0] != 0x05 || head[2] != 0x00 {
        return None;
    }
    let tail_len = match head[3] {
        0x01 => 4 + 2,  // IPv4 + port
        0x04 => 16 + 2, // IPv6 + port
        0x03 => {
            let mut len_b = [0u8; 1];
            tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read_exact(&mut len_b))
                .await
                .ok()?
                .ok()?;
            usize::from(len_b[0]) + 2
        }
        _ => return None,
    };
    let mut tail = vec![0u8; tail_len];
    tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read_exact(&mut tail))
        .await
        .ok()?
        .ok()?;
    Some(head[1])
}

async fn verify_sentinel_echo(stream: &mut TcpStream, challenge: [u8; 8], ack: [u8; 8]) -> bool {
    if !matches!(
        tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(&challenge)).await,
        Ok(Ok(()))
    ) {
        return false;
    }
    let mut resp = [0u8; 8];
    tokio::time::timeout(SENTINEL_CONN_TIMEOUT, stream.read_exact(&mut resp))
        .await
        .is_ok_and(|r| r.is_ok())
        && resp == ack
}

async fn probe_socks5(addr: SocketAddr, sentinel: Option<&SentinelProbeInfo>) -> ProtocolProbeHit {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_CONNECT_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return ProtocolProbeHit::None;
    };
    let _ = stream.set_nodelay(true);
    // RFC 1928 协商：VER=5, NMETHODS=2, METHODS=[NO_AUTH(0x00), USER_PASS(0x02)]
    if !matches!(
        tokio::time::timeout(
            PROBE_IO_TIMEOUT,
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]),
        )
        .await,
        Ok(Ok(()))
    ) {
        return ProtocolProbeHit::None;
    }

    let mut buf = [0u8; 4];
    let Ok(Ok(first_n)) = tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read(&mut buf)).await
    else {
        return ProtocolProbeHit::None;
    };
    let total_n = if first_n == 1 {
        match tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read(&mut buf[1..])).await {
            Ok(Ok(more)) if more >= 1 => 1 + more,
            _ => return ProtocolProbeHit::None,
        }
    } else {
        first_n
    };
    // 严格要求恰好返回 2 字节方法选择响应，排除 echo 服务（回显 4 字节）与 HTTP/SSH 文本头
    if total_n != 2 || buf[0] != 0x05 {
        return ProtocolProbeHit::None;
    }
    match buf[1] {
        0x00 => {
            // 免认证 SOCKS5 必须进一步通过 CONNECT 127.0.0.1:<sentinel_port> 哨兵口令回显验证，
            // 既能排除仅响应 2 字节握手的伪端口，又能触发 FlowX `is_self_target` 拦截回连环路。
            let Some(sentinel) = sentinel else {
                return ProtocolProbeHit::None;
            };
            let [p_hi, p_lo] = sentinel.port.to_be_bytes();
            let connect_req = [0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p_hi, p_lo];
            if !matches!(
                tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(&connect_req)).await,
                Ok(Ok(()))
            ) {
                return ProtocolProbeHit::None;
            }
            match read_socks5_connect_reply(&mut stream).await {
                Some(0x00) => {
                    if verify_sentinel_echo(&mut stream, sentinel.challenge, sentinel.ack).await {
                        ProtocolProbeHit::Confirmed {
                            auth_required: false,
                        }
                    } else {
                        ProtocolProbeHit::None
                    }
                }
                _ => ProtocolProbeHit::None,
            }
        }
        0x02 => ProtocolProbeHit::Confirmed {
            auth_required: true,
        },
        // 已同时提议 NO_AUTH(0x00) 与 USER_PASS(0x02)；若服务端仍回复 0xFF（NO ACCEPTABLE METHODS），
        // 说明该端口需要 FlowX 不支持的认证方式（如 GSSAPI）或拒绝本机访问，不作为可用代理推荐。
        _ => ProtocolProbeHit::None,
    }
}

async fn read_http_response_head(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let deadline = tokio::time::Instant::now() + PROBE_IO_TIMEOUT;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < 4096 {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(end) = crate::outbound::find_http_header_end(&buf, 0) {
                    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                    let extra = buf[end..].to_vec();
                    return Some((head, extra));
                }
            }
            _ => break,
        }
    }
    None
}

fn candidate_allows_global_http_fallback(candidate: &ScanCandidate) -> bool {
    // 仅当系统 TCP 监听表不可用而走 `collect_fallback_candidates` 降级扫描且具备常见代理应用提示时，
    // 才允许在缺少进程名时保留兜底；对于来自真实监听表的内核/系统端口（pid <= 4）或高权限无法解析进程名的端口一律关闭兜底。
    if candidate.from_fallback {
        return candidate.app_hint.is_some();
    }
    // 已解析出进程名时，仅对高置信代理内核白名单开放未回显 `200 Connection Established` 兜底，
    // 封堵未知进程、易冲突短前缀进程或慢速（>450ms）自环转发器借 Clash Global 兜底产生假阳性。
    candidate
        .process_name
        .as_deref()
        .is_some_and(is_trusted_global_http_fallback_process)
}

async fn probe_http_connect(
    addr: SocketAddr,
    sentinel: Option<&SentinelProbeInfo>,
    allow_global_200_fallback: bool,
) -> ProtocolProbeHit {
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_CONNECT_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return ProtocolProbeHit::None;
    };
    let _ = stream.set_nodelay(true);

    let target = match sentinel {
        Some(s) => format!("127.0.0.1:{}", s.port),
        None => "0.0.0.0:0".to_string(),
    };
    let req = format!(
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    if !matches!(
        tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(req.as_bytes())).await,
        Ok(Ok(()))
    ) {
        return ProtocolProbeHit::None;
    }
    // 以发出 CONNECT 请求为计时起点，完整覆盖代理收到 CONNECT 后即刻发起的远端建连 RTT
    let connect_sent_at = tokio::time::Instant::now();

    let Some((head, extra)) = read_http_response_head(&mut stream).await else {
        return ProtocolProbeHit::None;
    };
    let head_received_at = tokio::time::Instant::now();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default().trim();
    if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
        return ProtocolProbeHit::None;
    }
    let after_ver = status_line[9..].trim_start();
    let (code_str, reason) = match after_ver.split_once(' ') {
        Some((c, r)) => (c, r.trim()),
        None => (after_ver, ""),
    };
    let Ok(status_code) = code_str.parse::<u16>() else {
        return ProtocolProbeHit::None;
    };

    // 仅识别正向代理专属特征头；排除 RFC 9110 通用的 `Via:`（Envoy/Caddy/Varnish/Apache 等反向代理网关亦会返回），
    // 防止把本机反向代理返回的 403/502/503 误报为 HTTP CONNECT 正向代理。
    let mut has_forward_proxy_header = false;
    let mut has_proxy_authenticate = false;
    let mut has_web_body_header = false;
    for line in lines {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-authenticate:") {
            has_proxy_authenticate = true;
            has_forward_proxy_header = true;
        } else if lower.starts_with("proxy-agent:")
            || lower.starts_with("x-squid-error:")
            || lower.starts_with("x-privoxy-")
        {
            has_forward_proxy_header = true;
        }
        if lower.starts_with("content-type:") || lower.starts_with("transfer-encoding:") {
            has_web_body_header = true;
        }
        if let Some(cl) = lower.strip_prefix("content-length:")
            && cl.trim().parse::<usize>().is_ok_and(|n| n > 0)
        {
            has_web_body_header = true;
        }
    }

    if status_code == 407 {
        return ProtocolProbeHit::Confirmed {
            auth_required: true,
        };
    }

    if status_code == 200 {
        // 与 SOCKS5/SOCKS4 对齐：哨兵不可用时 fail-closed，不确认未经验证的 200 响应
        let Some(sentinel) = sentinel else {
            return ProtocolProbeHit::None;
        };
        // 先验证本地回环哨兵口令回显，证明该端口真正打通了 HTTP CONNECT 隧道
        let mut matched = false;
        let mut saw_immediate_close = false;
        let mut saw_unmatched_data = false;
        if tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(&sentinel.challenge))
            .await
            .is_ok_and(|r| r.is_ok())
        {
            let challenge_sent_at = tokio::time::Instant::now();
            let mut resp = extra;
            let deadline = challenge_sent_at + SENTINEL_CONN_TIMEOUT;
            while resp.len() < sentinel.ack.len() {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let mut tmp = [0u8; 16];
                match tokio::time::timeout(left, stream.read(&mut tmp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        // 同时检查 CONNECT 发出、收到 200 响应头以及写完挑战字节三个锚点，
                        // 既拦即时 200 瞬断，也拦“先延迟 50~299ms 再发 200 并立即 FIN”的绕过。
                        if connect_sent_at.elapsed() < EAGER_CLOSE_REJECT_WINDOW
                            || head_received_at.elapsed() < EAGER_CLOSE_REJECT_WINDOW
                            || challenge_sent_at.elapsed() < EAGER_CLOSE_REJECT_WINDOW
                        {
                            saw_immediate_close = true;
                        }
                        break;
                    }
                    Ok(Ok(n)) => resp.extend_from_slice(&tmp[..n]),
                    Err(_) => break,
                }
            }
            if resp.len() >= sentinel.ack.len() && resp[..sentinel.ack.len()] == sentinel.ack {
                matched = true;
            } else if !resp.is_empty() {
                saw_unmatched_data = true;
            }
        } else {
            saw_immediate_close = true;
        }
        if matched {
            return ProtocolProbeHit::Confirmed {
                auth_required: false,
            };
        }
        // 未收到哨兵回显时仅对高置信代理内核白名单（或监听表不可用时的常见代理端口降级扫描）的
        // Clash/Mihomo Global 模式 `200 Connection Established`（无 Web 正文头）放行：
        // - 非白名单进程必须完成真实 8 字节哨兵回显，彻底关闭慢速（>450ms）自环绕过窗口；
        // - 发出 CONNECT / 收到 200 响应头 / 写完挑战字节任一锚点 50ms 内断连（`saw_immediate_close`）或吐出非哨兵字节（`saw_unmatched_data`）一律拒认；
        // - 放行低延迟真实 Clash Global 节点（典型远端 RTT 60~200ms 拒连后发 FIN），但独享哨兵若命中自环仍立即拒认。
        if !allow_global_200_fallback
            || saw_immediate_close
            || saw_unmatched_data
            || sentinel.loop_blocked.load(Ordering::Acquire)
        {
            return ProtocolProbeHit::None;
        }
        let reason_lower = reason.to_ascii_lowercase();
        if !has_web_body_header && reason_lower.contains("connection established") {
            return ProtocolProbeHit::Confirmed {
                auth_required: false,
            };
        }
        return ProtocolProbeHit::None;
    }

    if matches!(status_code, 403 | 502 | 503) && has_forward_proxy_header {
        return ProtocolProbeHit::Confirmed {
            auth_required: has_proxy_authenticate,
        };
    }

    ProtocolProbeHit::None
}

async fn probe_socks4(addr: SocketAddr, sentinel: Option<&SentinelProbeInfo>) -> ProtocolProbeHit {
    let Some(sentinel) = sentinel else {
        return ProtocolProbeHit::None;
    };
    let Ok(Ok(mut stream)) =
        tokio::time::timeout(PROBE_CONNECT_TIMEOUT, TcpStream::connect(addr)).await
    else {
        return ProtocolProbeHit::None;
    };
    let _ = stream.set_nodelay(true);

    let [p_hi, p_lo] = sentinel.port.to_be_bytes();
    // SOCKS4 CONNECT 127.0.0.1:<sentinel_port>, empty userid
    let req = [0x04, 0x01, p_hi, p_lo, 127, 0, 0, 1, 0x00];
    if !matches!(
        tokio::time::timeout(PROBE_IO_TIMEOUT, stream.write_all(&req)).await,
        Ok(Ok(()))
    ) {
        return ProtocolProbeHit::None;
    }

    let mut reply = [0u8; 8];
    if !matches!(
        tokio::time::timeout(PROBE_IO_TIMEOUT, stream.read_exact(&mut reply)).await,
        Ok(Ok(_))
    ) {
        return ProtocolProbeHit::None;
    }
    if reply[0] != 0x00 {
        return ProtocolProbeHit::None;
    }
    match reply[1] {
        0x5A => {
            if verify_sentinel_echo(&mut stream, sentinel.challenge, sentinel.ack).await {
                ProtocolProbeHit::Confirmed {
                    auth_required: false,
                }
            } else {
                ProtocolProbeHit::None
            }
        }
        // 0x5C/0x5D 为 RFC SOCKS4 identd / UserID 校验失败（FlowX 自环仅返回 0x5B，绝不返回 0x5C/0x5D），
        // 可安全识别为需要身份认证的合法 SOCKS4 代理；0x5B 仍严格拒绝以阻断回环与拒连假阳性。
        0x5C | 0x5D => ProtocolProbeHit::Confirmed {
            auth_required: true,
        },
        _ => ProtocolProbeHit::None,
    }
}

fn build_suggested_name(
    app_hint: Option<&str>,
    protocol: &str,
    is_mixed: bool,
    port: u16,
) -> String {
    if let Some(hint) = app_hint.map(str::trim).filter(|s| !s.is_empty()) {
        return format!("{hint} ({port})");
    }
    if is_mixed {
        format!("Local Mixed ({port})")
    } else {
        format!("Local {protocol} ({port})")
    }
}

async fn probe_single_candidate(
    candidate: ScanCandidate,
    existing_nodes: &[(u32, String, String)],
) -> Option<DiscoveredProxy> {
    let started = Instant::now();
    for &addr in &candidate.probe_addrs {
        // 每个被探测候选地址独享一枚本地哨兵端口与独立的 `loop_blocked` 标志，
        // 彻底隔离并发扫描中回环候选与健康 Clash/Mihomo Global 代理，避免交叉毒化。
        let sentinel_guard = LoopbackProbeSentinel::start().await;
        let sentinel = sentinel_guard
            .as_ref()
            .map(LoopbackProbeSentinel::probe_info);

        // 并发探测 SOCKS5 与 HTTP CONNECT（同时兼容 Mixed 端口，单次往返 <5ms）
        let allow_global_200 = candidate_allows_global_http_fallback(&candidate);
        let (s5, http) = tokio::join!(
            probe_socks5(addr, sentinel.as_ref()),
            probe_http_connect(addr, sentinel.as_ref(), allow_global_200)
        );

        let mut supported = Vec::new();
        let mut s5_auth: Option<bool> = None;
        let mut http_auth: Option<bool> = None;

        if let ProtocolProbeHit::Confirmed { auth_required } = s5 {
            supported.push("SOCKS5".to_string());
            s5_auth = Some(auth_required);
        }
        if let ProtocolProbeHit::Confirmed { auth_required } = http {
            supported.push("HTTP".to_string());
            http_auth = Some(auth_required);
        }

        let mut s4_auth: Option<bool> = None;
        if supported.is_empty()
            && let ProtocolProbeHit::Confirmed { auth_required } =
                probe_socks4(addr, sentinel.as_ref()).await
        {
            supported.push("SOCKS4".to_string());
            s4_auth = Some(auth_required);
        }
        drop(sentinel_guard);

        if supported.is_empty() {
            continue;
        }

        let is_mixed = s5_auth.is_some() && http_auth.is_some();
        // 主协议推荐：Mixed 优先 SOCKS5；若仅其中一个免认证则优先免认证协议
        let (protocol, auth_required) = match (s5_auth, http_auth, s4_auth) {
            (Some(false), _, _) => ("SOCKS5".to_string(), false),
            (Some(true), Some(false), _) => ("HTTP".to_string(), false),
            (Some(true), _, _) => ("SOCKS5".to_string(), true),
            (None, Some(auth), _) => ("HTTP".to_string(), auth),
            (None, None, Some(auth)) => ("SOCKS4".to_string(), auth),
            (None, None, None) => continue,
        };

        let server_addr = format_server_addr(addr);
        let suggested_name = build_suggested_name(
            candidate.app_hint.as_deref(),
            &protocol,
            is_mixed,
            candidate.port,
        );
        let (existing_node_id, existing_node_name) =
            match find_existing_node(existing_nodes, &server_addr, candidate.port) {
                Some((id, name)) => (Some(id), Some(name)),
                None => (None, None),
            };

        return Some(DiscoveredProxy {
            server_addr,
            port: candidate.port,
            protocol,
            supported_protocols: supported,
            is_mixed,
            auth_required,
            suggested_name,
            app_hint: candidate.app_hint,
            process_name: candidate.process_name,
            pid: candidate.pid,
            source: candidate.source.as_str().to_string(),
            latency_ms: started.elapsed().as_millis().max(1) as u64,
            existing_node_id,
            existing_node_name,
        });
    }
    None
}

pub(crate) async fn discover_local_proxies_with_candidates(
    candidates: Vec<ScanCandidate>,
    proxy_nodes: &RwLock<HashMap<u32, ProxyNodeEntry>>,
    warning: Option<String>,
) -> DiscoverProxiesResponse {
    let started = Instant::now();
    let scanned_candidates = candidates.len();
    if candidates.is_empty() {
        return DiscoverProxiesResponse {
            proxies: Vec::new(),
            scanned_candidates: 0,
            elapsed_ms: started.elapsed().as_millis() as u64,
            warning,
        };
    }

    let existing_nodes: Vec<(u32, String, String)> = {
        let guard = proxy_nodes.read().unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<(u32, String, String)> = guard
            .values()
            .map(|n| (n.id, n.name.clone(), n.server_addr.clone()))
            .collect();
        list.sort_by_key(|(id, _, _)| *id);
        list
    };
    let existing_arc = std::sync::Arc::new(existing_nodes);

    let concurrency = Arc::new(Semaphore::new(MAX_PROBE_PARALLELISM));
    let mut set = tokio::task::JoinSet::new();
    for cand in candidates {
        let sem = Arc::clone(&concurrency);
        let existing_ref = Arc::clone(&existing_arc);
        set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return None;
            };
            probe_single_candidate(cand, &existing_ref).await
        });
    }

    let deadline = tokio::time::Instant::now() + TOTAL_SCAN_TIMEOUT;
    let mut proxies = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            set.abort_all();
            break;
        }
        match tokio::time::timeout(remaining, set.join_next()).await {
            Ok(Some(Ok(Some(found)))) => proxies.push(found),
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
                set.abort_all();
                break;
            }
        }
    }

    proxies.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "both" => 0u8,
            "proxy_process" => 1u8,
            _ => 2u8,
        };
        (rank(&a.source), a.port, a.server_addr.as_str()).cmp(&(
            rank(&b.source),
            b.port,
            b.server_addr.as_str(),
        ))
    });
    // 防止 SO_REUSEADDR 等罕见场景下同一 `server_addr` 重复出现（排序后保留优先级最高者）
    let mut seen_addrs = HashSet::new();
    proxies.retain(|p| seen_addrs.insert(p.server_addr.clone()));

    DiscoverProxiesResponse {
        proxies,
        scanned_candidates,
        elapsed_ms: started.elapsed().as_millis() as u64,
        warning,
    }
}

/// 扫描本机常见代理端口及已知代理客户端进程监听的自定义端口，执行零外网协议握手探测并返回推荐列表。
pub async fn discover_local_proxies(
    proxy_nodes: &RwLock<HashMap<u32, ProxyNodeEntry>>,
    self_ports: &[u16],
    scan_semaphore: Option<&Semaphore>,
    locale: Locale,
) -> Result<DiscoverProxiesResponse, ControlError> {
    let _permit = if let Some(sem) = scan_semaphore {
        match sem.try_acquire() {
            Ok(p) => Some(p),
            Err(_) => {
                return Err(ControlError::service_unavailable(
                    "ERR_OVERLOADED",
                    "error.scan_overloaded",
                ));
            }
        }
    } else {
        None
    };

    let self_ports_set: HashSet<u16> = self_ports.iter().copied().collect();
    let self_pid = std::process::id();

    let (candidates, warning) =
        tokio::task::spawn_blocking(move || match list_local_tcp_listeners() {
            Some(listeners) => (
                collect_candidates_from_listeners(&listeners, &self_ports_set, self_pid),
                None,
            ),
            None => (
                collect_fallback_candidates(&self_ports_set),
                Some(t(locale, "warning.discover_tcp_table_fallback").to_string()),
            ),
        })
        .await
        .map_err(|e| {
            ControlError::internal_with_detail(
                "ERR_SCAN_FAILED",
                "error.scan_failed",
                e.to_string(),
            )
        })?;

    Ok(discover_local_proxies_with_candidates(candidates, proxy_nodes, warning).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::chain::ProxyNode;
    use crate::outbound::socks5::Socks5Client;

    async fn relay_mock_socks5_connect(s: &mut TcpStream) {
        let mut req_head = [0u8; 4];
        if s.read_exact(&mut req_head).await.is_err()
            || req_head[0] != 0x05
            || req_head[1] != 0x01
            || req_head[3] != 0x01
        {
            let _ = s
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return;
        }
        let mut dst = [0u8; 6];
        if s.read_exact(&mut dst).await.is_err() {
            return;
        }
        let ip = Ipv4Addr::new(dst[0], dst[1], dst[2], dst[3]);
        let port = u16::from_be_bytes([dst[4], dst[5]]);
        match TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)).await {
            Ok(mut up) => {
                if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_ok()
                {
                    let _ = tokio::io::copy_bidirectional(s, &mut up).await;
                }
            }
            Err(_) => {
                let _ = s
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
            }
        }
    }

    async fn spawn_mock_socks5(auth_method: u8) -> (SocketAddr, tokio::task::AbortHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut hdr = [0u8; 2];
                    if s.read_exact(&mut hdr).await.is_ok() && hdr[0] == 0x05 {
                        let mut methods = vec![0u8; hdr[1] as usize];
                        if s.read_exact(&mut methods).await.is_ok()
                            && s.write_all(&[0x05, auth_method]).await.is_ok()
                            && auth_method == 0x00
                        {
                            relay_mock_socks5_connect(&mut s).await;
                        }
                    }
                });
            }
        });
        (addr, h.abort_handle())
    }

    async fn spawn_mock_http_connect(mode: &'static str) -> (SocketAddr, tokio::task::AbortHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = s.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    match mode {
                        "tunnel" => {
                            if let Some(target) = req
                                .lines()
                                .next()
                                .and_then(|l| l.strip_prefix("CONNECT "))
                                .and_then(|r| r.split_whitespace().next())
                                && let Ok(mut up) = TcpStream::connect(target).await
                            {
                                let _ = s
                                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                    .await;
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                            }
                        }
                        "407" => {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Proxy\"\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                        }
                        "global_200_no_dial" => {
                            // 模拟 Clash/Mihomo Global 模式：先返回 200 Connection Established，
                            // 保持隧道静默打开（远端拨号无法触达本机回环哨兵）直至客户端超时关闭。
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let mut drain = [0u8; 64];
                            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                                while s.read(&mut drain).await.is_ok_and(|n| n > 0) {}
                            })
                            .await;
                        }
                        "global_200_low_latency_eof" => {
                            // 模拟低延迟真实 Clash/Mihomo Global 远端节点（RTT ~130ms，留足调度抖动裕量）：
                            // 先返回 200 Connection Established，远端拒连回环后约 130ms 发送 FIN 关闭隧道。
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let mut drain = [0u8; 16];
                            let _ =
                                tokio::time::timeout(Duration::from_millis(40), s.read(&mut drain))
                                    .await;
                            tokio::time::sleep(Duration::from_millis(130)).await;
                            let _ = s.shutdown().await;
                        }
                        "eager_200_early_close" => {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = s.shutdown().await;
                        }
                        "delayed_200_early_close" => {
                            // 模拟恶意/伪服务在收到 CONNECT 后先拖延 80ms（超过 50ms 窗口）再回 200 并立即 FIN，
                            // 验证 `head_received_at`/`challenge_sent_at` 锚点可可靠拦截。
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                .await;
                            let _ = s.shutdown().await;
                        }
                        "eager_200_unmatched_body" => {
                            let _ = s
                                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nNOT_ACK!")
                                .await;
                            let mut drain = [0u8; 64];
                            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                                while s.read(&mut drain).await.is_ok_and(|n| n > 0) {}
                            })
                            .await;
                        }
                        "web_200_html" => {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nOK",
                                )
                                .await;
                        }
                        "web_405" => {
                            let _ = s
                                .write_all(
                                    b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n",
                                )
                                .await;
                        }
                        _ => {}
                    }
                });
            }
        });
        (addr, h.abort_handle())
    }

    async fn spawn_mock_mixed() -> (SocketAddr, tokio::task::AbortHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    if s.read_exact(&mut first).await.is_err() {
                        return;
                    }
                    if first[0] == 0x05 {
                        let mut n_m = [0u8; 1];
                        if s.read_exact(&mut n_m).await.is_ok() {
                            let mut methods = vec![0u8; n_m[0] as usize];
                            if s.read_exact(&mut methods).await.is_ok()
                                && s.write_all(&[0x05, 0x00]).await.is_ok()
                            {
                                relay_mock_socks5_connect(&mut s).await;
                            }
                        }
                    } else if first[0] == b'C' {
                        let mut rest = [0u8; 1024];
                        if let Ok(n) = s.read(&mut rest).await {
                            let full = format!("C{}", String::from_utf8_lossy(&rest[..n]));
                            if let Some(target) = full
                                .lines()
                                .next()
                                .and_then(|l| l.strip_prefix("CONNECT "))
                                .and_then(|r| r.split_whitespace().next())
                                && let Ok(mut up) = TcpStream::connect(target).await
                            {
                                let _ = s
                                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                                    .await;
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                            }
                        }
                    }
                });
            }
        });
        (addr, h.abort_handle())
    }

    async fn spawn_mock_socks4() -> (SocketAddr, tokio::task::AbortHandle) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let h = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut req = [0u8; 9];
                    if s.read_exact(&mut req).await.is_ok() && req[0] == 0x04 && req[1] == 0x01 {
                        let port = u16::from_be_bytes([req[2], req[3]]);
                        let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                        if let Ok(mut up) =
                            TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)).await
                        {
                            let _ = s.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await;
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                        }
                    }
                });
            }
        });
        (addr, h.abort_handle())
    }

    fn make_candidate(
        addr: SocketAddr,
        proc_name: Option<&str>,
        hint: Option<&str>,
        source: CandidateSource,
    ) -> ScanCandidate {
        ScanCandidate {
            port: addr.port(),
            probe_addrs: vec![addr],
            pid: Some(12345),
            process_name: proc_name.map(ToString::to_string),
            app_hint: hint.map(ToString::to_string),
            source,
            from_fallback: false,
        }
    }

    #[tokio::test]
    async fn test_discover_probes_all_protocols_and_rejects_web_servers() {
        let (s5_addr, g1) = spawn_mock_socks5(0x00).await;
        let (s5_auth_addr, g2) = spawn_mock_socks5(0x02).await;
        let (http_addr, g3) = spawn_mock_http_connect("tunnel").await;
        let (http_407_addr, g4) = spawn_mock_http_connect("407").await;
        let (http_global_addr, g5) = spawn_mock_http_connect("global_200_no_dial").await;
        let (mixed_addr, g6) = spawn_mock_mixed().await;
        let (s4_addr, g7) = spawn_mock_socks4().await;
        let (web_html_addr, g8) = spawn_mock_http_connect("web_200_html").await;
        let (web_405_addr, g9) = spawn_mock_http_connect("web_405").await;

        let mut existing = HashMap::new();
        existing.insert(
            7,
            ProxyNodeEntry {
                id: 7,
                name: "MyClash".to_string(),
                protocol: "SOCKS5".to_string(),
                server_addr: format!("localhost:{}", mixed_addr.port()),
                username: None,
                client: ProxyNode::Socks5(Socks5Client::new(format!(
                    "localhost:{}",
                    mixed_addr.port()
                ))),
            },
        );
        let nodes = RwLock::new(existing);

        let candidates = vec![
            make_candidate(
                s5_addr,
                Some("v2ray.exe"),
                Some("V2Ray"),
                CandidateSource::CommonPort,
            ),
            make_candidate(s5_auth_addr, None, None, CandidateSource::CommonPort),
            make_candidate(
                http_addr,
                Some("privoxy.exe"),
                Some("Privoxy"),
                CandidateSource::ProxyProcess,
            ),
            make_candidate(http_407_addr, None, None, CandidateSource::CommonPort),
            make_candidate(
                http_global_addr,
                Some("mihomo.exe"),
                Some("Mihomo"),
                CandidateSource::Both,
            ),
            make_candidate(
                mixed_addr,
                Some("verge-mihomo.exe"),
                Some("Clash Verge"),
                CandidateSource::Both,
            ),
            make_candidate(s4_addr, None, None, CandidateSource::CommonPort),
            make_candidate(web_html_addr, None, None, CandidateSource::CommonPort),
            make_candidate(web_405_addr, None, None, CandidateSource::CommonPort),
        ];

        let res = discover_local_proxies_with_candidates(candidates, &nodes, None).await;
        assert_eq!(res.scanned_candidates, 9);
        assert_eq!(
            res.proxies.len(),
            7,
            "web servers must be rejected: {:?}",
            res.proxies
        );

        let by_port: HashMap<u16, &DiscoveredProxy> =
            res.proxies.iter().map(|p| (p.port, p)).collect();

        let p_s5 = by_port[&s5_addr.port()];
        assert_eq!(p_s5.protocol, "SOCKS5");
        assert!(!p_s5.auth_required);
        assert!(!p_s5.is_mixed);

        let p_s5_auth = by_port[&s5_auth_addr.port()];
        assert_eq!(p_s5_auth.protocol, "SOCKS5");
        assert!(p_s5_auth.auth_required);

        let p_http = by_port[&http_addr.port()];
        assert_eq!(p_http.protocol, "HTTP");
        assert!(!p_http.auth_required);
        assert_eq!(p_http.source, "proxy_process");

        let p_http_407 = by_port[&http_407_addr.port()];
        assert_eq!(p_http_407.protocol, "HTTP");
        assert!(p_http_407.auth_required);

        let p_http_global = by_port[&http_global_addr.port()];
        assert_eq!(p_http_global.protocol, "HTTP");
        assert!(!p_http_global.auth_required);

        let p_mixed = by_port[&mixed_addr.port()];
        assert_eq!(p_mixed.protocol, "SOCKS5");
        assert!(p_mixed.is_mixed);
        assert_eq!(p_mixed.supported_protocols, vec!["SOCKS5", "HTTP"]);
        assert_eq!(p_mixed.existing_node_id, Some(7));
        assert_eq!(p_mixed.existing_node_name.as_deref(), Some("MyClash"));
        assert_eq!(
            p_mixed.suggested_name,
            format!("Clash Verge ({})", mixed_addr.port())
        );

        let p_s4 = by_port[&s4_addr.port()];
        assert_eq!(p_s4.protocol, "SOCKS4");
        assert!(!p_s4.auth_required);

        assert!(!by_port.contains_key(&web_html_addr.port()));
        assert!(!by_port.contains_key(&web_405_addr.port()));

        for g in [g1, g2, g3, g4, g5, g6, g7, g8, g9] {
            g.abort();
        }
    }

    #[tokio::test]
    async fn test_discover_self_port_self_pid_and_semaphore_guards() {
        let self_ports: HashSet<u16> = [40080, 1080, 7890].into_iter().collect();
        let self_pid = std::process::id();
        let listeners = vec![
            LocalTcpListener {
                local_addr: "127.0.0.1:7890".parse().unwrap(),
                pid: 999999, // excluded by self_ports
            },
            LocalTcpListener {
                local_addr: "127.0.0.1:7897".parse().unwrap(),
                pid: self_pid, // excluded by self_pid
            },
            LocalTcpListener {
                local_addr: "192.168.1.10:10808".parse().unwrap(),
                pid: 999999, // non-loopback LAN-only binding skipped
            },
            LocalTcpListener {
                local_addr: "0.0.0.0:10808".parse().unwrap(),
                pid: 999999, // wildcard included as 127.0.0.1:10808
            },
            LocalTcpListener {
                local_addr: "[::]:10808".parse().unwrap(),
                pid: 999999, // deduplicated onto port 10808
            },
        ];
        let cands = collect_candidates_from_listeners(&listeners, &self_ports, self_pid);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].port, 10808);
        assert_eq!(
            cands[0].probe_addrs[0],
            "127.0.0.1:10808".parse::<SocketAddr>().unwrap()
        );

        assert_eq!(
            match_known_proxy_process("verge-mihomo.exe"),
            Some("Clash Verge")
        );
        assert_eq!(match_known_proxy_process("SING-BOX.EXE"), Some("sing-box"));
        assert_eq!(match_known_proxy_process("chrome.exe"), None);

        assert_eq!(extract_loopback_port("127.0.0.1:7890"), Some(7890));
        assert_eq!(extract_loopback_port("localhost.:7897"), Some(7897));
        assert_eq!(extract_loopback_port("[::1]:10808"), Some(10808));
        assert_eq!(extract_loopback_port("[::ffff:127.0.0.1]:2080"), Some(2080));
        assert_eq!(extract_loopback_port("10.0.0.5:7890"), None);

        // 协议族隔离的在库回环匹配：127.0.0.1 与 [::1] 同端口互不穿透，而 localhost 兼容两者
        let v4_only_nodes = vec![(11u32, "V4Clash".to_string(), "127.0.0.1:7890".to_string())];
        assert_eq!(
            find_existing_node(&v4_only_nodes, "127.0.0.1:7890", 7890),
            Some((11, "V4Clash".to_string()))
        );
        assert_eq!(
            find_existing_node(&v4_only_nodes, "[::1]:7890", 7890),
            None,
            "configured 127.0.0.1:7890 must not collide with independent [::1]:7890 listener"
        );
        let v6_only_nodes = vec![(12u32, "V6Mihomo".to_string(), "[::1]:7890".to_string())];
        assert_eq!(
            find_existing_node(&v6_only_nodes, "[::1]:7890", 7890),
            Some((12, "V6Mihomo".to_string()))
        );
        assert_eq!(
            find_existing_node(&v6_only_nodes, "127.0.0.1:7890", 7890),
            None,
            "configured [::1]:7890 must not collide with independent 127.0.0.1:7890 listener"
        );
        let localhost_nodes = vec![(13u32, "AnyLocal".to_string(), "localhost:7890".to_string())];
        assert_eq!(
            find_existing_node(&localhost_nodes, "127.0.0.1:7890", 7890),
            Some((13, "AnyLocal".to_string()))
        );
        assert_eq!(
            find_existing_node(&localhost_nodes, "[::1]:7890", 7890),
            Some((13, "AnyLocal".to_string()))
        );

        // 并发扫描信号量耗尽时必须立刻返回 503 ERR_OVERLOADED
        let sem = Semaphore::new(1);
        let _held = sem.acquire().await.unwrap();
        let nodes = RwLock::new(HashMap::new());
        let err = discover_local_proxies(&nodes, &[40080], Some(&sem), Locale::En)
            .await
            .unwrap_err();
        assert_eq!(err.code, "ERR_OVERLOADED");
        assert_eq!(
            err.kind,
            crate::control::ControlErrorKind::ServiceUnavailable
        );
    }

    #[tokio::test]
    async fn test_p1_sentinel_port_blocked_by_dispatcher_prevents_loopback_false_positive_and_amplification()
     {
        use crate::dns::FakeIpPool;
        use crate::interceptor::dispatcher::{DispatcherConfig, StreamDispatcher};
        use crate::monitor::ConnectionManager;
        use crate::outbound::http::HttpConnectClient;
        use crate::router::{Action, RuleEngine};
        use std::sync::Arc;
        use tokio::sync::watch;

        // 1. Verify SentinelPortRegistry lifecycle in an isolated local instance (never mutating global state
        //    with future timestamps across parallel tests): pure query, active-only loop_blocked marking,
        //    5s tombstone retention/expiry, and parked listener blocking OS port reuse.
        {
            let local_reg = SentinelPortRegistry::new();
            let t0 = Instant::now();
            let parked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p_port = parked.local_addr().unwrap().port();
            let (id, lb) = local_reg.register(p_port, Some(parked), t0);

            // Pure contains_port_at must NOT mutate loop_blocked (e.g., public IP sharing same port)
            assert!(local_reg.contains_port_at(p_port, t0));
            assert!(
                !lb.load(Ordering::Acquire),
                "pure sentinel port query must not poison loop_blocked"
            );

            // Confirmed loopback interception sets loop_blocked on active entry
            assert!(local_reg.mark_loop_blocked_at(p_port, t0));
            assert!(lb.load(Ordering::Acquire));

            // Retire: tombstone stays guarded, parked listener prevents OS port reuse, and retired entry ignores marking
            lb.store(false, Ordering::Release);
            local_reg.retire(id, t0);
            assert!(
                std::net::TcpListener::bind(("127.0.0.1", p_port)).is_err(),
                "parked tombstone listener must prevent OS from reassigning sentinel port during TTL"
            );
            assert!(local_reg.contains_port_at(p_port, t0 + Duration::from_secs(1)));
            assert!(
                !local_reg.mark_loop_blocked_at(p_port, t0 + Duration::from_secs(1)),
                "retired tombstone entry must not mark loop_blocked"
            );
            assert!(!lb.load(Ordering::Acquire));

            // After SENTINEL_TOMBSTONE_TTL expires, tombstone & parked socket are pruned cleanly and port can be rebound
            assert!(!local_reg.contains_port_at(
                p_port,
                t0 + SENTINEL_TOMBSTONE_TTL + Duration::from_millis(10)
            ));
            assert!(
                std::net::TcpListener::bind(("127.0.0.1", p_port)).is_ok(),
                "ephemeral port must be released once tombstone expires"
            );
        }

        // 1a. Public IP or external domain colliding with an active sentinel port must NOT trigger SelfLoop or poison loop_blocked
        {
            use crate::interceptor::dispatcher::check_is_self_target_for_test;
            use crate::outbound::direct::check_direct_ips_violation;

            let sentinel = LoopbackProbeSentinel::start().await.unwrap();
            let sentinel_port = sentinel.port;
            let sentinel_info = sentinel.probe_info();
            let disp_server: SocketAddr = "127.0.0.1:40001".parse().unwrap();
            assert!(is_active_probe_sentinel_port(sentinel_port));
            assert!(!sentinel_info.loop_blocked.load(Ordering::Acquire));

            // Dispatcher is_self_target with public IP / remote domain sharing sentinel port
            assert!(!check_is_self_target_for_test(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                    sentinel_port
                )),
                &disp_server,
                &[40001]
            ));
            assert!(!check_is_self_target_for_test(
                &TargetAddr::Domain("example.com".to_string(), sentinel_port),
                &disp_server,
                &[40001]
            ));
            assert!(
                !sentinel_info.loop_blocked.load(Ordering::Acquire),
                "public IP/domain in is_self_target sharing sentinel port must not set loop_blocked"
            );

            // Direct outbound violation check with public IP sharing sentinel port
            assert_eq!(
                check_direct_ips_violation(
                    &["1.1.1.1".parse().unwrap()],
                    sentinel_port,
                    &[40001],
                    None
                ),
                None
            );
            assert!(
                !sentinel_info.loop_blocked.load(Ordering::Acquire),
                "public IP sharing sentinel port must not set loop_blocked"
            );

            // Confirmed loopback in dispatcher is_self_target DOES set loop_blocked
            assert!(check_is_self_target_for_test(
                &TargetAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    sentinel_port
                )),
                &disp_server,
                &[40001]
            ));
            assert!(
                sentinel_info.loop_blocked.load(Ordering::Acquire),
                "loopback IP hitting sentinel port in is_self_target must set loop_blocked"
            );

            // Reset & verify direct outbound loopback also sets loop_blocked
            sentinel_info.loop_blocked.store(false, Ordering::Release);
            assert!(
                check_direct_ips_violation(
                    &["127.0.0.1".parse().unwrap()],
                    sentinel_port,
                    &[40001],
                    None
                )
                .is_some()
            );
            assert!(
                sentinel_info.loop_blocked.load(Ordering::Acquire),
                "loopback IP hitting sentinel port in direct outbound must set loop_blocked"
            );
            drop(sentinel);
            // Parked socket keeps port occupied immediately after drop during 5s tombstone,
            // AND retired accept loop immediately closes late direct connections WITHOUT consuming
            // SENTINEL_MAX_ACCEPTS quota (verified past 128 accepts, no backlog hang / no echo!)
            assert!(is_active_probe_sentinel_port(sentinel_port));
            assert!(std::net::TcpListener::bind(("127.0.0.1", sentinel_port)).is_err());
            for idx in 0..=(SENTINEL_MAX_ACCEPTS + 4) {
                let mut late_client = TcpStream::connect(("127.0.0.1", sentinel_port))
                    .await
                    .unwrap();
                if idx == 0 || idx == SENTINEL_MAX_ACCEPTS + 4 {
                    let _ = late_client.write_all(&sentinel_info.challenge).await;
                    let mut late_buf = [0u8; 16];
                    let late_read = tokio::time::timeout(
                        Duration::from_millis(250),
                        late_client.read(&mut late_buf),
                    )
                    .await
                    .expect("retired sentinel must close late direct connections immediately even past 128 accepts");
                    assert!(
                        matches!(late_read, Ok(0) | Err(_)),
                        "retired sentinel must close without echoing any bytes, got: {late_read:?}"
                    );
                }
            }

            // Process matching: UTF-8 safety, Clash Meta/CFW/Hysteria2, false-positive guard, and split fallback allowlist
            assert_eq!(match_known_proxy_process("代理.py"), None);
            assert_eq!(match_known_proxy_process("代理.EXE"), None);
            assert_eq!(match_known_proxy_process("中.e"), None);
            assert_eq!(match_known_proxy_process("测试进程"), None);
            assert_eq!(
                match_known_proxy_process("mihomo_amd64.exe"),
                Some("Mihomo")
            );
            assert_eq!(match_known_proxy_process("xray.v1.8.Exe"), Some("Xray"));
            assert_eq!(
                match_known_proxy_process("Clash for Windows.exe"),
                Some("Clash for Windows")
            );
            assert_eq!(
                match_known_proxy_process("clash.meta.exe"),
                Some("Clash Meta")
            );
            assert_eq!(match_known_proxy_process("hysteria2.exe"), Some("Hysteria"));
            assert_eq!(match_known_proxy_process("squid.exe"), Some("Squid"));
            assert_eq!(match_known_proxy_process("tinyproxy"), Some("Tinyproxy"));
            assert_eq!(match_known_proxy_process("polipo.exe"), Some("Polipo"));
            assert_eq!(match_known_proxy_process("surge.exe"), Some("Surge"));
            assert_eq!(match_known_proxy_process("surge-xt.exe"), None);
            assert_eq!(match_known_proxy_process("tor_helper.exe"), None);
            assert_eq!(match_known_proxy_process("ssh-agent.exe"), None);
            assert_eq!(match_known_proxy_process("sparkle_updater.exe"), None);
            assert!(is_trusted_global_http_fallback_process("mihomo_amd64.exe"));
            assert!(is_trusted_global_http_fallback_process(
                "Clash for Windows.exe"
            ));
            assert!(!is_trusted_global_http_fallback_process("surge.exe"));
            assert!(!is_trusted_global_http_fallback_process("tor.exe"));
            assert!(!is_trusted_global_http_fallback_process("ssh.exe"));
            assert!(!is_trusted_global_http_fallback_process("sparkle.exe"));

            // Kernel/system listeners (pid 0 and pid 4) collected via listener table map pid -> None,
            // yet `from_fallback` stays `false`, so they must NOT unlock unverified HTTP 200 fallback.
            let sys_cands = collect_candidates_from_listeners_with_resolver(
                &[
                    LocalTcpListener {
                        local_addr: "127.0.0.1:7890".parse().unwrap(),
                        pid: 0,
                    },
                    LocalTcpListener {
                        local_addr: "127.0.0.1:7897".parse().unwrap(),
                        pid: 4,
                    },
                    LocalTcpListener {
                        local_addr: "127.0.0.1:10808".parse().unwrap(),
                        pid: 9999,
                    },
                ],
                &HashSet::new(),
                999_999,
                |_| None,
            );
            assert_eq!(sys_cands.len(), 3);
            for cand in &sys_cands {
                assert!(!cand.from_fallback);
                assert!(
                    !candidate_allows_global_http_fallback(cand),
                    "listener-table candidate with unresolved process (port={}, pid={:?}) must NOT unlock HTTP 200 fallback",
                    cand.port,
                    cand.pid
                );
            }

            // Only `collect_fallback_candidates` marks `from_fallback = true` and permits fallback on hinted ports.
            let fb_cands = collect_fallback_candidates(&HashSet::new());
            let fb_7890 = fb_cands
                .iter()
                .find(|c| c.port == 7890)
                .expect("fallback should contain 7890");
            assert!(fb_7890.from_fallback);
            assert!(candidate_allows_global_http_fallback(fb_7890));
        }

        // 1a-reaper. Dedicated OS-thread Condvar reaper automatically expires & frees parked sockets
        //            completely independent of Tokio runtime lifetime.
        {
            let fast_reg = Arc::new(SentinelPortRegistry::with_ttl(Duration::from_millis(80)));
            let stop = Arc::new(AtomicBool::new(false));
            let reg_bg = Arc::clone(&fast_reg);
            let stop_bg = Arc::clone(&stop);
            let reaper = std::thread::spawn(move || while reg_bg.reap_step(Some(&stop_bg)) {});

            let parked = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let p_port = parked.local_addr().unwrap().port();
            let (id, _) = fast_reg.register(p_port, Some(parked), Instant::now());
            fast_reg.retire(id, Instant::now());
            assert!(std::net::TcpListener::bind(("127.0.0.1", p_port)).is_err());

            // Wait up to 600ms for OS reaper thread to wake on Condvar and release the parked socket
            let mut freed = false;
            for _ in 0..30 {
                std::thread::sleep(Duration::from_millis(20));
                if std::net::TcpListener::bind(("127.0.0.1", p_port)).is_ok() {
                    freed = true;
                    break;
                }
            }
            assert!(
                freed,
                "OS-thread Condvar reaper must automatically release parked tombstone socket after TTL"
            );

            stop.store(true, Ordering::Release);
            fast_reg.condvar.notify_all();
            reaper.join().unwrap();
        }

        // 1b. Cross-candidate sentinel isolation + eager-200 hold-open loop rejection:
        //     Scan BOTH an eager-200 HTTP proxy that loops into FlowX (and holds the client socket open past 450ms)
        //     AND a healthy Clash/Mihomo Global HTTP proxy in the SAME batch.
        //     The looping proxy MUST be rejected by its own isolated sentinel, while the healthy Global proxy
        //     MUST still be confirmed (no cross-candidate `loop_blocked` poisoning).
        {
            let disp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let disp_addr = disp_listener.local_addr().unwrap();
            let eager_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let eager_addr = eager_listener.local_addr().unwrap();
            let eager_task = tokio::spawn(async move {
                while let Ok((mut client, _)) = eager_listener.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let Ok(n) = client.read(&mut buf).await else {
                            return;
                        };
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if !req.starts_with("CONNECT ") {
                            return;
                        }
                        // Eagerly send 200 Connection Established BEFORE dialing FlowX upstream,
                        // AND keep client socket open past SENTINEL_CONN_TIMEOUT so rejection MUST rely
                        // on its own isolated `loop_blocked` flag rather than early EOF!
                        let _ = client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        if let Ok(mut up) = TcpStream::connect(disp_addr).await {
                            let _ = up.write_all(&buf[..n]).await;
                            let mut discard = [0u8; 256];
                            let _ = up.read(&mut discard).await;
                        }
                        let mut hold = [0u8; 64];
                        let _ = tokio::time::timeout(Duration::from_millis(700), async {
                            while client.read(&mut hold).await.is_ok_and(|k| k > 0) {}
                        })
                        .await;
                    });
                }
            });

            let (global_addr, global_guard) = spawn_mock_http_connect("global_200_no_dial").await;
            let (early_close_addr, early_close_guard) =
                spawn_mock_http_connect("eager_200_early_close").await;
            let (unmatched_body_addr, unmatched_body_guard) =
                spawn_mock_http_connect("eager_200_unmatched_body").await;

            let nodes = Arc::new(RwLock::new(HashMap::new()));
            let cfg = DispatcherConfig {
                bind_addr: disp_addr,
                tracker: Arc::new(ProcessTracker::new()),
                fake_ip_pool: Arc::new(FakeIpPool::new_default()),
                upstream_dns: "223.5.5.5:53".parse().unwrap(),
                rule_engine: Arc::new(RuleEngine::new(Vec::new(), Action::Direct)),
                monitor: Arc::new(ConnectionManager::new()),
                proxy_nodes: Arc::clone(&nodes),
                proxy_chains: Arc::new(HashMap::new()),
                self_ports: vec![disp_addr.port()],
                in_flight: None,
            };
            let (sd_tx, sd_rx) = watch::channel(false);
            let dispatcher = StreamDispatcher::new(cfg);
            let disp_task = tokio::spawn(async move {
                let _ = dispatcher.run(disp_listener, sd_rx).await;
            });

            let cands = vec![
                ScanCandidate {
                    port: eager_addr.port(),
                    probe_addrs: vec![eager_addr],
                    pid: Some(4343),
                    process_name: Some("eager-loop.exe".to_string()),
                    app_hint: None,
                    source: CandidateSource::CommonPort,
                    from_fallback: false,
                },
                ScanCandidate {
                    port: global_addr.port(),
                    probe_addrs: vec![global_addr],
                    pid: Some(4344),
                    process_name: Some("mihomo.exe".to_string()),
                    app_hint: Some("Clash / Mihomo".to_string()),
                    source: CandidateSource::Both,
                    from_fallback: false,
                },
                ScanCandidate {
                    port: early_close_addr.port(),
                    probe_addrs: vec![early_close_addr],
                    pid: Some(4345),
                    process_name: Some("eager-early-eof.exe".to_string()),
                    app_hint: None,
                    source: CandidateSource::CommonPort,
                    from_fallback: false,
                },
                ScanCandidate {
                    port: unmatched_body_addr.port(),
                    probe_addrs: vec![unmatched_body_addr],
                    pid: Some(4346),
                    process_name: Some("eager-garbage.exe".to_string()),
                    app_hint: None,
                    source: CandidateSource::CommonPort,
                    from_fallback: false,
                },
            ];
            let resp = discover_local_proxies_with_candidates(cands, &nodes, None).await;
            assert_eq!(
                resp.proxies.len(),
                1,
                "only healthy Clash Global proxy should survive; looping/early-EOF/garbage 200 servers must be rejected without cross-candidate poisoning: {:?}",
                resp.proxies
            );
            assert_eq!(resp.proxies[0].port, global_addr.port());
            assert_eq!(resp.proxies[0].protocol, "HTTP");
            assert!(!resp.proxies[0].auth_required);

            let _ = sd_tx.send(true);
            eager_task.abort();
            global_guard.abort();
            early_close_guard.abort();
            unmatched_body_guard.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), disp_task).await;
        }

        // 2. End-to-end test: a local HTTP proxy whose upstream forwards CONNECT to FlowX StreamDispatcher
        //    must be rejected in BOTH Direct mode (no false positive) and Proxy-to-self mode (no loop amplification).
        for proxy_loop_mode in [false, true] {
            let disp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let disp_addr = disp_listener.local_addr().unwrap();

            // Spawn upstream-looping mock mixed forwarder that chains ALL protocols (HTTP CONNECT, SOCKS5, SOCKS4)
            // straight into FlowX inbound `disp_addr`
            let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_addr = proxy_listener.local_addr().unwrap();
            let proxy_hits = Arc::new(AtomicUsize::new(0));
            let proxy_hits_srv = Arc::clone(&proxy_hits);
            let proxy_task = tokio::spawn(async move {
                loop {
                    let Ok((mut client, _)) = proxy_listener.accept().await else {
                        break;
                    };
                    let hits = Arc::clone(&proxy_hits_srv);
                    tokio::spawn(async move {
                        hits.fetch_add(1, Ordering::Relaxed);
                        let Ok(mut upstream) = TcpStream::connect(disp_addr).await else {
                            return;
                        };
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                    });
                }
            });

            let nodes = Arc::new(RwLock::new(HashMap::new()));
            let default_action = if proxy_loop_mode {
                nodes.write().unwrap().insert(
                    1,
                    ProxyNodeEntry {
                        id: 1,
                        name: "LoopProxy".to_string(),
                        protocol: "HTTP".to_string(),
                        server_addr: proxy_addr.to_string(),
                        username: None,
                        client: ProxyNode::Http(HttpConnectClient::new(proxy_addr.to_string())),
                    },
                );
                Action::Proxy(1)
            } else {
                Action::Direct
            };

            let cfg = DispatcherConfig {
                bind_addr: disp_addr,
                tracker: Arc::new(ProcessTracker::new()),
                fake_ip_pool: Arc::new(FakeIpPool::new_default()),
                upstream_dns: "223.5.5.5:53".parse().unwrap(),
                rule_engine: Arc::new(RuleEngine::new(Vec::new(), default_action)),
                monitor: Arc::new(ConnectionManager::new()),
                proxy_nodes: Arc::clone(&nodes),
                proxy_chains: Arc::new(HashMap::new()),
                self_ports: vec![disp_addr.port()],
                in_flight: None,
            };
            let (sd_tx, sd_rx) = watch::channel(false);
            let dispatcher = StreamDispatcher::new(cfg);
            let disp_task = tokio::spawn(async move {
                let _ = dispatcher.run(disp_listener, sd_rx).await;
            });

            let cands = vec![ScanCandidate {
                port: proxy_addr.port(),
                probe_addrs: vec![proxy_addr],
                pid: Some(4242),
                process_name: Some("loop-proxy.exe".to_string()),
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            }];

            let started = Instant::now();
            let resp = discover_local_proxies_with_candidates(cands, &nodes, None).await;
            let elapsed = started.elapsed();

            assert!(
                resp.proxies.is_empty(),
                "proxy chaining back into FlowX (proxy_loop_mode={proxy_loop_mode}) must NOT be detected as an independent proxy: {:?}",
                resp.proxies
            );
            assert!(
                proxy_hits.load(Ordering::Relaxed) <= 4,
                "sentinel self-loop guard must prevent amplification loops (proxy_loop_mode={proxy_loop_mode}), hits={}",
                proxy_hits.load(Ordering::Relaxed)
            );
            assert!(
                elapsed < Duration::from_secs(2),
                "blocked loop probe should fail fast without hitting total timeout: {:?}",
                elapsed
            );

            let _ = sd_tx.send(true);
            proxy_task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(1), disp_task).await;
        }
    }

    async fn spawn_mock_server<F, Fut>(handler: F) -> (SocketAddr, tokio::task::AbortHandle)
    where
        F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = std::sync::Arc::new(handler);
        let h = tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    break;
                };
                let cb = std::sync::Arc::clone(&handler);
                tokio::spawn(async move {
                    cb(s).await;
                });
            }
        });
        (addr, h.abort_handle())
    }

    #[tokio::test]
    async fn test_p2_via_rejection_socks_edge_cases_custom_port_and_ipv6_isolation() {
        // 1. Cross-process same-port isolation & ProxyProcess custom non-default port
        let listeners = vec![
            LocalTcpListener {
                local_addr: "127.0.0.1:7890".parse().unwrap(),
                pid: 1001, // ordinary process on IPv4 common port
            },
            LocalTcpListener {
                local_addr: "[::1]:7890".parse().unwrap(),
                pid: 2002, // mihomo.exe on IPv6 same port
            },
            LocalTcpListener {
                local_addr: "127.0.0.1:19876".parse().unwrap(),
                pid: 3003, // sing-box.exe on custom non-default port
            },
            LocalTcpListener {
                local_addr: "0.0.0.0:19876".parse().unwrap(),
                pid: 3003, // same PID deduplicates cleanly
            },
            LocalTcpListener {
                local_addr: "127.0.0.1:19999".parse().unwrap(),
                pid: 1001, // ordinary process on non-common port -> ignored
            },
        ];
        let cands = collect_candidates_from_listeners_with_resolver(
            &listeners,
            &HashSet::new(),
            std::process::id(),
            |pid| match pid {
                1001 => Some("envoy.exe".to_string()),
                2002 => Some("mihomo.exe".to_string()),
                3003 => Some("sing-box.exe".to_string()),
                _ => None,
            },
        );
        assert_eq!(cands.len(), 3, "expected 3 isolated candidates: {cands:?}");
        // Priority order: Both (mihomo:7890) -> ProxyProcess (sing-box:19876) -> CommonPort (envoy:7890)
        assert_eq!(cands[0].port, 7890);
        assert_eq!(cands[0].source, CandidateSource::Both);
        assert_eq!(cands[0].pid, Some(2002));
        assert_eq!(cands[0].process_name.as_deref(), Some("mihomo.exe"));
        assert_eq!(
            cands[0].probe_addrs,
            vec!["[::1]:7890".parse::<SocketAddr>().unwrap()]
        );

        assert_eq!(cands[1].port, 19876);
        assert_eq!(cands[1].source, CandidateSource::ProxyProcess);
        assert_eq!(cands[1].pid, Some(3003));
        assert_eq!(cands[1].process_name.as_deref(), Some("sing-box.exe"));
        assert_eq!(cands[1].app_hint.as_deref(), Some("sing-box"));
        assert_eq!(cands[1].probe_addrs.len(), 1);

        assert_eq!(cands[2].port, 7890);
        assert_eq!(cands[2].source, CandidateSource::CommonPort);
        assert_eq!(cands[2].pid, Some(1001));
        assert_eq!(cands[2].process_name.as_deref(), Some("envoy.exe"));
        assert_eq!(
            cands[2].probe_addrs,
            vec!["127.0.0.1:7890".parse::<SocketAddr>().unwrap()]
        );

        // 2. Reverse proxy returning 403/502/503 + `Via:` MUST be rejected
        let (addr_via_403, t_via_403) = spawn_mock_server(|mut s| async move {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 403 Forbidden\r\nVia: 1.1 envoy\r\nContent-Length: 0\r\n\r\n")
                .await;
        })
        .await;
        let (addr_via_502, t_via_502) = spawn_mock_server(|mut s| async move {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nVia: 1.1 caddy\r\n\r\n")
                .await;
        })
        .await;

        // 3. Genuine Squid forward proxy returning 403 + `X-Squid-Error:` IS accepted
        let (addr_squid_403, t_squid_403) = spawn_mock_server(|mut s| async move {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nX-Squid-Error: ERR_ACCESS_DENIED 0\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
        })
        .await;

        // 4. SOCKS5 returning 0xFF (no acceptable auth methods) MUST be rejected
        let (addr_s5_ff, t_s5_ff) = spawn_mock_server(|mut s| async move {
            let mut buf = [0u8; 16];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(&[0x05, 0xFF]).await;
        })
        .await;

        // 5. Fake SOCKS4 returning 0x00 0x5A without relaying sentinel challenge/ack MUST be rejected
        let (addr_s4_fake, t_s4_fake) = spawn_mock_server(|mut s| async move {
            let mut req = [0u8; 9];
            if s.read_exact(&mut req).await.is_ok() && req[0] == 0x04 {
                let _ = s
                    .write_all(&[0x00, 0x5A, req[2], req[3], 127, 0, 0, 1])
                    .await;
                let mut junk = [0u8; 8];
                let _ = s.read(&mut junk).await;
                let _ = s.write_all(b"NOT_ACK!").await;
            }
        })
        .await;

        // 5b. Handshake-only SOCKS5 stub (replies [0x05, 0x00] then refuses/closes CONNECT) MUST be rejected
        let (addr_s5_stub, t_s5_stub) = spawn_mock_server(|mut s| async move {
            let mut hdr = [0u8; 4];
            if s.read_exact(&mut hdr).await.is_ok() && hdr[0] == 0x05 {
                let _ = s.write_all(&[0x05, 0x00]).await;
                let mut req = [0u8; 10];
                if s.read_exact(&mut req).await.is_ok() {
                    // Reply 0x02 (ruleset rejected) — must be rejected
                    let _ = s
                        .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                }
            }
        })
        .await;

        // 5c. SOCKS4 returning 0x00 0x5B (generic/self-loop reject) MUST be rejected
        let (addr_s4_reject, t_s4_reject) = spawn_mock_server(|mut s| async move {
            let mut req = [0u8; 9];
            if s.read_exact(&mut req).await.is_ok() && req[0] == 0x04 {
                let _ = s.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
            }
        })
        .await;

        // 5d. Real-world Xray/v2rayN/sing-box proxy with ~220ms inbound sniffing delay before forwarding challenge MUST succeed
        let (addr_s5_sniff_delay, t_s5_sniff_delay) = spawn_mock_server(|mut s| async move {
            let mut hdr = [0u8; 4];
            if s.read_exact(&mut hdr).await.is_ok()
                && hdr[0] == 0x05
                && s.write_all(&[0x05, 0x00]).await.is_ok()
            {
                let mut req = [0u8; 10];
                if s.read_exact(&mut req).await.is_ok()
                    && req[0] == 0x05
                    && req[1] == 0x01
                    && req[3] == 0x01
                {
                    let ip = Ipv4Addr::new(req[4], req[5], req[6], req[7]);
                    let port = u16::from_be_bytes([req[8], req[9]]);
                    if s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await
                        .is_ok()
                    {
                        let mut challenge = [0u8; 8];
                        if s.read_exact(&mut challenge).await.is_ok() {
                            // 模拟 Xray/sing-box 默认 200ms 入站嗅探缓冲延迟后再转发至本地哨兵
                            tokio::time::sleep(Duration::from_millis(220)).await;
                            if let Ok(mut up) =
                                TcpStream::connect(SocketAddr::new(IpAddr::V4(ip), port)).await
                            {
                                let _ = up.write_all(&challenge).await;
                                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
                            }
                        }
                    }
                }
            }
        })
        .await;

        let mut probe_cands = vec![
            ScanCandidate {
                port: addr_via_403.port(),
                probe_addrs: vec![addr_via_403],
                pid: Some(11),
                process_name: Some("envoy.exe".to_string()),
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_via_502.port(),
                probe_addrs: vec![addr_via_502],
                pid: Some(12),
                process_name: Some("caddy.exe".to_string()),
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_squid_403.port(),
                probe_addrs: vec![addr_squid_403],
                pid: Some(13),
                process_name: Some("squid.exe".to_string()),
                app_hint: Some("Squid".to_string()),
                source: CandidateSource::Both,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_s5_ff.port(),
                probe_addrs: vec![addr_s5_ff],
                pid: Some(14),
                process_name: None,
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_s4_fake.port(),
                probe_addrs: vec![addr_s4_fake],
                pid: Some(15),
                process_name: None,
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_s5_stub.port(),
                probe_addrs: vec![addr_s5_stub],
                pid: Some(17),
                process_name: None,
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_s4_reject.port(),
                probe_addrs: vec![addr_s4_reject],
                pid: Some(18),
                process_name: None,
                app_hint: None,
                source: CandidateSource::CommonPort,
                from_fallback: false,
            },
            ScanCandidate {
                port: addr_s5_sniff_delay.port(),
                probe_addrs: vec![addr_s5_sniff_delay],
                pid: Some(19),
                process_name: Some("xray.exe".to_string()),
                app_hint: Some("Xray".to_string()),
                source: CandidateSource::Both,
                from_fallback: false,
            },
        ];

        // 6. IPv6-only `[::1]` SOCKS5 proxy discovery + loopback existing-node match (when host supports IPv6 loopback)
        let v6_mock = match TcpListener::bind("[::1]:0").await {
            Ok(l) => {
                let addr = l.local_addr().unwrap();
                let t = tokio::spawn(async move {
                    loop {
                        let Ok((mut s, _)) = l.accept().await else {
                            break;
                        };
                        tokio::spawn(async move {
                            let mut hdr = [0u8; 4];
                            if s.read_exact(&mut hdr).await.is_ok()
                                && hdr[0] == 0x05
                                && s.write_all(&[0x05, 0x00]).await.is_ok()
                            {
                                relay_mock_socks5_connect(&mut s).await;
                            }
                        });
                    }
                });
                Some((addr, t))
            }
            Err(_) => None,
        };

        let nodes = RwLock::new(HashMap::new());
        if let Some((v6_addr, _)) = &v6_mock {
            probe_cands.push(ScanCandidate {
                port: v6_addr.port(),
                probe_addrs: vec![*v6_addr],
                pid: Some(16),
                process_name: Some("sing-box.exe".to_string()),
                app_hint: Some("sing-box".to_string()),
                source: CandidateSource::ProxyProcess,
                from_fallback: false,
            });
            nodes.write().unwrap().insert(
                9,
                ProxyNodeEntry {
                    id: 9,
                    name: "V6Node".to_string(),
                    protocol: "SOCKS5".to_string(),
                    server_addr: format!("[::1]:{}", v6_addr.port()),
                    username: None,
                    client: ProxyNode::Socks5(crate::outbound::socks5::Socks5Client::new(
                        v6_addr.to_string(),
                    )),
                },
            );
        }

        let resp = discover_local_proxies_with_candidates(probe_cands, &nodes, None).await;
        let by_port: HashMap<u16, &DiscoveredProxy> =
            resp.proxies.iter().map(|p| (p.port, p)).collect();

        assert!(
            !by_port.contains_key(&addr_via_403.port()),
            "403 + Via reverse proxy must be rejected"
        );
        assert!(
            !by_port.contains_key(&addr_via_502.port()),
            "502 + Via reverse proxy must be rejected"
        );
        assert!(
            !by_port.contains_key(&addr_s5_ff.port()),
            "SOCKS5 0xFF rejection must not be reported"
        );
        assert!(
            !by_port.contains_key(&addr_s4_fake.port()),
            "SOCKS4 without sentinel ack echo must be rejected"
        );
        assert!(
            !by_port.contains_key(&addr_s5_stub.port()),
            "SOCKS5 handshake-only / CONNECT-refused stub must be rejected"
        );
        assert!(
            !by_port.contains_key(&addr_s4_reject.port()),
            "SOCKS4 0x5B rejection must not be confirmed as a working proxy"
        );
        let squid = by_port
            .get(&addr_squid_403.port())
            .expect("Squid 403 + X-Squid-Error should be recognized as HTTP proxy");
        assert_eq!(squid.protocol, "HTTP");
        assert!(!squid.auth_required);

        let xray_delayed = by_port.get(&addr_s5_sniff_delay.port()).expect(
            "SOCKS5 proxy with 220ms inbound sniffing delay must pass sentinel verification",
        );
        assert_eq!(xray_delayed.protocol, "SOCKS5");
        assert!(!xray_delayed.auth_required);

        if let Some((v6_addr, t_v6)) = v6_mock {
            let v6 = by_port
                .get(&v6_addr.port())
                .expect("IPv6 [::1] SOCKS5 proxy should be discovered");
            assert_eq!(v6.server_addr, format!("[::1]:{}", v6_addr.port()));
            assert_eq!(v6.protocol, "SOCKS5");
            assert_eq!(v6.source, "proxy_process");
            assert_eq!(v6.existing_node_id, Some(9));
            assert_eq!(v6.existing_node_name.as_deref(), Some("V6Node"));
            t_v6.abort();
        }

        // 7. Consistent sentinel == None fail-closed, low-latency Clash Global EOF (>=50ms) acceptance,
        //    slow (>450ms) unknown-process 200 rejection, immediate (<50ms) close rejection on known proxy,
        //    and SOCKS4 0x5C/0x5D auth detection
        let (addr_global_200, t_global_200) = spawn_mock_http_connect("global_200_no_dial").await;
        let (addr_global_low_lat, t_global_low_lat) =
            spawn_mock_http_connect("global_200_low_latency_eof").await;
        let (addr_immediate_close, t_immediate_close) =
            spawn_mock_http_connect("eager_200_early_close").await;
        let (addr_delayed_close, t_delayed_close) =
            spawn_mock_http_connect("delayed_200_early_close").await;
        let (addr_407_only, t_407_only) = spawn_mock_http_connect("407").await;
        assert_eq!(
            probe_http_connect(addr_global_200, None, true).await,
            ProtocolProbeHit::None,
            "without sentinel, unverified HTTP 200 must fail closed symmetrically with SOCKS5/SOCKS4"
        );
        assert_eq!(
            probe_http_connect(addr_407_only, None, false).await,
            ProtocolProbeHit::Confirmed {
                auth_required: true
            },
            "explicit HTTP 407 remains confirmed as auth_required even when sentinel is None"
        );
        {
            let policy_nodes = RwLock::new(HashMap::new());
            let policy_cands = vec![
                // Low-latency (~130ms post-200) real Clash/Mihomo Global proxy must be CONFIRMED
                ScanCandidate {
                    port: addr_global_low_lat.port(),
                    probe_addrs: vec![addr_global_low_lat],
                    pid: Some(5001),
                    process_name: Some("mihomo.exe".to_string()),
                    app_hint: Some("Clash / Mihomo".to_string()),
                    source: CandidateSource::Both,
                    from_fallback: false,
                },
                // Unknown process holding 200 Connection Established open (>450ms slow-loop window) must be REJECTED
                ScanCandidate {
                    port: addr_global_200.port(),
                    probe_addrs: vec![addr_global_200],
                    pid: Some(5002),
                    process_name: Some("slow-unknown-loop.exe".to_string()),
                    app_hint: None,
                    source: CandidateSource::CommonPort,
                    from_fallback: false,
                },
                // Even on a known proxy process name, immediate (<50ms) EOF after 200 must still be REJECTED
                ScanCandidate {
                    port: addr_immediate_close.port(),
                    probe_addrs: vec![addr_immediate_close],
                    pid: Some(5003),
                    process_name: Some("mihomo.exe".to_string()),
                    app_hint: Some("Clash / Mihomo".to_string()),
                    source: CandidateSource::Both,
                    from_fallback: false,
                },
                // Delayed 200 (80ms > 50ms from CONNECT) followed by immediate FIN must also be REJECTED
                ScanCandidate {
                    port: addr_delayed_close.port(),
                    probe_addrs: vec![addr_delayed_close],
                    pid: Some(5004),
                    process_name: Some("mihomo.exe".to_string()),
                    app_hint: Some("Clash / Mihomo".to_string()),
                    source: CandidateSource::Both,
                    from_fallback: false,
                },
            ];
            let policy_resp =
                discover_local_proxies_with_candidates(policy_cands, &policy_nodes, None).await;
            assert_eq!(
                policy_resp.proxies.len(),
                1,
                "only low-latency known Clash Global proxy should pass: {:?}",
                policy_resp.proxies
            );
            assert_eq!(policy_resp.proxies[0].port, addr_global_low_lat.port());
            assert_eq!(policy_resp.proxies[0].protocol, "HTTP");
            assert!(!policy_resp.proxies[0].auth_required);
        }

        let (addr_s4_5c, t_s4_5c) = spawn_mock_server(|mut s| async move {
            let mut req = [0u8; 9];
            if s.read_exact(&mut req).await.is_ok() && req[0] == 0x04 {
                let _ = s.write_all(&[0x00, 0x5C, 0, 0, 0, 0, 0, 0]).await;
            }
        })
        .await;
        let (addr_s4_5d, t_s4_5d) = spawn_mock_server(|mut s| async move {
            let mut req = [0u8; 9];
            if s.read_exact(&mut req).await.is_ok() && req[0] == 0x04 {
                let _ = s.write_all(&[0x00, 0x5D, 0, 0, 0, 0, 0, 0]).await;
            }
        })
        .await;
        let s4_sentinel = LoopbackProbeSentinel::start().await.unwrap();
        let s4_info = s4_sentinel.probe_info();
        assert_eq!(
            probe_socks4(addr_s4_5c, Some(&s4_info)).await,
            ProtocolProbeHit::Confirmed {
                auth_required: true
            },
            "SOCKS4 0x5C identd failure should confirm as auth_required"
        );
        assert_eq!(
            probe_socks4(addr_s4_5d, Some(&s4_info)).await,
            ProtocolProbeHit::Confirmed {
                auth_required: true
            },
            "SOCKS4 0x5D userid mismatch should confirm as auth_required"
        );
        drop(s4_sentinel);

        for t in [
            t_via_403,
            t_via_502,
            t_squid_403,
            t_s5_ff,
            t_s4_fake,
            t_s5_stub,
            t_s4_reject,
            t_s5_sniff_delay,
            t_global_200,
            t_global_low_lat,
            t_immediate_close,
            t_delayed_close,
            t_407_only,
            t_s4_5c,
            t_s4_5d,
        ] {
            t.abort();
        }
    }
}
