mod common;

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use flowx::api::ApiServer;
use flowx::cli::{CliEnv, format_cli_error_json, run_cli_with_env};
use flowx::config::ConfigStore;
use flowx::interceptor::dispatcher::ProxyNodeEntry;
use flowx::monitor::ConnectionManager;
use flowx::outbound::chain::ProxyNode;
use flowx::outbound::socks5::Socks5Client;
use flowx::router::{Action, Rule, RuleEngine};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

use common::{DEFAULT_SELF_PORTS, TempConfigGuard};

/// Run CLI in an explicit clean environment so host `FLOWX_API` / `FLOWX_CONFIG` / `FLOWX_LANG`
/// variables cannot pollute test outcomes.
async fn run_cli(args: &[String]) -> anyhow::Result<()> {
    run_cli_with_env(args, &CliEnv::clean()).await
}

#[tokio::test]
async fn test_cli_strict_arg_validation() {
    let temp_cfg_guard = TempConfigGuard::new("flowx_cli_unused");
    let temp_cfg = temp_cfg_guard.path();
    let cfg_str = temp_cfg_guard.as_str();

    // Unknown typo flag `--targe` must fail
    let err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "rule".into(),
        "add".into(),
        "--name".into(),
        "Bad".into(),
        "--action".into(),
        "Direct".into(),
        "--targe".into(),
        "github.com".into(),
    ])
    .await
    .unwrap_err();
    assert!(err.to_string().contains("Unknown option '--targe'"));

    // Extra positional argument on `status` must fail
    assert!(
        run_cli(&[
            "flowx".into(),
            "--offline".into(),
            "status".into(),
            "extra".into()
        ])
        .await
        .is_err()
    );

    // Mutually exclusive `--enable` + `--disable` must fail
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "rule".into(),
            "toggle".into(),
            "1".into(),
            "--enable".into(),
            "--disable".into(),
        ])
        .await
        .is_err()
    );

    // Mutually exclusive `--pass` + `--clear-password` must fail
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "node".into(),
            "update".into(),
            "101".into(),
            "--pass".into(),
            "secret".into(),
            "--clear-password".into(),
        ])
        .await
        .is_err()
    );

    // Mutually exclusive `--api` + `--offline` must fail
    assert!(
        run_cli(&[
            "flowx".into(),
            "--api".into(),
            "127.0.0.1:40080".into(),
            "--offline".into(),
            "status".into(),
        ])
        .await
        .is_err()
    );

    // `flowx serve --help` prints help and succeeds cleanly
    run_cli(&["flowx".into(), "serve".into(), "--help".into()])
        .await
        .unwrap();

    assert!(!temp_cfg.exists());
}

#[tokio::test]
async fn test_cli_offline_crud_and_simulate() {
    let cfg_guard = TempConfigGuard::new("flowx_cli_test");
    let path = cfg_guard.path();
    let cfg_str = cfg_guard.as_str();

    // 1. 添加节点 (显式 `--offline` 离线初始化并写入默认配置 + 新节点 #102，密码刻意命名为 `--json`)
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "JP-Socks".into(),
        "--addr".into(),
        "10.20.0.1:1080".into(),
        "--protocol".into(),
        "SOCKS5".into(),
        "--user".into(),
        "alice".into(),
        "--pass".into(),
        "--json".into(),
    ])
    .await
    .unwrap();

    // 验证 `--pass --json` 写入了密码而不是被解析为全局 `--json`
    let store = ConfigStore::new(path);
    let (rt, _) = store.load_or_init(&DEFAULT_SELF_PORTS).unwrap();
    assert_eq!(
        rt.proxy_nodes
            .get(&102)
            .unwrap()
            .client
            .auth_credentials()
            .1,
        Some("--json")
    );

    // 1b. 使用 `--clear-password` 清除节点密码
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "update".into(),
        "102".into(),
        "--clear-password".into(),
    ])
    .await
    .unwrap();
    let (rt, _) = store.load_or_init(&DEFAULT_SELF_PORTS).unwrap();
    assert_eq!(
        rt.proxy_nodes
            .get(&102)
            .unwrap()
            .client
            .auth_credentials()
            .1,
        None
    );

    // 2. 添加规则指向新节点 #102
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "rule".into(),
        "add".into(),
        "--name".into(),
        "GitRule".into(),
        "--apps".into(),
        "git.exe".into(),
        "--targets".into(),
        "*.github.com".into(),
        "--ports".into(),
        "443".into(),
        "--action".into(),
        "Proxy:102".into(),
    ])
    .await
    .unwrap();

    // 3. 更新默认兜底动作
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "default".into(),
        "Proxy:102".into(),
    ])
    .await
    .unwrap();

    // 4. 运行离线模拟
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "sim".into(),
        "--app".into(),
        "git.exe".into(),
        "--target".into(),
        "api.github.com:443".into(),
    ])
    .await
    .unwrap();

    // 验证 XML 文件中的最终状态
    let (rt, _) = store.load_or_init(&DEFAULT_SELF_PORTS).unwrap();
    assert!(rt.proxy_nodes.contains_key(&102));
    assert!(rt.rules.iter().any(|r| r.name == "GitRule"));
    assert_eq!(rt.default_action, Action::Proxy(102));
}

#[tokio::test]
async fn test_cli_online_patch_and_1based_rule_index() {
    let mut nodes_map = HashMap::new();
    nodes_map.insert(
        101,
        ProxyNodeEntry {
            id: 101,
            name: "MainProxy".into(),
            protocol: "SOCKS5".into(),
            server_addr: "127.0.0.1:10808".into(),
            username: Some("bob".into()),
            client: ProxyNode::Socks5(
                Socks5Client::new("127.0.0.1:10808")
                    .with_auth("bob".to_string(), "oldpass".to_string()),
            ),
        },
    );
    let proxy_nodes = Arc::new(RwLock::new(nodes_map));
    let r1 = Rule::from_raw_with_id(
        100,
        "RuleOne",
        true,
        None,
        Some("example.com"),
        None,
        Action::Direct,
    );
    let r2 = Rule::from_raw_with_id(
        200,
        "RuleTwo",
        true,
        None,
        Some("github.com"),
        Some("443"),
        Action::Proxy(101),
    );
    let rule_engine = Arc::new(RuleEngine::new(vec![r1, r2], Action::Direct));
    let monitor = Arc::new(ConnectionManager::new());

    let server = ApiServer::new(
        "127.0.0.1:0".parse().unwrap(),
        monitor,
        Arc::clone(&rule_engine),
        Arc::clone(&proxy_nodes),
    );
    let listener = server.bind().await.unwrap();
    let api_addr = listener.local_addr().unwrap().to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(async move {
        let _ = server.run(listener, shutdown_rx).await;
    });

    // 1. 在线 PATCH 节点密码，验证 --clear-password 生效
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "node".into(),
        "update".into(),
        "101".into(),
        "--clear-password".into(),
    ])
    .await
    .unwrap();
    assert_eq!(
        proxy_nodes
            .read()
            .unwrap()
            .get(&101)
            .unwrap()
            .client
            .auth_credentials()
            .1,
        None
    );

    // 2. 在线按 1-based 下标 `2` 禁用并更新规则（真实 ID 为 200）
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "rule".into(),
        "toggle".into(),
        "2".into(),
        "--disable".into(),
    ])
    .await
    .unwrap();
    assert!(!rule_engine.current_rules()[1].enabled);

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "rule".into(),
        "update".into(),
        "2".into(),
        "--targets".into(),
        "api.github.com".into(),
        "--enable".into(),
    ])
    .await
    .unwrap();
    let rules_after_update = rule_engine.current_rules();
    assert_eq!(rules_after_update[1].id, 200);
    assert!(rules_after_update[1].enabled);
    assert_eq!(rules_after_update[1].targets_raw, "api.github.com");

    // 3. 在线按 1-based 下标 `2` 上移至顶部，再按下标 `1` 删除
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "rule".into(),
        "move".into(),
        "2".into(),
        "top".into(),
    ])
    .await
    .unwrap();
    assert_eq!(rule_engine.current_rules()[0].id, 200);

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "rule".into(),
        "remove".into(),
        "1".into(),
    ])
    .await
    .unwrap();
    let remaining = rule_engine.current_rules();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].id, 100);

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_cli_readonly_commands_do_not_create_missing_config() {
    let cfg_guard = TempConfigGuard::new("flowx_cli_readonly_missing");
    let path = cfg_guard.path();
    let cfg_str = cfg_guard.as_str();

    let cmds: &[&[&str]] = &[
        &["status"],
        &["node", "list"],
        &["node", "ping", "1"],
        &["rule", "list"],
        &["default"],
        &["sim", "--app", "git.exe", "--target", "example.com:443"],
    ];

    for sub in cmds {
        let mut argv = vec![
            "flowx".to_string(),
            "--config".to_string(),
            cfg_str.clone(),
            "--offline".to_string(),
        ];
        argv.extend(sub.iter().map(|s| (*s).to_string()));
        let err = run_cli(&argv).await.unwrap_err();
        let err_json = format_cli_error_json(&err);
        assert_eq!(err_json["ok"], Value::Bool(false));
        assert!(
            !path.exists(),
            "read-only command {:?} must not create {}",
            sub,
            cfg_str
        );
    }
}

#[tokio::test]
async fn test_cli_json_errors_and_password_clear_rules() {
    let cfg_guard = TempConfigGuard::new("flowx_cli_pw_rules");
    let path = cfg_guard.path();
    let cfg_str = cfg_guard.as_str();

    // 1. Offline add with password but no username fails with structured ERR_PASSWORD_WITHOUT_USERNAME
    let err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "NoUser".into(),
        "--addr".into(),
        "10.0.0.2:1080".into(),
        "--pass".into(),
        "secret".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&err);
    assert_eq!(j["ok"], Value::Bool(false));
    assert_eq!(j["code"], "ERR_PASSWORD_WITHOUT_USERNAME");
    assert_eq!(j["status"], 400);

    // 2. Offline add with username + empty password fails with ERR_EMPTY_PASSWORD
    let err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "EmptyPass".into(),
        "--addr".into(),
        "10.0.0.2:1080".into(),
        "--user".into(),
        "alice".into(),
        "--pass".into(),
        "".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&err);
    assert_eq!(j["code"], "ERR_EMPTY_PASSWORD");
    assert_eq!(j["status"], 400);

    // 3. Offline add HTTP node with colon in username fails with ERR_HTTP_USERNAME_COLON
    let err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "BadHttp".into(),
        "--protocol".into(),
        "HTTP".into(),
        "--addr".into(),
        "10.0.0.2:8080".into(),
        "--user".into(),
        "bad:user".into(),
        "--pass".into(),
        "secret".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&err);
    assert_eq!(j["code"], "ERR_HTTP_USERNAME_COLON");
    assert!(
        !path.exists(),
        "Failed offline mutations must not create {}",
        cfg_str
    );

    // 3b. Offline add HTTP/SOCKS5 with username but without password fails cleanly and does not create XML
    let err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "UserOnly".into(),
        "--addr".into(),
        "10.0.0.2:1080".into(),
        "--user".into(),
        "alice".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&err);
    assert_eq!(j["code"], "ERR_USERNAME_WITHOUT_PASSWORD");
    assert!(!path.exists());

    // 3c. Duplicate/conflicting aliases in `flowx sim` fail cleanly
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "sim".into(),
            "--target".into(),
            "example.com:443".into(),
            "--host".into(),
            "other.com".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "sim".into(),
            "--target".into(),
            "example.com:443".into(),
            "--app".into(),
            "curl.exe".into(),
            "--process".into(),
            "git.exe".into(),
        ])
        .await
        .is_err()
    );
    assert!(!path.exists());

    // 4. Add valid node then clear password with explicit `--pass ""` (clears username as well on SOCKS5/HTTP)
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "ValidNode".into(),
        "--addr".into(),
        "10.0.0.2:1080".into(),
        "--user".into(),
        "alice".into(),
        "--pass".into(),
        "secret".into(),
    ])
    .await
    .unwrap();
    assert!(
        path.exists(),
        "Successful offline mutation must persist {}",
        cfg_str
    );

    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "update".into(),
        "102".into(),
        "--pass".into(),
        "".into(),
    ])
    .await
    .unwrap();

    let store = ConfigStore::new(path);
    let rt = store.load_existing(&DEFAULT_SELF_PORTS).unwrap();
    let node = rt.proxy_nodes.get(&102).unwrap();
    assert_eq!(node.username, None);
    assert_eq!(node.client.auth_credentials(), (None, None));
    assert!(!node.is_auth_configured());

    // 5. Online API HTTP 400 response preserves structured JSON error code/status
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap().to_string();
    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut req_buf = [0u8; 2048];
            let _ = sock.read(&mut req_buf).await;
            let body = r#"{"ok":false,"code":"ERR_RULE_CONFLICT","error":"Conflict"}"#;
            let resp = format!(
                "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let api_err = run_cli(&[
        "flowx".into(),
        "--api".into(),
        mock_addr,
        "--json".into(),
        "node".into(),
        "list".into(),
    ])
    .await
    .unwrap_err();
    let _ = srv.await;
    let j = format_cli_error_json(&api_err);
    assert_eq!(j["ok"], Value::Bool(false));
    assert_eq!(j["code"], "ERR_RULE_CONFLICT");
    assert_eq!(j["error"], "Conflict");
    assert_eq!(j["status"], 409);
}

#[tokio::test]
async fn test_cli_transparent_commands_and_config_preservation() {
    let cfg_guard = TempConfigGuard::new("flowx_cli_transparent_test");
    let cfg_path = cfg_guard.path();
    let cfg_str = cfg_guard.as_str();

    // 1. Readonly status must not create missing config file; offline doctor works cleanly without one
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "transparent".into(),
            "status".into(),
        ])
        .await
        .is_err()
    );
    assert!(!cfg_path.exists());

    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "transparent".into(),
        "doctor".into(),
    ])
    .await
    .unwrap();
    assert!(!cfg_path.exists());

    // 2. Conflicting options fail fast
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "transparent".into(),
            "config".into(),
            "--hijack-dns".into(),
            "--no-hijack-dns".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "transparent".into(),
            "config".into(),
            "--dll-path".into(),
            r"C:\ok\WinDivert.dll".into(),
            "--clear-dll-path".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "transparent".into(),
            "config".into(),
        ])
        .await
        .is_err()
    );

    // 3. Configure + enable persists to XML and survives node/rule mutations
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "transparent".into(),
        "config".into(),
        "--no-hijack-dns".into(),
        "--no-block-quic".into(),
        "--dll-path".into(),
        r"C:\tools\WinDivert.dll".into(),
    ])
    .await
    .unwrap();
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "transparent".into(),
        "enable".into(),
    ])
    .await
    .unwrap();
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "PreserveNode".into(),
        "--addr".into(),
        "10.0.0.2:1080".into(),
    ])
    .await
    .unwrap();

    let loaded = ConfigStore::new(cfg_path).load_existing(&[]).unwrap();
    assert!(loaded.transparent_settings.enabled);
    assert!(!loaded.transparent_settings.hijack_dns);
    assert!(!loaded.transparent_settings.block_quic_for_proxied);
    assert_eq!(
        loaded.transparent_settings.dll_path.as_deref(),
        Some(r"C:\tools\WinDivert.dll")
    );

    // 4. Clear DLL path + disable updates XML cleanly
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "transparent".into(),
        "config".into(),
        "--clear-dll-path".into(),
    ])
    .await
    .unwrap();
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "transparent".into(),
        "disable".into(),
    ])
    .await
    .unwrap();

    let updated = ConfigStore::new(cfg_path).load_existing(&[]).unwrap();
    assert!(!updated.transparent_settings.enabled);
    assert!(!updated.transparent_settings.hijack_dns);
    assert!(!updated.transparent_settings.block_quic_for_proxied);
    assert!(updated.transparent_settings.dll_path.is_none());
}

#[tokio::test]
async fn test_cli_transparent_doctor_respects_explicit_api() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // 1. 显式传入不可达 --api 时，doctor 必须报错，绝不静默回退离线探测
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    assert!(
        run_cli(&[
            "flowx".into(),
            "--api".into(),
            format!("http://{}", dead_addr),
            "--json".into(),
            "transparent".into(),
            "doctor".into(),
        ])
        .await
        .is_err(),
        "flowx transparent doctor with unreachable --api must fail instead of falling back offline"
    );

    // 2. 显式传入在线 --api 时，doctor 必须请求 /api/transparent/status
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let (path_tx, path_rx) = tokio::sync::oneshot::channel::<String>();
    let mock_srv = tokio::spawn(async move {
        let (mut s, _) = mock_listener.accept().await.unwrap();
        let mut req_buf = [0u8; 2048];
        let n = s.read(&mut req_buf).await.unwrap();
        let req_line = String::from_utf8_lossy(&req_buf[..n])
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        let _ = path_tx.send(req_line);
        let body = r#"{"supported":true,"enabled":true,"running":true,"elevated":true,"dll_found":true,"sys_found":true,"dll_path":"C:\\FlowX\\WinDivert.dll","sys_path":"C:\\FlowX\\WinDivert64.sys","searched_dirs":["C:\\FlowX"],"hijack_dns":true,"block_quic_for_proxied":true,"configured_dll_path":null,"last_error":null}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        s.write_all(resp.as_bytes()).await.unwrap();
    });

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        format!("http://{}", mock_addr),
        "--json".into(),
        "transparent".into(),
        "doctor".into(),
    ])
    .await
    .unwrap();
    mock_srv.await.unwrap();
    let req_line = path_rx.await.unwrap();
    assert!(
        req_line.starts_with("GET /api/transparent/status "),
        "expected GET /api/transparent/status, got: {req_line}"
    );
}

#[tokio::test]
async fn test_cli_offline_control_errors_rule_move_flag_and_ping_all() {
    use tokio::net::TcpListener;

    let cfg_guard = TempConfigGuard::new("flowx_cli_offline_ctrl");
    let cfg_path = cfg_guard.path();
    let cfg_str = cfg_guard.as_str();

    // 1. Create a reachable local node and a rule referencing it
    let alive_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alive_addr = alive_listener.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((s, _)) = alive_listener.accept().await {
                drop(s);
            }
        }
    });

    // Save a minimal initial profile pointing default proxy #101 to the reachable local listener
    let store = ConfigStore::new(cfg_path);
    let mut profile = flowx::config::ProfileConfig::default_profile();
    let p101 = &mut profile.proxy_list.as_mut().unwrap().proxies[0];
    p101.id = 101;
    p101.name = Some("AliveLocal".into());
    p101.address = alive_addr.ip().to_string();
    p101.port = alive_addr.port();
    store.save_profile(&profile).unwrap();

    // 2. Offline `node ping --all --json` succeeds when every node is reachable
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "ping".into(),
        "--all".into(),
    ])
    .await
    .unwrap();

    // 3. Offline `node remove` of a referenced node returns structured 409 ERR_NODE_IN_USE
    let in_use_err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "remove".into(),
        "101".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&in_use_err);
    assert_eq!(j["code"], "ERR_NODE_IN_USE");
    assert_eq!(j["status"], 409);

    // 4. Offline `node remove` / `node ping` of missing node returns structured 404 ERR_NODE_NOT_FOUND
    for sub in ["remove", "ping"] {
        let missing_err = run_cli(&[
            "flowx".into(),
            "--config".into(),
            cfg_str.clone(),
            "--offline".into(),
            "--json".into(),
            "node".into(),
            sub.into(),
            "999".into(),
        ])
        .await
        .unwrap_err();
        let j = format_cli_error_json(&missing_err);
        assert_eq!(j["code"], "ERR_NODE_NOT_FOUND");
        assert_eq!(j["status"], 404);
    }

    // 5. Offline `rule toggle` / `rule move` / `rule remove` missing rule -> 404 ERR_RULE_NOT_FOUND
    for args in [
        vec!["rule", "toggle", "999"],
        vec!["rule", "move", "999", "up"],
        vec!["rule", "remove", "999"],
    ] {
        let mut argv = vec![
            "flowx".to_string(),
            "--config".to_string(),
            cfg_str.clone(),
            "--offline".to_string(),
            "--json".to_string(),
        ];
        argv.extend(args.into_iter().map(String::from));
        let err = run_cli(&argv).await.unwrap_err();
        let j = format_cli_error_json(&err);
        assert_eq!(j["code"], "ERR_RULE_NOT_FOUND");
        assert_eq!(j["status"], 404);
    }

    // 6. Offline `rule move` with invalid direction -> 400 ERR_INVALID_MOVE_DIR
    let bad_dir_err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "rule".into(),
        "move".into(),
        "1".into(),
        "sideways".into(),
    ])
    .await
    .unwrap_err();
    let j = format_cli_error_json(&bad_dir_err);
    assert_eq!(j["code"], "ERR_INVALID_MOVE_DIR");
    assert_eq!(j["status"], 400);

    // 7. Offline `rule move --id 2 up` (flag + positional direction, 1-based index) swaps rules cleanly
    let before = store.load_existing(&DEFAULT_SELF_PORTS).unwrap().rules;
    assert!(before.len() >= 2);
    let second_name = before[1].name.clone();
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "rule".into(),
        "move".into(),
        "--id".into(),
        "2".into(),
        "up".into(),
    ])
    .await
    .unwrap();
    let after = store.load_existing(&DEFAULT_SELF_PORTS).unwrap().rules;
    assert_eq!(after[0].name, second_name);

    // 8. Add an unreachable closed local node; offline `node ping --all --json` exits with status 1
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "node".into(),
        "add".into(),
        "--name".into(),
        "DeadLocal".into(),
        "--addr".into(),
        dead_addr.to_string(),
    ])
    .await
    .unwrap();

    let ping_all_err = run_cli(&[
        "flowx".into(),
        "--config".into(),
        cfg_str.clone(),
        "--offline".into(),
        "--json".into(),
        "node".into(),
        "ping".into(),
        "--all".into(),
    ])
    .await
    .unwrap_err();
    assert!(
        ping_all_err.to_string().contains("status 1"),
        "expected SilentExitError status 1 when any node is unreachable, got: {ping_all_err}"
    );

    accept_task.abort();
    let _ = accept_task.await;
}

#[tokio::test]
async fn test_cli_online_clear_user_clear_apps_and_rule_move_id_flag() {
    use flowx::outbound::socks4::Socks4Client;

    let mut nodes_map = HashMap::new();
    nodes_map.insert(
        101,
        ProxyNodeEntry {
            id: 101,
            name: "Socks4WithUser".into(),
            protocol: "SOCKS4".into(),
            server_addr: "127.0.0.1:10804".into(),
            username: Some("legacy-uid".into()),
            client: ProxyNode::Socks4(
                Socks4Client::new("127.0.0.1:10804").with_user_id("legacy-uid".to_string()),
            ),
        },
    );
    let proxy_nodes = Arc::new(RwLock::new(nodes_map));
    let r1 = Rule::from_raw_with_id(
        10,
        "FirstRule",
        true,
        Some("curl.exe"),
        Some("example.com"),
        Some("443"),
        Action::Direct,
    );
    let r2 = Rule::from_raw_with_id(
        20,
        "SecondRule",
        true,
        Some("git.exe"),
        Some("github.com"),
        Some("443"),
        Action::Proxy(101),
    );
    let rule_engine = Arc::new(RuleEngine::new(vec![r1, r2], Action::Direct));
    let monitor = Arc::new(ConnectionManager::new());

    let server = ApiServer::new(
        "127.0.0.1:0".parse().unwrap(),
        monitor,
        Arc::clone(&rule_engine),
        Arc::clone(&proxy_nodes),
    );
    let listener = server.bind().await.unwrap();
    let api_addr = listener.local_addr().unwrap().to_string();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_handle = tokio::spawn(async move {
        let _ = server.run(listener, shutdown_rx).await;
    });

    // 1. Online `node update 101 --clear-user` clears SOCKS4 UserID cleanly
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "node".into(),
        "update".into(),
        "101".into(),
        "--clear-user".into(),
    ])
    .await
    .unwrap();
    {
        let guard = proxy_nodes.read().unwrap();
        let node = guard.get(&101).unwrap();
        assert_eq!(node.username, None);
        assert_eq!(node.client.auth_credentials(), (None, None));
        assert!(!node.is_auth_configured());
    }

    // 2. Online `rule update 10 --clear-apps` clears apps while preserving targets & ports
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "rule".into(),
        "update".into(),
        "10".into(),
        "--clear-apps".into(),
    ])
    .await
    .unwrap();
    {
        let rules = rule_engine.current_rules();
        assert_eq!(rules[0].id, 10);
        assert!(rules[0].apps_raw.is_empty());
        assert_eq!(rules[0].targets_raw, "example.com");
        assert_eq!(rules[0].ports_raw, "443");
    }

    // 3. Online `rule move --id 20 up` moves rule #20 ahead of rule #10
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "rule".into(),
        "move".into(),
        "--id".into(),
        "20".into(),
        "up".into(),
    ])
    .await
    .unwrap();
    assert_eq!(rule_engine.current_rules()[0].id, 20);
    assert_eq!(rule_engine.current_rules()[1].id, 10);

    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;
}

const TEST_STRIPPED_ENV_KEYS: &[&str] = &[
    "FLOWX_API",
    "FLOWX_CONFIG",
    "FLOWX_LANG",
    "FLOWX_LOG",
    "RUST_LOG",
    "FLOWX_WINDIVERT_DLL",
    "LC_ALL",
    "LC_MESSAGES",
    "LANG",
];

async fn run_bin(bin: &str, args: &[&str], extra_env: &[(&str, &str)]) -> std::process::Output {
    run_bin_with_job(bin, args, extra_env, None).await
}

async fn run_bin_with_job(
    bin: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
    job_handle: Option<usize>,
) -> std::process::Output {
    // 外层超时设为 25s，与后台内部 BG_READY_TIMEOUT (15s) 留足 10s 裕量，避免临界超时误杀父进程导致孙进程失控
    let timeout = std::time::Duration::from_secs(25);
    if let Some(job) = job_handle {
        let bin_owned = bin.to_string();
        let args_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let env_owned: Vec<(String, String)> = extra_env
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        return tokio::task::spawn_blocking(move || {
            spawn_suspended_in_job_and_collect(&bin_owned, &args_owned, &env_owned, job, timeout)
        })
        .await
        .expect("suspended job-object runner panicked");
    }

    let mut cmd = tokio::process::Command::new(bin);
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());
    cmd.kill_on_drop(true);
    for k in TEST_STRIPPED_ENV_KEYS {
        cmd.env_remove(k);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let child = cmd.args(args).spawn().expect("spawn flowx binary");
    tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .expect("flowx subprocess timed out")
        .expect("wait for flowx binary output")
}

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut std::ffi::c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: [u64; 6],
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<JobObjectExtendedLimitInformation>() == 144);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<JobObjectExtendedLimitInformation>() == 112);

unsafe extern "system" {
    fn CreateJobObjectW(
        lp_job_attributes: *const std::ffi::c_void,
        lp_name: *const u16,
    ) -> *mut std::ffi::c_void;
    fn SetInformationJobObject(
        h_job: *mut std::ffi::c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const std::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(
        h_job: *mut std::ffi::c_void,
        h_process: *mut std::ffi::c_void,
    ) -> i32;
    fn TerminateJobObject(h_job: *mut std::ffi::c_void, u_exit_code: u32) -> i32;
    fn CreatePipe(
        h_read_pipe: *mut *mut std::ffi::c_void,
        h_write_pipe: *mut *mut std::ffi::c_void,
        lp_pipe_attributes: *const SecurityAttributes,
        n_size: u32,
    ) -> i32;
    fn SetHandleInformation(h_object: *mut std::ffi::c_void, dw_mask: u32, dw_flags: u32) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut std::ffi::c_void,
    ) -> *mut std::ffi::c_void;
    fn ResumeThread(h_thread: *mut std::ffi::c_void) -> u32;
    fn TerminateProcess(h_process: *mut std::ffi::c_void, u_exit_code: u32) -> i32;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut std::ffi::c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut std::ffi::c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *const std::ffi::c_void,
        cb_size: usize,
        lp_previous_value: *mut std::ffi::c_void,
        lp_return_size: *mut usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut std::ffi::c_void);
    fn CloseHandle(h_object: *mut std::ffi::c_void) -> i32;
}

fn build_clean_unicode_env_block(extra: &[(String, String)]) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;

    let mut entries: Vec<(Vec<u16>, Vec<u16>)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let k_lossy = k.to_string_lossy();
        if TEST_STRIPPED_ENV_KEYS
            .iter()
            .any(|sk| k_lossy.eq_ignore_ascii_case(sk))
            || extra.iter().any(|(ek, _)| k_lossy.eq_ignore_ascii_case(ek))
        {
            continue;
        }
        entries.push((k.encode_wide().collect(), v.encode_wide().collect()));
    }
    for (ek, ev) in extra {
        entries.push((ek.encode_utf16().collect(), ev.encode_utf16().collect()));
    }
    entries.sort_by(|(a, _), (b, _)| {
        let up = |s: &[u16]| -> Vec<u16> {
            s.iter()
                .map(|&c| {
                    if (b'a' as u16..=b'z' as u16).contains(&c) {
                        c - 32
                    } else {
                        c
                    }
                })
                .collect()
        };
        up(a).cmp(&up(b))
    });

    let mut block = Vec::new();
    for (k, v) in entries {
        if k.is_empty() || k.contains(&0) || v.contains(&0) {
            continue;
        }
        block.extend_from_slice(&k);
        block.push(b'=' as u16);
        block.extend_from_slice(&v);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// 以 `CREATE_SUSPENDED` 派生子进程，在首条指令执行前强断言完成 `AssignProcessToJobObject`，
/// 再 `ResumeThread`，彻底消除子进程先派生 `--background-worker` 孙进程逃逸 Job Object 的竞态窗口。
fn spawn_suspended_in_job_and_collect(
    bin: &str,
    args: &[String],
    extra_env: &[(String, String)],
    job: usize,
    timeout: std::time::Duration,
) -> std::process::Output {
    use std::io::Read;
    use std::os::windows::io::FromRawHandle;
    use std::os::windows::process::ExitStatusExt;
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
        GetExitCodeProcess, PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOW,
        WaitForSingleObject,
    };

    const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: STARTUPINFOW,
        lp_attribute_list: *mut std::ffi::c_void,
    }

    struct RawHandleGuard(*mut std::ffi::c_void);
    impl Drop for RawHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    let sa_inherit = SecurityAttributes {
        n_length: std::mem::size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: std::ptr::null_mut(),
        b_inherit_handle: 1,
    };

    let make_pipe = || -> (std::fs::File, RawHandleGuard) {
        let mut r: *mut std::ffi::c_void = std::ptr::null_mut();
        let mut w: *mut std::ffi::c_void = std::ptr::null_mut();
        let ok = unsafe { CreatePipe(&mut r, &mut w, &sa_inherit, 0) };
        assert_ne!(
            ok,
            0,
            "CreatePipe failed: {}",
            std::io::Error::last_os_error()
        );
        let no_inh = unsafe { SetHandleInformation(r, HANDLE_FLAG_INHERIT, 0) };
        assert_ne!(
            no_inh,
            0,
            "SetHandleInformation failed: {}",
            std::io::Error::last_os_error()
        );
        (
            unsafe { std::fs::File::from_raw_handle(r) },
            RawHandleGuard(w),
        )
    };

    let (mut stdout_r, stdout_w) = make_pipe();
    let (mut stderr_r, stderr_w) = make_pipe();

    let nul_w: Vec<u16> = "NUL\0".encode_utf16().collect();
    let nul_in_raw = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ_WRITE,
            &sa_inherit,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        nul_in_raw,
        INVALID_HANDLE_VALUE,
        "CreateFileW(NUL) failed: {}",
        std::io::Error::last_os_error()
    );
    let nul_in = RawHandleGuard(nul_in_raw);

    let mut cmd_line = flowx::transparent::quote_windows_arg(bin);
    for a in args {
        cmd_line.push(' ');
        cmd_line.push_str(&flowx::transparent::quote_windows_arg(a));
    }
    let exe_w: Vec<u16> = bin.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cmd_line_w: Vec<u16> = cmd_line.encode_utf16().chain(std::iter::once(0)).collect();
    let env_block = build_clean_unicode_env_block(extra_env);

    // 显式使用 STARTUPINFOEXW + PROC_THREAD_ATTRIBUTE_HANDLE_LIST，
    // 严格只放行 nul_in / stdout_w / stderr_w 这 3 个标准句柄给子进程，杜绝继承测试宿主中的其他句柄。
    let mut attr_size: usize = 0;
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    assert!(
        attr_size > 0,
        "InitializeProcThreadAttributeList size query failed: {}",
        std::io::Error::last_os_error()
    );
    let mut attr_storage = vec![0usize; attr_size.div_ceil(std::mem::size_of::<usize>())];
    let attr_list_ptr: *mut std::ffi::c_void = attr_storage.as_mut_ptr().cast();
    let init_ok = unsafe { InitializeProcThreadAttributeList(attr_list_ptr, 1, 0, &mut attr_size) };
    assert_ne!(
        init_ok,
        0,
        "InitializeProcThreadAttributeList failed: {}",
        std::io::Error::last_os_error()
    );
    struct AttrListGuard(*mut std::ffi::c_void);
    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    DeleteProcThreadAttributeList(self.0);
                }
            }
        }
    }
    let _attr_guard = AttrListGuard(attr_list_ptr);

    let inherit_handles = [nul_in.0, stdout_w.0, stderr_w.0];
    let upd_ok = unsafe {
        UpdateProcThreadAttribute(
            attr_list_ptr,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_handles.as_ptr().cast(),
            std::mem::size_of_val(&inherit_handles),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        upd_ok,
        0,
        "UpdateProcThreadAttribute(HANDLE_LIST) failed: {}",
        std::io::Error::last_os_error()
    );

    let mut si_ex: StartupInfoExW = unsafe { std::mem::zeroed() };
    si_ex.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
    si_ex.startup_info.dwFlags = STARTF_USESTDHANDLES;
    si_ex.startup_info.hStdInput = nul_in.0;
    si_ex.startup_info.hStdOutput = stdout_w.0;
    si_ex.startup_info.hStdError = stderr_w.0;
    si_ex.lp_attribute_list = attr_list_ptr;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    let created = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // bInheritHandles = TRUE，且受 PROC_THREAD_ATTRIBUTE_HANDLE_LIST 严格白名单限制
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            env_block.as_ptr().cast::<std::ffi::c_void>(),
            std::ptr::null(),
            (&si_ex as *const StartupInfoExW).cast::<STARTUPINFOW>(),
            &mut pi,
        )
    };
    assert_ne!(
        created,
        0,
        "CreateProcessW(CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT) failed: {}",
        std::io::Error::last_os_error()
    );
    drop(_attr_guard);
    drop(attr_storage);
    let _proc_guard = RawHandleGuard(pi.hProcess);
    let _thread_guard = RawHandleGuard(pi.hThread);

    // 立即关闭父进程持有的管道写端与 NUL 句柄，避免子进程退出后管道 EOF 卡死
    drop(nul_in);
    drop(stdout_w);
    drop(stderr_w);

    let assigned = unsafe { AssignProcessToJobObject(job as *mut std::ffi::c_void, pi.hProcess) };
    if assigned == 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = TerminateProcess(pi.hProcess, 1);
        }
        panic!("AssignProcessToJobObject failed before ResumeThread: {err}");
    }

    let resumed = unsafe { ResumeThread(pi.hThread) };
    if resumed == u32::MAX {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = TerminateJobObject(job as *mut std::ffi::c_void, 1);
            let _ = TerminateProcess(pi.hProcess, 1);
        }
        panic!("ResumeThread failed after job assignment: {err}");
    }

    let out_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout_r.read_to_end(&mut buf);
        buf
    });
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr_r.read_to_end(&mut buf);
        buf
    });

    let wait_ms = timeout.as_millis().min(u32::MAX as u128) as u32;
    let rc = unsafe { WaitForSingleObject(pi.hProcess, wait_ms) };
    if rc != WAIT_OBJECT_0 {
        // 超时时先终止整棵 Job 树（包含任何可能继承或派生出的孙进程），再 join 管道读线程，避免永久阻塞
        unsafe {
            let _ = TerminateJobObject(job as *mut std::ffi::c_void, 1);
            let _ = TerminateProcess(pi.hProcess, 1);
        }
        let _ = out_reader.join();
        let _ = err_reader.join();
        panic!("flowx subprocess timed out under suspended Job Object runner (wait_rc={rc})");
    }

    let mut exit_code: u32 = 1;
    let got_code = unsafe { GetExitCodeProcess(pi.hProcess, &mut exit_code) };
    assert_ne!(
        got_code,
        0,
        "GetExitCodeProcess failed: {}",
        std::io::Error::last_os_error()
    );
    let stdout = out_reader.join().expect("stdout reader thread panicked");
    let stderr = err_reader.join().expect("stderr reader thread panicked");

    std::process::Output {
        status: std::process::ExitStatus::from_raw(exit_code),
        stdout,
        stderr,
    }
}

/// RAII 后台守护进程树清理守卫：
/// 1) 绑定 Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`)，配合 `CREATE_SUSPENDED` 在首条指令前完成关联，
///    即便测试 panic 或超时，内核也会自动回收独立派生的 `--background-worker` 孙进程；
/// 2) Drop 时若尚未正常 stop，先发同步 `POST /api/system/shutdown` 再强制 `TerminateJobObject` + `CloseHandle`。
struct BackgroundDaemonCleanupGuard {
    job: usize,
    api_addr: String,
    stopped_cleanly: bool,
}

impl BackgroundDaemonCleanupGuard {
    fn new(api_addr: impl Into<String>) -> Self {
        const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
        const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        assert!(
            !job.is_null(),
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        );
        let mut info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&info as *const JobObjectExtendedLimitInformation).cast::<std::ffi::c_void>(),
                std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                CloseHandle(job);
            }
            panic!("SetInformationJobObject(KILL_ON_JOB_CLOSE) failed: {err}");
        }
        Self {
            job: job as usize,
            api_addr: api_addr.into(),
            stopped_cleanly: false,
        }
    }

    fn job_handle(&self) -> Option<usize> {
        (self.job != 0).then_some(self.job)
    }

    fn mark_stopped_cleanly(&mut self) {
        self.stopped_cleanly = true;
    }
}

impl Drop for BackgroundDaemonCleanupGuard {
    fn drop(&mut self) {
        if !self.stopped_cleanly
            && let Ok(addr) = self.api_addr.parse::<std::net::SocketAddr>()
            && let Ok(mut s) =
                std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(500))
        {
            use std::io::Write;
            let _ = s.set_write_timeout(Some(std::time::Duration::from_millis(500)));
            let req = format!(
                "POST /api/system/shutdown HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
                self.api_addr
            );
            let _ = s.write_all(req.as_bytes());
            let _ = s.flush();
            drop(s);
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        if self.job != 0 {
            let h = self.job as *mut std::ffi::c_void;
            unsafe {
                if !self.stopped_cleanly {
                    let _ = TerminateJobObject(h, 1);
                }
                let _ = CloseHandle(h);
            }
            self.job = 0;
        }
    }
}

#[tokio::test]
async fn test_cli_binary_stdout_stderr_json_and_emit_cli_error_and_exit() {
    use tokio::net::TcpListener;

    let bin = env!("CARGO_BIN_EXE_flowx");
    let cfg_guard = TempConfigGuard::new("flowx_cli_bin_stdio");
    let cfg_str = cfg_guard.as_str();

    // Prepare a profile with 1 reachable local node (id=101) referenced by DevProxy
    let alive = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alive_addr = alive.local_addr().unwrap();
    let accept_task = tokio::spawn(async move {
        for _ in 0..4 {
            if let Ok((s, _)) = alive.accept().await {
                drop(s);
            }
        }
    });
    let store = ConfigStore::new(cfg_guard.path());
    let mut profile = flowx::config::ProfileConfig::default_profile();
    let p101 = &mut profile.proxy_list.as_mut().unwrap().proxies[0];
    p101.address = alive_addr.ip().to_string();
    p101.port = alive_addr.port();
    store.save_profile(&profile).unwrap();

    // 0. Local meta commands (`help`, `version`, `--version`, `-V`, repeated `--version`) succeed even with poisoned FLOWX_API
    for meta_args in [
        &["help"][..],
        &["version"][..],
        &["--version"][..],
        &["-V"][..],
        &["--version", "--version"][..],
    ] {
        let out_meta = run_bin(bin, meta_args, &[("FLOWX_API", "://poisoned-host-env")]).await;
        assert!(
            out_meta.status.success(),
            "{meta_args:?} failed under poisoned FLOWX_API: {}",
            String::from_utf8_lossy(&out_meta.stderr)
        );
        assert!(out_meta.stderr.is_empty());
        assert!(!out_meta.stdout.is_empty());
    }
    // Trailing/unknown args on `version` / `--version` / `help` and `-- --version` must fail cleanly
    for bad_ver in [
        &["version", "bogus"][..],
        &["--version", "--name", "foo"][..],
        &["--", "--version"][..],
        &["help", "extra"][..],
    ] {
        let out_bad_ver = run_bin(bin, bad_ver, &[("FLOWX_API", "://poisoned-host-env")]).await;
        assert!(
            !out_bad_ver.status.success(),
            "{bad_ver:?} should fail cleanly"
        );
    }

    // 0b. Brand-new config + offline `rule add` returns real sequential ID (3, not doubled 6),
    // so subsequent subprocesses can toggle/remove it by that returned ID.
    let new_cfg_guard = TempConfigGuard::new("flowx_cli_bin_new_rule_id");
    let new_cfg_str = new_cfg_guard.as_str();
    let out_add_new = run_bin(
        bin,
        &[
            "--config",
            &new_cfg_str,
            "--offline",
            "--json",
            "rule",
            "add",
            "--name",
            "BrandNewRule",
            "--action",
            "Direct",
        ],
        &[],
    )
    .await;
    assert!(
        out_add_new.status.success(),
        "new config rule add failed: {}",
        String::from_utf8_lossy(&out_add_new.stderr)
    );
    assert!(out_add_new.stderr.is_empty());
    let add_new_json: Value = serde_json::from_slice(&out_add_new.stdout).unwrap();
    assert_eq!(
        add_new_json["id"], 3,
        "new config rule add must return ID 3 (not doubled 6): {add_new_json}"
    );
    let out_toggle_new = run_bin(
        bin,
        &[
            "--config",
            &new_cfg_str,
            "--offline",
            "--json",
            "rule",
            "toggle",
            "3",
            "--disable",
        ],
        &[],
    )
    .await;
    assert!(
        out_toggle_new.status.success(),
        "toggle rule 3 failed: {}",
        String::from_utf8_lossy(&out_toggle_new.stderr)
    );
    assert!(out_toggle_new.stderr.is_empty());
    let toggle_new_json: Value = serde_json::from_slice(&out_toggle_new.stdout).unwrap();
    assert_eq!(toggle_new_json["enabled"], false);
    let out_rm_new = run_bin(
        bin,
        &[
            "--config",
            &new_cfg_str,
            "--offline",
            "--json",
            "rule",
            "remove",
            "3",
        ],
        &[],
    )
    .await;
    assert!(
        out_rm_new.status.success(),
        "remove rule 3 failed: {}",
        String::from_utf8_lossy(&out_rm_new.stderr)
    );
    assert!(out_rm_new.stderr.is_empty());
    drop(new_cfg_guard);

    // 1. Offline `status --json` succeeds even with poisoned host FLOWX_API and emits valid JSON on stdout
    let out_status = run_bin(
        bin,
        &["--config", &cfg_str, "--offline", "status", "--json"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        out_status.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_status.stderr)
    );
    assert!(out_status.stderr.is_empty());
    let status_json: Value = serde_json::from_slice(&out_status.stdout).unwrap();
    assert_eq!(status_json["mode"], "offline");
    assert_eq!(status_json["nodes_count"], 1);
    assert_eq!(status_json["rules_count"], 2);

    // 2. Offline `rule list --json` emits pure JSON array without `index` field
    let out_rules = run_bin(
        bin,
        &["--config", &cfg_str, "--offline", "rule", "list", "--json"],
        &[],
    )
    .await;
    assert!(out_rules.status.success());
    assert!(out_rules.stderr.is_empty());
    let rules_json: Value = serde_json::from_slice(&out_rules.stdout).unwrap();
    let arr = rules_json.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    assert!(arr[0].get("index").is_none());
    assert_eq!(arr[0]["name"], "LocalBypass");

    // 3. Offline `rule toggle` and `rule move --id 2 up` emit exact API-compatible JSON payloads
    let out_toggle = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "rule",
            "toggle",
            "1",
            "--disable",
            "--json",
        ],
        &[],
    )
    .await;
    assert!(out_toggle.status.success());
    assert!(out_toggle.stderr.is_empty());
    let toggle_json: Value = serde_json::from_slice(&out_toggle.stdout).unwrap();
    assert_eq!(
        toggle_json,
        serde_json::json!({"ok": true, "enabled": false})
    );

    let out_move = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "rule",
            "move",
            "--id",
            "2",
            "up",
            "--json",
        ],
        &[],
    )
    .await;
    assert!(out_move.status.success());
    assert!(out_move.stderr.is_empty());
    let move_json: Value = serde_json::from_slice(&out_move.stdout).unwrap();
    assert_eq!(move_json, serde_json::json!({"ok": true, "moved": true}));

    // 4. Offline `sim --json` returns matched rule and trace array
    let out_sim = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "sim",
            "--app",
            "git.exe",
            "--target",
            "api.github.com:443",
            "--json",
        ],
        &[],
    )
    .await;
    assert!(out_sim.status.success());
    assert!(out_sim.stderr.is_empty());
    let sim_json: Value = serde_json::from_slice(&out_sim.stdout).unwrap();
    assert_eq!(sim_json["action_type"], "Proxy");
    assert_eq!(sim_json["node_id"], 101);
    assert!(sim_json["trace"].as_array().is_some_and(|t| !t.is_empty()));

    // 5. `emit_cli_error_and_exit`:
    //    - with `--json`: emits structured JSON error to stdout, keeps stderr empty, exits 1
    //    - without `--json`: emits plain-text `Error:` message to stderr, keeps stdout empty, exits 1
    let out_in_use = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "--json",
            "node",
            "remove",
            "101",
        ],
        &[],
    )
    .await;
    assert_eq!(out_in_use.status.code(), Some(1));
    assert!(
        out_in_use.stderr.is_empty(),
        "--json error must emit JSON on stdout without polluting stderr: {}",
        String::from_utf8_lossy(&out_in_use.stderr)
    );
    let err_in_use: Value = serde_json::from_slice(&out_in_use.stdout).unwrap();
    assert_eq!(err_in_use["ok"], Value::Bool(false));
    assert_eq!(err_in_use["code"], "ERR_NODE_IN_USE");
    assert_eq!(err_in_use["status"], 409);

    let out_missing_rule = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "--json",
            "rule",
            "remove",
            "999",
        ],
        &[],
    )
    .await;
    assert_eq!(out_missing_rule.status.code(), Some(1));
    assert!(out_missing_rule.stderr.is_empty());
    let err_missing_rule: Value = serde_json::from_slice(&out_missing_rule.stdout).unwrap();
    assert_eq!(err_missing_rule["ok"], Value::Bool(false));
    assert_eq!(err_missing_rule["code"], "ERR_RULE_NOT_FOUND");
    assert_eq!(err_missing_rule["status"], 404);

    let out_plain_err = run_bin(
        bin,
        &["--config", &cfg_str, "--offline", "rule", "remove", "999"],
        &[],
    )
    .await;
    assert_eq!(out_plain_err.status.code(), Some(1));
    assert!(
        out_plain_err.stdout.is_empty(),
        "non-JSON error must not write to stdout: {}",
        String::from_utf8_lossy(&out_plain_err.stdout)
    );
    let plain_stderr = String::from_utf8_lossy(&out_plain_err.stderr);
    assert!(
        plain_stderr.contains("Error:"),
        "non-JSON error must write to stderr: {plain_stderr}"
    );

    // 6. `node ping --all --json` with unreachable node prints full JSON report on stdout,
    //    nothing extra on stderr (SilentExitError), and exits with code 1
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let out_add_dead = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "--json",
            "node",
            "add",
            "--name",
            "DeadSubproc",
            "--addr",
            &dead_addr,
        ],
        &[],
    )
    .await;
    assert!(out_add_dead.status.success());
    assert!(out_add_dead.stderr.is_empty());
    let add_json: Value = serde_json::from_slice(&out_add_dead.stdout).unwrap();
    assert_eq!(add_json["ok"], Value::Bool(true));

    let out_ping_all = run_bin(
        bin,
        &[
            "--config",
            &cfg_str,
            "--offline",
            "--json",
            "node",
            "ping",
            "--all",
        ],
        &[],
    )
    .await;
    assert_eq!(out_ping_all.status.code(), Some(1));
    assert!(
        out_ping_all.stderr.is_empty(),
        "SilentExitError must not emit duplicate error JSON to stderr: {}",
        String::from_utf8_lossy(&out_ping_all.stderr)
    );
    let ping_all_json: Value = serde_json::from_slice(&out_ping_all.stdout).unwrap();
    assert_eq!(ping_all_json["ok"], Value::Bool(false));
    assert_eq!(ping_all_json["total"], 2);
    assert_eq!(ping_all_json["reachable"], 1);
    assert_eq!(ping_all_json["unreachable"], 1);

    accept_task.abort();
    let _ = accept_task.await;
}

struct CliMockAutostartBackend {
    state: std::sync::Mutex<flowx::autostart::RawAutostartState>,
}

impl CliMockAutostartBackend {
    fn new(is_elevated: bool, is_low_integrity: bool) -> Self {
        Self {
            state: std::sync::Mutex::new(flowx::autostart::RawAutostartState {
                is_elevated,
                is_low_integrity,
                ..Default::default()
            }),
        }
    }
}

impl flowx::autostart::AutostartBackend for CliMockAutostartBackend {
    fn query_state(
        &self,
    ) -> Result<flowx::autostart::RawAutostartState, flowx::autostart::AutostartError> {
        Ok(self.state.lock().unwrap().clone())
    }

    fn set_run_entry(&self, command_line: &str) -> Result<(), flowx::autostart::AutostartError> {
        self.state.lock().unwrap().run_command = Some(command_line.to_string());
        Ok(())
    }

    fn remove_run_entry(&self) -> Result<(), flowx::autostart::AutostartError> {
        self.state.lock().unwrap().run_command = None;
        Ok(())
    }

    fn clear_startup_approved(&self) -> Result<(), flowx::autostart::AutostartError> {
        self.state.lock().unwrap().run_startup_approved = None;
        Ok(())
    }

    fn install_elevated_task(
        &self,
        target: &flowx::autostart::AutostartConfigTarget,
    ) -> Result<(), flowx::autostart::AutostartError> {
        let xml =
            flowx::autostart::build_scheduled_task_xml(target, "S-1-5-21-1000-2000-3000-1001");
        self.state.lock().unwrap().task_xml = Some(xml);
        Ok(())
    }

    fn restore_elevated_task_xml(
        &self,
        raw_xml: &str,
    ) -> Result<(), flowx::autostart::AutostartError> {
        self.state.lock().unwrap().task_xml = Some(raw_xml.to_string());
        Ok(())
    }

    fn remove_elevated_task(&self) -> Result<(), flowx::autostart::AutostartError> {
        self.state.lock().unwrap().task_xml = None;
        Ok(())
    }
}

#[tokio::test]
async fn test_cli_autostart_and_stop_online_and_subprocess_contracts() {
    // 1. Argument validation (zero host Registry/Task Scheduler side effects)
    assert!(
        run_cli(&[
            "flowx".into(),
            "--offline".into(),
            "autostart".into(),
            "enable".into(),
            "--background".into(),
            "--no-background".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&[
            "flowx".into(),
            "--offline".into(),
            "autostart".into(),
            "enable".into(),
            "--mode".into(),
            "bogus".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&[
            "flowx".into(),
            "--offline".into(),
            "autostart".into(),
            "unknown-sub".into(),
        ])
        .await
        .is_err()
    );
    assert!(
        run_cli(&["flowx".into(), "--offline".into(), "stop".into()])
            .await
            .is_err()
    );
    let stop_extra_err = run_cli(&[
        "flowx".into(),
        "--api".into(),
        "127.0.0.1:1".into(),
        "stop".into(),
        "extra".into(),
    ])
    .await
    .unwrap_err();
    assert!(
        stop_extra_err
            .to_string()
            .contains("Unexpected positional argument"),
        "unexpected error for `flowx stop extra`: {stop_extra_err}"
    );

    // 2. Online `flowx autostart` + `flowx stop` against an in-process mock-backed ApiServer
    let cfg_guard = TempConfigGuard::new("flowx_cli_autostart");
    let store = Arc::new(ConfigStore::new(cfg_guard.path()));
    let (rt, _) = store.load_or_init(&DEFAULT_SELF_PORTS).unwrap();
    let backend = Arc::new(CliMockAutostartBackend::new(false, false));

    let mgr = Arc::new(ConnectionManager::new());
    let re = Arc::new(RuleEngine::new(rt.rules, rt.default_action));
    let nodes = Arc::new(RwLock::new(rt.proxy_nodes));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let srv = ApiServer::new(
        "127.0.0.1:0".parse().unwrap(),
        mgr,
        Arc::clone(&re),
        Arc::clone(&nodes),
    )
    .with_self_ports(DEFAULT_SELF_PORTS.to_vec())
    .with_config_store(Arc::clone(&store))
    .with_autostart_backend(Arc::clone(&backend) as Arc<dyn flowx::autostart::AutostartBackend>)
    .with_shutdown_sender(shutdown_tx.clone());
    let listener = srv.bind().await.unwrap();
    let api_addr = listener.local_addr().unwrap().to_string();
    let server_rx = shutdown_rx.clone();
    let server_task = tokio::spawn(async move { srv.run(listener, server_rx).await });

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "autostart".into(),
        "status".into(),
    ])
    .await
    .unwrap();

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "autostart".into(),
        "enable".into(),
        "--mode".into(),
        "standard".into(),
        "--background".into(),
    ])
    .await
    .unwrap();
    assert!(
        backend
            .state
            .lock()
            .unwrap()
            .run_command
            .as_deref()
            .is_some_and(|c| c.contains("--background")),
        "online autostart enable must write standard run entry with --background"
    );

    let elev_err = run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "autostart".into(),
        "enable".into(),
        "--mode".into(),
        "elevated".into(),
    ])
    .await
    .unwrap_err();
    let elev_json = format_cli_error_json(&elev_err);
    assert_eq!(elev_json["code"], "ERR_AUTOSTART_REQUIRES_ADMIN");

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "autostart".into(),
        "disable".into(),
    ])
    .await
    .unwrap();
    assert!(backend.state.lock().unwrap().run_command.is_none());

    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr.clone(),
        "--json".into(),
        "stop".into(),
    ])
    .await
    .unwrap();
    // `flowx stop` 默认必须等到守护进程真正关闭监听端口后才退出，此时立刻重绑同一端口绝不应触发 WSAEADDRINUSE
    let rebind = tokio::net::TcpListener::bind(&api_addr)
        .await
        .expect("API port must already be released when `flowx stop` returns");
    drop(rebind);
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while !*shutdown_rx.borrow() {
            shutdown_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("flowx stop must signal ApiServer shutdown_tx");
    tokio::time::timeout(std::time::Duration::from_secs(3), server_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    // 2b. Verify real `flowx.exe stop --no-wait` exits 0 while the mock API listener is still held open
    //     behind an explicit oneshot barrier (zero wall-clock timing assumptions; exercises the real binary).
    let bin = env!("CARGO_BIN_EXE_flowx");
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let delayed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let delayed_addr = delayed_listener.local_addr().unwrap().to_string();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let delayed_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = delayed_listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.starts_with("POST /api/system/shutdown "),
                    "unexpected stop --no-wait request: {req}"
                );
                let body = format!(
                    r#"{{"ok":true,"stopping":true,"pid":{}}}"#,
                    std::process::id()
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            }
            // 监听器保持绑定直到测试显式释放栅栏：若 `--no-wait` 错误等待端口关闭将直接阻塞失败
            let _ = release_rx.await;
            drop(delayed_listener);
        });
        let out_no_wait = run_bin(
            bin,
            &["--api", &delayed_addr, "--json", "stop", "--no-wait"],
            &[("FLOWX_API", "://poisoned-host-env")],
        )
        .await;
        assert!(
            out_no_wait.status.success(),
            "`flowx.exe stop --no-wait` must exit 0 while API listener is still open: {}",
            String::from_utf8_lossy(&out_no_wait.stderr)
        );
        assert!(out_no_wait.stderr.is_empty());
        let nw_json: Value = serde_json::from_slice(&out_no_wait.stdout).unwrap();
        assert_eq!(nw_json["ok"], Value::Bool(true));
        assert_eq!(nw_json["stopping"], Value::Bool(true));
        // 确认 `flowx.exe stop --no-wait` 退出瞬间模拟服务器监听端口仍处于打开状态
        assert!(
            !delayed_srv.is_finished(),
            "mock listener must still be open when `flowx stop --no-wait` returns"
        );
        let _ = release_tx.send(());
        delayed_srv.await.unwrap();
    }

    // 3. Real `flowx.exe` subprocess checks via isolated `run_bin` (cleaned env, Stdio::null, kill_on_drop, timeout)

    let out_help = run_bin(bin, &["--help"], &[("FLOWX_API", "://poisoned-host-env")]).await;
    assert!(out_help.status.success());
    assert!(out_help.stderr.is_empty());
    let help_text = String::from_utf8_lossy(&out_help.stdout);
    assert!(help_text.contains("--background"));
    assert!(help_text.contains("autostart"));
    assert!(help_text.contains("stop"));

    let out_stop_offline = run_bin(
        bin,
        &["--offline", "--json", "stop"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(out_stop_offline.status.code(), Some(1));
    assert!(out_stop_offline.stderr.is_empty());
    let stop_err_json: Value = serde_json::from_slice(&out_stop_offline.stdout).unwrap();
    assert_eq!(stop_err_json["ok"], Value::Bool(false));

    let out_bad_mode = run_bin(
        bin,
        &[
            "--offline",
            "--json",
            "autostart",
            "enable",
            "--mode",
            "invalid",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(out_bad_mode.status.code(), Some(1));
    assert!(out_bad_mode.stderr.is_empty());
    let mode_err_json: Value = serde_json::from_slice(&out_bad_mode.stdout).unwrap();
    assert_eq!(mode_err_json["ok"], Value::Bool(false));
    assert_eq!(mode_err_json["code"], "ERR_AUTOSTART_INVALID_MODE");
    assert_eq!(mode_err_json["status"], 400);

    // 4. `flowx --background` readiness/failure handshake & live log non-clobbering checks:
    //    Both broken config and occupied daemon port must fail non-zero and leave an existing `flowx.log` untouched.
    struct TempDirGuard(std::path::PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let raw_target_base = std::env::var_os("CARGO_TARGET_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap().join("target"));
    let _ = std::fs::create_dir_all(&raw_target_base);
    let target_root_canon = std::fs::canonicalize(&raw_target_base)
        .or_else(|_| std::fs::canonicalize(std::env::temp_dir()))
        .unwrap();
    let target_root_str = target_root_canon.to_string_lossy();
    let target_root_clean = target_root_str
        .strip_prefix(r"\\?\")
        .filter(|rest| {
            let b = rest.as_bytes();
            b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
        })
        .map(std::path::PathBuf::from)
        .unwrap_or(target_root_canon);
    let local_app_dir = target_root_clean.join(format!(
        "flowx_cli_bg_appdata_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _local_app_guard = TempDirGuard(local_app_dir.clone());
    let logs_dir = local_app_dir.join("FlowX").join("logs");
    std::fs::create_dir_all(&logs_dir).unwrap();
    let sentinel_log = logs_dir.join("flowx.log");
    let prev_log = logs_dir.join("flowx.log.prev");
    let sentinel_content = "LIVE_DAEMON_LOG_SENTINEL_DO_NOT_ROTATE\n";
    std::fs::write(&sentinel_log, sentinel_content).unwrap();
    let local_app_str = local_app_dir.to_string_lossy().to_string();

    // 4a. Corrupt XML config -> `--background` propagates failure (non-zero) and never rotates existing flowx.log
    let bad_cfg_guard = TempConfigGuard::new("flowx_cli_bg_badxml");
    std::fs::write(bad_cfg_guard.path(), "<NotValidFlowXXml").unwrap();
    let bad_cfg_str = bad_cfg_guard.as_str();
    let out_bg_bad = run_bin(
        bin,
        &[
            "serve",
            "--config",
            &bad_cfg_str,
            "--data-dir",
            &local_app_str,
            "--background",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        !out_bg_bad.status.success(),
        "corrupt config under --background must exit non-zero"
    );
    let bg_bad_err = String::from_utf8_lossy(&out_bg_bad.stderr);
    assert!(
        bg_bad_err.contains("Failed to load configuration file"),
        "expected propagated config error, got stderr: {bg_bad_err}"
    );
    assert_eq!(
        std::fs::read_to_string(&sentinel_log).unwrap(),
        sentinel_content,
        "failed --background launch must not clobber live flowx.log"
    );
    assert!(
        !prev_log.exists(),
        "failed --background launch must not rotate flowx.log"
    );

    // 4b. Occupied daemon port (bind 127.0.0.1:40080 if free, or collide with existing listener) ->
    //     `--background` fails fast non-zero and leaves live flowx.log untouched.
    {
        let _port_blocker = tokio::net::TcpListener::bind("127.0.0.1:40080").await.ok();
        let valid_cfg_str = cfg_guard.as_str();
        let out_bg_conflict = run_bin(
            bin,
            &[
                "serve",
                "--config",
                &valid_cfg_str,
                "--data-dir",
                &local_app_str,
                "--no-transparent",
                "--background",
            ],
            &[("FLOWX_API", "://poisoned-host-env")],
        )
        .await;
        assert!(
            !out_bg_conflict.status.success(),
            "port-occupied --background launch must fail non-zero"
        );
        let conflict_stderr = String::from_utf8_lossy(&out_bg_conflict.stderr).to_lowercase();
        assert!(
            conflict_stderr.contains("40080")
                || conflict_stderr.contains("bind")
                || conflict_stderr.contains("address")
                || conflict_stderr.contains("10048")
                || conflict_stderr.contains("in use")
                || conflict_stderr.contains("端口"),
            "port-conflict --background launch must report port bind failure, got stderr: {}",
            String::from_utf8_lossy(&out_bg_conflict.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&sentinel_log).unwrap(),
            sentinel_content,
            "port-conflict --background launch must not clobber live flowx.log"
        );
        assert!(
            !prev_log.exists(),
            "port-conflict --background launch must not rotate flowx.log to .prev"
        );
    }

    // 4c. Happy-path end-to-end `flowx serve --no-transparent --background` -> immediate `flowx status --json` -> `flowx stop --json`
    //     (only when all 3 default daemon ports are currently free on this host; protected by Windows Job Object RAII guard).
    let default_ports_free = {
        let p_dns = std::net::UdpSocket::bind("127.0.0.1:1053").is_ok();
        let p_in = std::net::TcpListener::bind("127.0.0.1:40001").is_ok();
        let p_api = std::net::TcpListener::bind("127.0.0.1:40080").is_ok();
        p_dns && p_in && p_api
    };
    if default_ports_free {
        let valid_cfg_str = cfg_guard.as_str();
        let mut daemon_guard = BackgroundDaemonCleanupGuard::new("127.0.0.1:40080");
        let out_bg_ok = run_bin_with_job(
            bin,
            &[
                "serve",
                "--config",
                &valid_cfg_str,
                "--data-dir",
                &local_app_str,
                "--no-transparent",
                "--background",
            ],
            &[("FLOWX_API", "://poisoned-host-env")],
            daemon_guard.job_handle(),
        )
        .await;
        assert!(
            out_bg_ok.status.success(),
            "happy-path --background launch failed: {}",
            String::from_utf8_lossy(&out_bg_ok.stderr)
        );

        let out_status = run_bin(bin, &["status", "--json"], &[]).await;
        let out_stop = run_bin(bin, &["stop", "--json"], &[]).await;
        if out_stop.status.success() {
            daemon_guard.mark_stopped_cleanly();
        }

        assert!(
            out_status.status.success(),
            "immediate `flowx status --json` after `--background` failed: {}",
            String::from_utf8_lossy(&out_status.stderr)
        );
        let st_json: Value = serde_json::from_slice(&out_status.stdout).unwrap();
        assert_eq!(st_json["mode"], "online");
        assert_eq!(st_json["system"]["background"], Value::Bool(true));
        assert!(
            st_json["system"]["log_path"]
                .as_str()
                .is_some_and(|p| p.ends_with("flowx.log"))
        );

        assert!(
            out_stop.status.success(),
            "`flowx stop --json` failed: {}",
            String::from_utf8_lossy(&out_stop.stderr)
        );
        let stop_json: Value = serde_json::from_slice(&out_stop.stdout).unwrap();
        assert_eq!(stop_json["ok"], Value::Bool(true));
        assert_eq!(stop_json["stopping"], Value::Bool(true));
        assert!(
            stop_json["pid"].as_u64().is_some_and(|p| p > 0),
            "shutdown response must include daemon pid: {stop_json}"
        );

        // `flowx stop` 等待守护进程实际退出后才返回：无需任何额外 sleep，3 个默认端口必须立即可重绑，且日志已刷盘
        drop(
            std::net::UdpSocket::bind("127.0.0.1:1053")
                .expect("DNS port 1053 must be released when `flowx stop` returns"),
        );
        drop(
            std::net::TcpListener::bind("127.0.0.1:40001")
                .expect("Inbound port 40001 must be released when `flowx stop` returns"),
        );
        drop(
            std::net::TcpListener::bind("127.0.0.1:40080")
                .expect("API port 40080 must be released when `flowx stop` returns"),
        );

        assert_eq!(
            std::fs::read_to_string(&prev_log).unwrap(),
            sentinel_content,
            "successful --background startup must rotate prior sentinel log into flowx.log.prev"
        );
        let new_log_content = std::fs::read_to_string(&sentinel_log).unwrap();
        assert!(
            new_log_content.contains("Running in silent background mode"),
            "new flowx.log should record background startup banner: {new_log_content}"
        );
        assert!(
            new_log_content.contains("FlowX core stopped cleanly"),
            "new flowx.log should flush clean shutdown marker before `flowx stop` exits: {new_log_content}"
        );
        drop(daemon_guard);
    } else {
        eprintln!(
            "[tests/cli_integration] Skipping 4c live background daemon end-to-end test because one or more default daemon ports (127.0.0.1:1053 / 40001 / 40080) are currently occupied on this host."
        );
    }
}

#[tokio::test]
async fn test_cli_node_scan_offline_online_and_json_contract() {
    let bin = env!("CARGO_BIN_EXE_flowx");

    // 1. `--help` advertises `node scan`
    let out_help = run_bin(bin, &["--help"], &[("FLOWX_API", "://poisoned-host-env")]).await;
    assert!(out_help.status.success());
    let help_text = String::from_utf8_lossy(&out_help.stdout);
    assert!(
        help_text.contains("node scan"),
        "help output must mention `node scan`: {help_text}"
    );

    // 2. Offline `--json node scan` with a missing config file is strictly read-only and returns valid JSON
    let missing_cfg = TempConfigGuard::new("flowx_cli_node_scan_missing");
    let missing_cfg_str = missing_cfg.as_str();
    assert!(!missing_cfg.path().exists());

    let out_offline_json = run_bin(
        bin,
        &[
            "--config",
            &missing_cfg_str,
            "--offline",
            "--json",
            "node",
            "scan",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        out_offline_json.status.success(),
        "offline `node scan --json` failed: {}",
        String::from_utf8_lossy(&out_offline_json.stderr)
    );
    assert!(
        out_offline_json.stderr.is_empty(),
        "offline `--json node scan` must keep stderr empty: {}",
        String::from_utf8_lossy(&out_offline_json.stderr)
    );
    let offline_resp: flowx::control::DiscoverProxiesResponse =
        serde_json::from_slice(&out_offline_json.stdout)
            .expect("offline `node scan --json` must emit DiscoverProxiesResponse");
    for p in &offline_resp.proxies {
        assert!(
            p.server_addr == format!("127.0.0.1:{}", p.port)
                || p.server_addr == format!("[::1]:{}", p.port),
            "unexpected loopback server_addr: {}",
            p.server_addr
        );
        assert!(!p.suggested_name.is_empty());
    }
    assert!(
        !missing_cfg.path().exists(),
        "offline `node scan` must remain strictly read-only and never create missing XML"
    );

    // 3. Alias `node discover` in human-readable offline mode also succeeds without creating missing XML
    let out_offline_text = run_bin(
        bin,
        &[
            "--config",
            &missing_cfg_str,
            "--offline",
            "node",
            "discover",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        out_offline_text.status.success(),
        "offline `node discover` failed: {}",
        String::from_utf8_lossy(&out_offline_text.stderr)
    );
    let offline_text_stderr = String::from_utf8_lossy(&out_offline_text.stderr);
    assert!(
        offline_text_stderr.is_empty() || offline_text_stderr.starts_with("Warning: "),
        "human-readable `node discover` stderr should be empty or a fallback Warning, got: {offline_text_stderr}"
    );
    assert!(!out_offline_text.stdout.is_empty());
    assert!(!missing_cfg.path().exists());

    // 3b. Existing corrupt XML under offline `node scan` must still fail rather than silently ignoring parse errors
    let corrupt_cfg = TempConfigGuard::new("flowx_cli_node_scan_corrupt");
    std::fs::write(corrupt_cfg.path(), "<BrokenXml").unwrap();
    let corrupt_cfg_str = corrupt_cfg.as_str();
    let out_corrupt = run_bin(
        bin,
        &[
            "--config",
            &corrupt_cfg_str,
            "--offline",
            "--json",
            "node",
            "scan",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(out_corrupt.status.code(), Some(1));
    assert!(out_corrupt.stderr.is_empty());
    let corrupt_json: Value = serde_json::from_slice(&out_corrupt.stdout).unwrap();
    assert_eq!(corrupt_json["ok"], Value::Bool(false));

    // 4. Online `--api <addr> --json node scan` hits live GET /api/nodes/discover and excludes API self port
    let mgr = Arc::new(ConnectionManager::new());
    let re = Arc::new(RuleEngine::new(Vec::new(), Action::Direct));
    let nodes = Arc::new(RwLock::new(HashMap::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = listener.local_addr().unwrap();
    let api_port = api_addr.port();
    let api_addr_str = api_addr.to_string();

    let srv = ApiServer::new(api_addr, mgr, Arc::clone(&re), Arc::clone(&nodes))
        .with_self_ports(vec![api_port, 40001, 1053]);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { srv.run(listener, shutdown_rx).await });

    let out_online_json = run_bin(
        bin,
        &["--api", &api_addr_str, "--json", "node", "scan"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        out_online_json.status.success(),
        "online `node scan --json` failed: {}",
        String::from_utf8_lossy(&out_online_json.stderr)
    );
    assert!(out_online_json.stderr.is_empty());
    let online_resp: flowx::control::DiscoverProxiesResponse =
        serde_json::from_slice(&out_online_json.stdout)
            .expect("online `node scan --json` must emit DiscoverProxiesResponse");
    assert!(
        !online_resp.proxies.iter().any(|p| p.port == api_port),
        "online scan must never return the API server's own port"
    );

    // Online human-readable via in-process run_cli
    run_cli(&[
        "flowx".into(),
        "--api".into(),
        api_addr_str,
        "node".into(),
        "scan".into(),
    ])
    .await
    .unwrap();

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), server_task).await;

    // 5. Explicit `--api` pointing to a closed port MUST fail instead of silently falling back to offline scan
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap().to_string();
    drop(closed_listener);
    let out_explicit_closed = run_bin(
        bin,
        &["--api", &closed_addr, "--json", "node", "scan"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(
        out_explicit_closed.status.code(),
        Some(1),
        "explicit unreachable --api must not silently fall back to offline scan"
    );
    assert!(out_explicit_closed.stderr.is_empty());
    let closed_json: Value = serde_json::from_slice(&out_explicit_closed.stdout).unwrap();
    assert_eq!(closed_json["ok"], Value::Bool(false));

    // 6. Unexpected extra arguments to `node scan` must fail strictly with non-zero JSON error
    let out_bad = run_bin(
        bin,
        &["--offline", "--json", "node", "scan", "--unexpected"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(out_bad.status.code(), Some(1));
    assert!(out_bad.stderr.is_empty());
    let bad_json: Value = serde_json::from_slice(&out_bad.stdout).unwrap();
    assert_eq!(bad_json["ok"], Value::Bool(false));

    // 7. End-to-end CLI plain-text sanitization across `rule add`, `rule list`, `rule move`, `sim`,
    //    and failing `stderr` (`emit_cli_error_and_exit`), verifying positive cleaned output, >18-col
    //    truncation, empty stderr on success, and raw preservation under `--json`.
    let san_cfg = TempConfigGuard::new("flowx_cli_sanitize");
    let san_cfg_str = san_cfg.as_str();
    let hostile_rule_name =
        "\u{0301}\x1b[31m#\u{FE0F}\u{20E3}Evil\u{202E}\u{E0061}LongRuleNameXYZ99";
    let expected_sanitized_name = "[31m#\u{FE0F}\u{20E3}EvilLongRuleNameXYZ99";
    let expected_truncated_18 = "[31m#\u{FE0F}\u{20E3}EvilLongR...";

    let out_add = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "rule",
            "add",
            "--name",
            hostile_rule_name,
            "--target",
            "example.com",
            "--action",
            "Direct",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(
        out_add.status.success(),
        "rule add failed: {}",
        String::from_utf8_lossy(&out_add.stderr)
    );
    assert!(out_add.stderr.is_empty());
    let add_stdout = String::from_utf8_lossy(&out_add.stdout);
    assert!(
        add_stdout.contains(expected_sanitized_name)
            && !add_stdout.contains('\x1b')
            && !add_stdout.contains('\u{202E}')
            && !add_stdout.contains('\u{E0061}')
            && !add_stdout.contains('\u{0301}'),
        "plain-text `rule add` must sanitize control/BiDi/Tag/leading-combining chars: {add_stdout:?}"
    );

    let out_list = run_bin(
        bin,
        &["--config", &san_cfg_str, "--offline", "rule", "list"],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(out_list.status.success());
    assert!(out_list.stderr.is_empty());
    let list_stdout = String::from_utf8_lossy(&out_list.stdout);
    assert!(
        list_stdout.contains(&format!("[ON ] {expected_truncated_18}"))
            && !list_stdout.contains('\x1b')
            && !list_stdout.contains('\u{202E}')
            && !list_stdout.contains('\u{E0061}')
            && !list_stdout.contains('\u{0301}'),
        "plain-text `rule list` must sanitize and truncate >18-col rule name: {list_stdout:?}"
    );

    let out_sim = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "sim",
            "example.com:443",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(out_sim.status.success());
    assert!(out_sim.stderr.is_empty());
    let sim_stdout = String::from_utf8_lossy(&out_sim.stdout);
    assert!(
        sim_stdout.contains(&format!("Matched Rule: {expected_sanitized_name}"))
            && sim_stdout.contains(expected_truncated_18)
            && !sim_stdout.contains('\x1b')
            && !sim_stdout.contains('\u{202E}')
            && !sim_stdout.contains('\u{E0061}')
            && !sim_stdout.contains('\u{0301}'),
        "plain-text `sim` must sanitize summary and truncate >18-col trace cell: {sim_stdout:?}"
    );

    // `rule move` with whitespace/CRLF/Unicode line separators around direction must sanitize stdout into clean single line
    let out_move = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "rule",
            "move",
            "1",
            "\u{0085}\r\nup\r\n\u{2028}",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(out_move.status.success());
    assert!(out_move.stderr.is_empty());
    let move_stdout = String::from_utf8_lossy(&out_move.stdout);
    let move_lines: Vec<&str> = move_stdout.lines().collect();
    assert_eq!(
        move_lines.len(),
        1,
        "rule move output must be single-line: {move_stdout:?}"
    );
    assert!(
        !move_stdout.contains('\r')
            && !move_stdout.contains('\u{0085}')
            && !move_stdout.contains('\u{2028}')
            && move_lines[0].contains("move up (moved="),
        "rule move must print clean sanitized direction without bare CR or line separators: {move_stdout:?}"
    );

    // `--json` preserves original raw rule name untouched across both `rule list` and `sim`
    let out_list_json = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "--json",
            "rule",
            "list",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(out_list_json.status.success());
    assert!(out_list_json.stderr.is_empty());
    let rules_json: Value = serde_json::from_slice(&out_list_json.stdout).unwrap();
    assert!(
        rules_json
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["name"].as_str() == Some(hostile_rule_name)),
        "`rule list --json` must preserve raw rule name: {rules_json}"
    );

    let out_sim_json = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "--json",
            "sim",
            "example.com:443",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert!(out_sim_json.status.success());
    assert!(out_sim_json.stderr.is_empty());
    let sim_json: Value = serde_json::from_slice(&out_sim_json.stdout).unwrap();
    assert_eq!(
        sim_json["matched_rule_name"].as_str(),
        Some(hostile_rule_name),
        "`sim --json` must preserve raw matched_rule_name: {sim_json}"
    );
    assert!(
        sim_json["trace"]
            .as_array()
            .unwrap()
            .iter()
            .any(|step| step["rule_name"].as_str() == Some(hostile_rule_name)),
        "`sim --json` trace must preserve raw rule_name: {sim_json}"
    );

    // Failing CLI command routes through `emit_cli_error_and_exit` and sanitizes `stderr`
    let out_err = run_bin(
        bin,
        &[
            "--config",
            &san_cfg_str,
            "--offline",
            "\x1b[31mBad\u{202E}\u{E0061}Cmd",
        ],
        &[("FLOWX_API", "://poisoned-host-env")],
    )
    .await;
    assert_eq!(out_err.status.code(), Some(1));
    assert!(out_err.stdout.is_empty());
    let err_stderr = String::from_utf8_lossy(&out_err.stderr);
    assert!(
        err_stderr.contains("Error:")
            && err_stderr.contains("[31mBadCmd")
            && !err_stderr.contains('\x1b')
            && !err_stderr.contains('\u{202E}')
            && !err_stderr.contains('\u{E0061}'),
        "failing CLI stderr must sanitize control/BiDi/Tag chars: {err_stderr:?}"
    );
}
