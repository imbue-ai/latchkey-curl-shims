#![cfg(unix)]
//! End-to-end check of the router's exec path, which the unit tests
//! cannot reach: a marked invocation execs the `curl-impersonate`
//! sibling with the impersonation flags in front and our headers
//! stripped, an unmarked one execs the `curl` on PATH untouched, and one
//! whose desktop-proxy rules name a connected desktop execs that `curl`
//! against that desktop's gateway. Both targets are fake scripts that
//! print their argv, and the config file they were handed if any.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

const ROUTER: &str = env!("CARGO_BIN_EXE_latchkey-curl-router");

/// Held while a sandbox's executables are written, and while a child is
/// spawned. Spawning shares every open descriptor with a forked copy of
/// this process until it execs, a binary another process holds open for
/// writing cannot be exec'd (`ETXTBSY`), and the tests run in parallel:
/// without this, one test's copy of the router races another's spawn.
static EXECUTABLES: Mutex<()> = Mutex::new(());

/// A child of the router, run without a sandbox being written under it.
fn output(command: &mut Command) -> Output {
    let _executables = EXECUTABLES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    command.output().unwrap()
}

fn write_fake(dir: &Path, name: &str, banner: &str) {
    let path = dir.join(name);
    fs::write(
        &path,
        format!(
            "#!/bin/sh\necho \"{banner}\"\nprintf '%s\\n' \"$@\"\n\
             while [ $# -gt 0 ]; do if [ \"$1\" = --config ]; then cat \"$2\"; fi; shift; done\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A fresh directory holding a copy of the router next to fake
/// `curl-impersonate` and `curl` scripts. The router resolves
/// its impersonator as a sibling of its own canonical path, so the copy
/// is what makes the fake visible to it.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let _executables = EXECUTABLES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "latchkey-curl-router-exec-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::copy(ROUTER, dir.join("latchkey-curl-router")).unwrap();
        write_fake(&dir, "curl-impersonate", "impersonator");
        write_fake(&dir, "curl", "system-curl");
        Self { dir }
    }

    fn router(&self) -> Command {
        let mut command = Command::new(self.dir.join("latchkey-curl-router"));
        command.env_remove("DATALIB_IMPERSONATE_PROFILE");
        command.env_remove("LATCHKEY_DESKTOP_PROXY_CONFIG");
        command.env_remove("LATCHKEY_GATEWAY_LISTEN_PASSWORD");
        // Never the real one: a desktop connected to the machine running
        // the tests must not be where a test request goes.
        command.env("LATCHKEY_EXTENSION_DEVICES_DIR", self.devices_dir());
        command
    }

    /// The sandbox's own device-records directory, created on first use.
    fn devices_dir(&self) -> PathBuf {
        let dir = self.dir.join("devices");
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A device record for a desktop that last sent a keepalive `age`
    /// seconds ago.
    fn write_device_record(&self, device_id: &str, json: &str, age: Duration) -> PathBuf {
        let path = self.devices_dir().join(format!("{device_id}.json"));
        fs::write(&path, json).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
        path
    }

    /// A router whose PATH starts with the sandbox, so the fake `curl`
    /// is the system curl it finds.
    fn router_with_fake_system_curl(&self) -> Command {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut dirs = vec![self.dir.clone()];
        dirs.extend(std::env::split_paths(&path));
        let mut command = self.router();
        command.env("PATH", std::env::join_paths(dirs).unwrap());
        command
    }

    fn write_file(&self, name: &str, content: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn write_desktop_proxy_config(&self, name: &str, json: &str) -> PathBuf {
        self.write_file(name, json)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn run(command: &mut Command) -> Vec<String> {
    let output = output(command);
    assert!(
        output.status.success(),
        "router failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

fn lines(tokens: &[&str]) -> Vec<String> {
    tokens.iter().map(|t| t.to_string()).collect()
}

#[test]
fn marked_invocation_execs_the_impersonator_with_the_explicit_profile() {
    let sandbox = Sandbox::new("explicit-profile");
    let got = run(sandbox
        .router()
        .env("DATALIB_IMPERSONATE_PROFILE", "chrome131")
        .args([
            "-sS",
            "-H",
            "User-Agent: curl/8.7.1",
            "-H",
            "X-Imbue-Impersonate: 1",
            "-H",
            "Accept: */*",
            "https://example.com/",
        ]));
    assert_eq!(
        got,
        lines(&[
            "impersonator",
            "--impersonate",
            "chrome131",
            "-sS",
            "-H",
            "Accept: */*",
            "https://example.com/",
        ])
    );
}

#[test]
fn marked_invocation_execs_the_impersonator_with_the_default_profile() {
    let sandbox = Sandbox::new("default-profile");
    let got = run(sandbox
        .router()
        .args(["-H", "X-Imbue-Impersonate;", "https://example.com/"]));
    assert_eq!(
        got,
        lines(&[
            "impersonator",
            "--impersonate",
            "chrome150",
            "https://example.com/",
        ])
    );
}

#[test]
fn unmarked_invocation_execs_the_curl_on_path_without_the_matched_service_header() {
    let sandbox = Sandbox::new("system-curl");
    let got = run(sandbox.router_with_fake_system_curl().args([
        "-H",
        "X-Latchkey-Matched-Service: slack",
        "-sS",
        "-H",
        "User-Agent: curl/8.7.1",
        "https://example.com/",
    ]));
    assert_eq!(
        got,
        lines(&[
            "system-curl",
            "-sS",
            "-H",
            "User-Agent: curl/8.7.1",
            "https://example.com/",
        ])
    );
}

#[test]
fn request_matching_the_desktop_proxy_config_execs_the_system_curl_against_the_gateway() {
    let sandbox = Sandbox::new("desktop-proxy");
    let config = sandbox.write_desktop_proxy_config(
        "desktop-proxy.json",
        r#"{"slack": true, "claude-ai": false}"#,
    );
    // Two desktops are connected; the one that sent a keepalive most
    // recently is where the request goes, secrets and all.
    sandbox.write_device_record(
        "mac-at-the-office",
        r#"{"port": 40001, "gateway_password": "office", "permissions_override": "office.jwt"}"#,
        Duration::from_secs(90),
    );
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002, "gateway_password": "hunter2", "permissions_override": "override.jwt"}"#,
        Duration::from_secs(20),
    );
    let got = run(sandbox
        .router_with_fake_system_curl()
        .env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config)
        // The password the gateway running the router listens with is not
        // the desktop's, and must not be the one sent.
        .env("LATCHKEY_GATEWAY_LISTEN_PASSWORD", "the-machines-own")
        .args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "-sS",
            "-H",
            "X-Imbue-Impersonate: 1",
            "https://slack.com/api/users.list",
        ]));
    assert_eq!(
        got,
        lines(&[
            "system-curl",
            "-H",
            "X-Latchkey-Gateway-No-Credentials: 1",
            "-H",
            "X-Latchkey-Gateway-Password: hunter2",
            "-H",
            "X-Latchkey-Gateway-Permissions-Override: override.jwt",
            "-sS",
            "-H",
            "X-Imbue-Impersonate: 1",
            "http://127.0.0.1:40002/gateway/https://slack.com/api/users.list",
        ])
    );

    // A desktop whose record asks for no secrets gets none: once the
    // laptop's record is gone, the office desktop is the one the old
    // config's `true` — whichever desktop is connected — picks.
    fs::remove_file(sandbox.devices_dir().join("laptop-at-home.json")).unwrap();
    sandbox.write_device_record(
        "mac-at-the-office",
        r#"{"port": 40001, "gateway_password": null}"#,
        Duration::from_secs(30),
    );
    let got = run(sandbox
        .router_with_fake_system_curl()
        .env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config)
        .args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "https://slack.com/api/users.list",
        ]));
    assert_eq!(
        got,
        lines(&[
            "system-curl",
            "-H",
            "X-Latchkey-Gateway-No-Credentials: 1",
            "http://127.0.0.1:40001/gateway/https://slack.com/api/users.list",
        ])
    );

    // A service under a falsy key, a service under no key, and a request
    // latchkey matched to no service are routed as if there were no config:
    // these carry the marker, so they impersonate. Latchkey's header is
    // dropped on that route too.
    for matched_service_header in [
        Some("X-Latchkey-Matched-Service: claude-ai"),
        Some("X-Latchkey-Matched-Service: github"),
        None,
    ] {
        let mut command = sandbox.router_with_fake_system_curl();
        command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config);
        if let Some(header) = matched_service_header {
            command.args(["-H", header]);
        }
        let got = run(command.args([
            "-H",
            "X-Imbue-Impersonate: 1",
            "https://slack.com/api/users.list",
        ]));
        assert_eq!(
            got[0], "impersonator",
            "{matched_service_header:?}: {got:?}"
        );
        assert!(
            !got.iter()
                .any(|line| line.contains("X-Latchkey-Matched-Service")),
            "{matched_service_header:?}: {got:?}"
        );
    }
}

#[test]
fn desktop_proxy_config_that_cannot_be_used_is_an_error_not_a_direct_request() {
    let sandbox = Sandbox::new("desktop-proxy-errors");
    let malformed = sandbox.write_desktop_proxy_config("malformed.json", r#"["slack"]"#);
    let missing = sandbox.dir.join("does-not-exist.json");
    for (config, needle) in [
        (malformed, "expected a JSON object"),
        (missing, "cannot read"),
    ] {
        let mut command = sandbox.router_with_fake_system_curl();
        command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config).args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "https://slack.com/api/users.list",
        ]);
        let output = output(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{config:?}: {stderr}");
        assert!(stderr.contains(needle), "{config:?}: {stderr}");
        assert!(
            output.stdout.is_empty(),
            "{config:?}: nothing should have been exec'd"
        );
    }
}

/// A matched request with no desktop to send it to fails, whichever way
/// the desktop is missing: no records at all, no directory, or a record
/// that cannot name a gateway or hold its secret.
#[test]
fn desktop_that_cannot_be_reached_is_an_error_not_a_direct_request() {
    /// One way for the desktop to be missing: the record to write (with
    /// the age of its last keepalive), an env var to set, and what the
    /// router must say about it.
    struct Case {
        name: &'static str,
        record: Option<(&'static str, u64)>,
        env: Option<(&'static str, String)>,
        needle: &'static str,
    }
    let sandbox = Sandbox::new("desktop-errors");
    let config = sandbox.write_desktop_proxy_config("matched.json", r#"{"slack": true}"#);
    let no_such_dir = sandbox.dir.join("no-such-devices");
    let cases = [
        Case {
            name: "no records",
            record: None,
            env: None,
            needle: "no desktop is connected",
        },
        Case {
            name: "no directory",
            record: None,
            env: Some((
                "LATCHKEY_EXTENSION_DEVICES_DIR",
                no_such_dir.to_str().unwrap().to_string(),
            )),
            needle: "no desktop is connected",
        },
        Case {
            name: "record without a port",
            record: Some((r#"{"gateway_password": "x"}"#, 10)),
            env: None,
            needle: "missing field `port`",
        },
        Case {
            name: "record that is not JSON",
            record: Some(("{", 10)),
            env: None,
            needle: "not a device record",
        },
        Case {
            name: "record with an empty password",
            record: Some((r#"{"port": 40001, "gateway_password": ""}"#, 10)),
            env: None,
            needle: "\"gateway_password\"",
        },
        Case {
            name: "record with a non-string permissions override",
            record: Some((r#"{"port": 40001, "permissions_override": 7}"#, 10)),
            env: None,
            needle: "\"permissions_override\"",
        },
    ];
    for case in cases {
        if let Some((json, age)) = case.record {
            sandbox.write_device_record("desktop", json, Duration::from_secs(age));
        }
        let mut command = sandbox.router_with_fake_system_curl();
        if let Some((name, value)) = case.env {
            command.env(name, value);
        }
        command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config).args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "https://slack.com/api/users.list",
        ]);
        let output = output(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let name = case.name;
        assert_eq!(output.status.code(), Some(2), "{name}: {stderr}");
        assert!(stderr.contains(case.needle), "{name}: {stderr}");
        assert!(
            output.stdout.is_empty(),
            "{name}: nothing should have been exec'd"
        );
        let _ = fs::remove_dir_all(sandbox.devices_dir());
    }
}

/// The rules are tried in order: the first desktop among them that is
/// still sending keepalives carries the request, and `self` at the end
/// lets it out from this machine when none of them is. A service the
/// config says nothing about gets that implicit `[self]` without having
/// to write it.
#[test]
fn rules_are_tried_in_order_and_self_lets_the_request_out_from_here() {
    let sandbox = Sandbox::new("rule-order");
    let config = sandbox.write_desktop_proxy_config(
        "rules.json",
        r#"{
            "slack": ["mac-at-the-office", "laptop-at-home", "self"],
            "github": ["mac-at-the-office"]
        }"#,
    );
    // The office mac stopped sending keepalives a quarter of an hour ago,
    // so its rule is passed over rather than tried.
    sandbox.write_device_record(
        "mac-at-the-office",
        r#"{"port": 40001}"#,
        Duration::from_secs(900),
    );
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002, "gateway_password": "hunter2"}"#,
        Duration::from_secs(20),
    );
    let slack = |sandbox: &Sandbox| {
        let mut command = sandbox.router_with_fake_system_curl();
        command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config);
        command.args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "-sS",
            "https://slack.com/api/users.list",
        ]);
        command
    };
    assert_eq!(
        run(&mut slack(&sandbox)),
        lines(&[
            "system-curl",
            "-H",
            "X-Latchkey-Gateway-No-Credentials: 1",
            "-H",
            "X-Latchkey-Gateway-Password: hunter2",
            "-sS",
            "http://127.0.0.1:40002/gateway/https://slack.com/api/users.list",
        ])
    );

    // With the laptop gone too, no rule but `self` is left: the request
    // goes out from here, as an unproxied one always has.
    fs::remove_file(sandbox.devices_dir().join("laptop-at-home.json")).unwrap();
    assert_eq!(
        run(&mut slack(&sandbox)),
        lines(&["system-curl", "-sS", "https://slack.com/api/users.list"])
    );

    // A service whose only rule is a desktop that stopped sending
    // keepalives has nowhere to send it.
    let mut command = sandbox.router_with_fake_system_curl();
    command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config).args([
        "-H",
        "X-Latchkey-Matched-Service: github",
        "https://api.github.com/user",
    ]);
    let output = output(&mut command);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("no desktop is connected"), "{stderr}");
    assert!(output.stdout.is_empty(), "nothing should have been exec'd");

    // A service the config does not name at all is `[self]`, however
    // many desktops are connected.
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002}"#,
        Duration::from_secs(5),
    );
    let got = run(sandbox
        .router_with_fake_system_curl()
        .env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config)
        .args([
            "-H",
            "X-Latchkey-Matched-Service: linear",
            "https://api.linear.app/graphql",
        ]));
    assert_eq!(
        got,
        lines(&["system-curl", "https://api.linear.app/graphql"])
    );
}

/// A caller may name the desktop itself, within what the service's rules
/// admit. The header is ours: it reaches neither the desktop gateway nor
/// the third party.
#[test]
fn the_device_header_picks_the_desktop_and_is_dropped() {
    let sandbox = Sandbox::new("device-header");
    let config = sandbox.write_desktop_proxy_config(
        "rules.json",
        r#"{"slack": ["laptop-at-home", "mac-at-the-office"]}"#,
    );
    sandbox.write_device_record(
        "mac-at-the-office",
        r#"{"port": 40001, "gateway_password": "office"}"#,
        Duration::from_secs(60),
    );
    // The laptop is the one the rules would have chosen.
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002, "gateway_password": "hunter2"}"#,
        Duration::from_secs(5),
    );
    let got = run(sandbox
        .router_with_fake_system_curl()
        .env("LATCHKEY_DESKTOP_PROXY_CONFIG", &config)
        .args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "-H",
            "X-Latchkey-Device: mac-at-the-office",
            "-sS",
            "https://slack.com/api/users.list",
        ]));
    assert_eq!(
        got,
        lines(&[
            "system-curl",
            "-H",
            "X-Latchkey-Gateway-No-Credentials: 1",
            "-H",
            "X-Latchkey-Gateway-Password: office",
            "-sS",
            "http://127.0.0.1:40001/gateway/https://slack.com/api/users.list",
        ])
    );
}

/// The header picks among the desktops the rules allow; it does not add
/// one. A device no rule admits, a value that is not the id of a device
/// with a record here, and a request with no rules that allow a desktop
/// at all are all refused rather than sent somewhere else.
#[test]
fn a_device_header_the_rules_do_not_allow_is_refused() {
    struct Case {
        name: &'static str,
        config: Option<&'static str>,
        device: &'static str,
        needle: &'static str,
    }
    let sandbox = Sandbox::new("device-header-refused");
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002}"#,
        Duration::from_secs(5),
    );
    let cases = [
        Case {
            name: "a desktop these rules never allow",
            config: Some(r#"{"slack": ["mac-at-the-office", "self"]}"#),
            device: "laptop-at-home",
            needle: "is not a desktop these rules allow",
        },
        Case {
            name: "a service that goes out from here",
            config: Some(r#"{"slack": ["self"]}"#),
            device: "laptop-at-home",
            needle: "is not a desktop these rules allow",
        },
        Case {
            name: "no config at all",
            config: None,
            device: "laptop-at-home",
            needle: "is not a desktop these rules allow",
        },
        // The old config's truthy value admits any device, so these get
        // as far as the lookup and are refused for naming no device with
        // a record here.
        Case {
            name: "a wildcard",
            config: Some(r#"{"slack": true}"#),
            device: "*",
            needle: "is not the id of a known device",
        },
        Case {
            name: "a list of device ids",
            config: Some(r#"{"slack": true}"#),
            device: "laptop-at-home,mac-at-the-office",
            needle: "is not the id of a known device",
        },
        Case {
            name: "a desktop with no record here",
            config: Some(r#"{"slack": true}"#),
            device: "mac-at-the-office",
            needle: "is not the id of a known device",
        },
    ];
    for case in cases {
        let mut command = sandbox.router_with_fake_system_curl();
        if let Some(config) = case.config {
            let path = sandbox.write_desktop_proxy_config("rules.json", config);
            command.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &path);
        }
        command.args([
            "-H",
            "X-Latchkey-Matched-Service: slack",
            "-H",
            &format!("X-Latchkey-Device: {}", case.device),
            "https://slack.com/api/users.list",
        ]);
        let output = output(&mut command);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let name = case.name;
        assert_eq!(output.status.code(), Some(2), "{name}: {stderr}");
        assert!(stderr.contains(case.needle), "{name}: {stderr}");
        assert!(
            output.stdout.is_empty(),
            "{name}: nothing should have been exec'd"
        );
    }
}

#[test]
fn the_marker_value_names_the_profile_over_the_environment() {
    let sandbox = Sandbox::new("marker-profile");
    let got = run(sandbox
        .router()
        .env("DATALIB_IMPERSONATE_PROFILE", "chrome131")
        .args([
            "-H",
            "X-Imbue-Impersonate: firefox147",
            "https://example.com/",
        ]));
    assert_eq!(
        got,
        lines(&[
            "impersonator",
            "--impersonate",
            "firefox147",
            "https://example.com/",
        ])
    );
}

/// What the latchkey gateway forwards from a `latchkey curl --compressed`
/// client: its `Accept-Encoding` and `User-Agent` go, so the profile's
/// stand; `Accept` and the credentials stay.
#[test]
fn marked_invocation_keeps_only_the_callers_request_headers() {
    let sandbox = Sandbox::new("strip-identity-headers");
    let got = run(sandbox.router().args([
        "-sS",
        "-H",
        "User-Agent: curl/8.14.1",
        "-H",
        "Accept-Encoding: deflate, gzip, br, zstd",
        "-H",
        "Accept: application/json",
        "-H",
        "Authorization: Bearer xoxb-token",
        "-H",
        "X-Imbue-Impersonate: 1",
        "https://slack.com/api/auth.test",
    ]));
    assert_eq!(
        got,
        lines(&[
            "impersonator",
            "--impersonate",
            "chrome150",
            "-sS",
            "-H",
            "Accept: application/json",
            "-H",
            "Authorization: Bearer xoxb-token",
            "https://slack.com/api/auth.test",
        ])
    );
}

/// What a fake curl printed for a concealed invocation: its banner, the
/// arguments in front of the config file, and the file's lines. The
/// descriptor the file arrives on is the router's to pick.
fn concealed(got: &[String]) -> (Vec<String>, Vec<String>) {
    let config_flag = got
        .iter()
        .position(|line| line == "--config")
        .unwrap_or_else(|| panic!("no --config in {got:?}"));
    assert!(
        got[config_flag + 1].starts_with("/dev/fd/"),
        "the config file is not an inherited descriptor: {got:?}"
    );
    (got[..config_flag].to_vec(), got[config_flag + 2..].to_vec())
}

/// Latchkey's concealed invocation: the arguments in a file the router
/// inherits on descriptor 3, with nothing on the command line but where
/// to find them.
fn with_config_on_descriptor_3(command: &Command, config: &Path, leading: &[&str]) -> Command {
    let mut shell = Command::new("sh");
    shell
        .arg("-c")
        .arg(r#"config="$1"; shift; exec "$@" --config /dev/fd/3 3< "$config""#)
        .arg("sh")
        .arg(config)
        .arg(command.get_program())
        .args(leading);
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => shell.env(name, value),
            None => shell.env_remove(name),
        };
    }
    shell
}

#[test]
fn concealed_marked_invocation_execs_the_impersonator_with_concealed_arguments() {
    let sandbox = Sandbox::new("concealed-marked");
    let config = sandbox.write_file(
        "config",
        concat!(
            "-sS\n",
            "-H \"User-Agent: curl/8.7.1\"\n",
            "-H \"X-Imbue-Impersonate: chrome131\"\n",
            "-H \"Authorization: Bearer a \\\"quoted\\\" token\"\n",
            "-d \"{\\\"text\\\": \\\"two\\nlines\\\"}\"\n",
            "url = \"https://example.com/\"\n",
        ),
    );
    let got = run(&mut with_config_on_descriptor_3(
        &sandbox.router(),
        &config,
        &["-q"],
    ));
    let (arguments, written) = concealed(&got);
    // curl honors -q only as its first argument.
    assert_eq!(arguments, lines(&["impersonator", "-q"]));
    assert_eq!(
        written,
        lines(&[
            "--impersonate \"chrome131\"",
            "-sS",
            "-H \"Authorization: Bearer a \\\"quoted\\\" token\"",
            "-d \"{\\\"text\\\": \\\"two\\nlines\\\"}\"",
            "--url \"https://example.com/\"",
        ])
    );
}

#[test]
fn concealed_unmarked_invocation_execs_the_curl_on_path_without_our_headers() {
    let sandbox = Sandbox::new("concealed-system-curl");
    let config = sandbox.write_file(
        "config",
        concat!(
            "-H \"X-Latchkey-Matched-Service: slack\"\n",
            "-sS\n",
            "-H \"Accept: */*\"\n",
            "url = \"https://example.com/\"\n",
        ),
    );
    let got = run(&mut with_config_on_descriptor_3(
        &sandbox.router_with_fake_system_curl(),
        &config,
        &[],
    ));
    let (arguments, written) = concealed(&got);
    assert_eq!(arguments, lines(&["system-curl"]));
    assert_eq!(
        written,
        lines(&[
            "-sS",
            "-H \"Accept: */*\"",
            "--url \"https://example.com/\"",
        ])
    );
}

#[test]
fn concealed_request_matching_the_desktop_proxy_config_goes_to_the_gateway_concealed() {
    let sandbox = Sandbox::new("concealed-desktop-proxy");
    let rules = sandbox.write_desktop_proxy_config("desktop-proxy.json", r#"{"slack": true}"#);
    sandbox.write_device_record(
        "laptop-at-home",
        r#"{"port": 40002, "gateway_password": "hunter2", "permissions_override": "override.jwt"}"#,
        Duration::from_secs(20),
    );
    let config = sandbox.write_file(
        "config",
        concat!(
            "-H \"X-Latchkey-Matched-Service: slack\"\n",
            "-sS\n",
            "-H \"X-Imbue-Impersonate: 1\"\n",
            "--data-binary \"@-\"\n",
            "url = \"https://slack.com/api/users.list\"\n",
        ),
    );
    let mut router = sandbox.router_with_fake_system_curl();
    router.env("LATCHKEY_DESKTOP_PROXY_CONFIG", &rules);
    let got = run(&mut with_config_on_descriptor_3(&router, &config, &[]));
    let (arguments, written) = concealed(&got);
    // The desktop's secrets are in the file with the caller's, not on the
    // command line.
    assert_eq!(arguments, lines(&["system-curl"]));
    assert_eq!(
        written,
        lines(&[
            "-H \"X-Latchkey-Gateway-No-Credentials: 1\"",
            "-H \"X-Latchkey-Gateway-Password: hunter2\"",
            "-H \"X-Latchkey-Gateway-Permissions-Override: override.jwt\"",
            "-sS",
            "-H \"X-Imbue-Impersonate: 1\"",
            "--data-binary \"@-\"",
            "--url \"http://127.0.0.1:40002/gateway/https://slack.com/api/users.list\"",
        ])
    );
}

#[test]
fn concealed_invocation_whose_config_file_cannot_be_read_is_an_error() {
    let sandbox = Sandbox::new("concealed-unreadable");
    let missing = sandbox.dir.join("no-such-config");
    let output = output(
        sandbox
            .router_with_fake_system_curl()
            .arg("--config")
            .arg(&missing),
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("cannot read the config file"), "{stderr}");
    assert!(output.stdout.is_empty(), "nothing should have been exec'd");
}
