//! Opening a host in another program: a browser, a terminal with SSH, a file manager, a remote
//! desktop client, or a command of the user's own. Values from the network, such as host names,
//! only ever become single arguments: no shell sees them.

use std::path::PathBuf;
use std::process::{Command, Stdio};

use hotaru_scan::Host;
use hotaru_scan::host::Service;

/// One way to open a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub label: String,
    pub kind: Kind,
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Browser,
    Terminal,
    Files,
    RemoteDesktop,
    Custom,
}

/// The built-in actions that fit what `host` has open.
pub fn actions(host: &Host) -> Vec<Action> {
    let ip = hotaru_scan::scope::url_host(host.ip);
    let open = |port| host.open_ports().any(|p| p == port);
    let mut actions = Vec::new();
    for port in host.open_ports() {
        let tls = match host.service(port) {
            Some(Service::Http(http)) => http.tls.is_some(),
            _ if matches!(port, 443 | 8443 | 9443 | 5001 | 8006) => true,
            _ if matches!(
                port,
                80 | 81 | 8000 | 8080 | 8081 | 8123 | 3000 | 5000 | 9000
            ) =>
            {
                false
            }
            _ => continue,
        };
        let scheme = if tls { "https" } else { "http" };
        let url = match (tls, port) {
            (false, 80) | (true, 443) => format!("{scheme}://{ip}/"),
            _ => format!("{scheme}://{ip}:{port}/"),
        };
        actions.push(xdg_open(format!("Web {port}"), Kind::Browser, url));
    }
    if open(22)
        && let Some((program, mut args)) = terminal()
    {
        args.extend(["ssh".to_owned(), hotaru_scan::scope::zoned(host.ip)]);
        actions.push(Action {
            label: "SSH".to_owned(),
            kind: Kind::Terminal,
            program,
            args,
        });
    }
    if open(445) || open(139) {
        actions.push(xdg_open("Files (SMB)", Kind::Files, format!("smb://{ip}/")));
    }
    if open(3389) {
        actions.push(xdg_open(
            "Remote desktop",
            Kind::RemoteDesktop,
            format!("rdp://{ip}"),
        ));
    }
    if let Some(port) = [5900, 5901].into_iter().find(|port| open(*port)) {
        actions.push(xdg_open(
            "VNC",
            Kind::RemoteDesktop,
            format!("vnc://{ip}:{port}"),
        ));
    }
    actions
}

fn xdg_open(label: impl Into<String>, kind: Kind, url: String) -> Action {
    Action {
        label: label.into(),
        kind,
        program: "xdg-open".to_owned(),
        args: vec![url],
    }
}

/// The user's own command for `host`, split like a shell would split it, with placeholders
/// filled in per argument.
pub fn custom(name: &str, template: &str, host: &Host) -> Option<Action> {
    let words = split(template)?;
    // The program is the user's own; values from the network only ever fill arguments.
    if words.first()?.contains('{') {
        return None;
    }
    let port = host
        .open_ports()
        .next()
        .map(|port| port.to_string())
        .unwrap_or_default();
    // A device may call itself `-oProxyCommand=…`; a leading dash must not turn its name into
    // an option of the user's command.
    let ip = hotaru_scan::scope::zoned(host.ip);
    let host_name = host
        .name()
        .map(|name| name.trim_start_matches(['-', ' ']))
        .filter(|name| !name.is_empty())
        .unwrap_or(&ip);
    let fill = |word: &str| {
        word.replace("{ip}", &ip)
            .replace("{hostname}", host_name)
            .replace(
                "{mac}",
                &host.mac.map(|mac| mac.to_string()).unwrap_or_default(),
            )
            .replace("{port}", &port)
    };
    let mut words = words.iter().map(|word| fill(word));
    Some(Action {
        label: name.to_owned(),
        kind: Kind::Custom,
        program: words.next()?,
        args: words.collect(),
    })
}

/// Splits a command line on white space, keeping quoted parts together.
fn split(command: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for c in command.chars() {
        match (quote, c) {
            (Some(open), c) if c == open => quote = None,
            (Some(_), c) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if started {
        words.push(word);
    }
    (!words.is_empty()).then_some(words)
}

/// Starts `action` without waiting for it.
pub fn run(action: &Action) -> Result<(), String> {
    Command::new(&action.program)
        .args(&action.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("cannot start {}: {error}", action.program))
}

/// Opens a web page, such as release notes.
pub fn url(url: &str) -> Result<(), String> {
    run(&xdg_open("", Kind::Browser, url.to_owned()))
}

/// A terminal that runs a command given after its arguments.
fn terminal() -> Option<(String, Vec<String>)> {
    const TERMINALS: &[(&str, &[&str])] = &[
        ("xdg-terminal-exec", &[]),
        ("kgx", &["--"]),
        ("gnome-terminal", &["--"]),
        ("ptyxis", &["--"]),
        ("konsole", &["-e"]),
        ("kitty", &[]),
        ("alacritty", &["-e"]),
        ("foot", &[]),
        ("wezterm", &["start", "--"]),
        ("xfce4-terminal", &["-x"]),
        ("tilix", &["-e"]),
        ("xterm", &["-e"]),
    ];
    TERMINALS.iter().find_map(|(program, args)| {
        on_path(program).map(|_| {
            (
                (*program).to_owned(),
                args.iter().map(|arg| (*arg).to_owned()).collect(),
            )
        })
    })
}

fn on_path(program: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(program))
            .find(|path| path.is_file())
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use hotaru_scan::HostPatch;
    use hotaru_scan::host::Http;

    use super::*;

    fn host(ports: &[u16]) -> Host {
        let mut host = Host::new(Ipv4Addr::new(192, 168, 1, 7));
        host.apply(HostPatch::Ports {
            open: ports.to_vec(),
            filtered: vec![],
        });
        host
    }

    #[test]
    fn web_ports_open_in_the_browser_with_the_right_scheme() {
        let mut host = host(&[80, 8443, 9999]);
        host.apply(HostPatch::Service {
            port: 9999,
            service: Service::Http(Http::default()),
        });
        let urls: Vec<_> = actions(&host)
            .into_iter()
            .filter(|action| action.kind == Kind::Browser)
            .map(|action| action.args[0].clone())
            .collect();
        assert_eq!(
            urls,
            [
                "http://192.168.1.7/",
                "https://192.168.1.7:8443/",
                "http://192.168.1.7:9999/"
            ]
        );
    }

    #[test]
    fn file_sharing_and_remote_desktops_are_offered() {
        let labels: Vec<_> = actions(&host(&[445, 3389, 5900]))
            .into_iter()
            .map(|action| action.label)
            .collect();
        assert_eq!(labels, ["Files (SMB)", "Remote desktop", "VNC"]);
        assert!(actions(&host(&[])).is_empty());
    }

    #[test]
    fn custom_commands_fill_each_argument_alone() {
        let mut host = host(&[22]);
        host.apply(HostPatch::Hostname("evil; rm -rf ~".to_owned()));
        let action = custom("Ping", "ping -c 3 '{hostname}' {ip}", &host).unwrap();
        assert_eq!(action.program, "ping");
        assert_eq!(action.args, ["-c", "3", "evil; rm -rf ~", "192.168.1.7"]);
        assert_eq!(custom("Empty", "  ", &host), None);
        assert_eq!(custom("Program", "{hostname} --help", &host), None);
        host.apply(HostPatch::Hostname(
            "-oProxyCommand=touch /tmp/x".to_owned(),
        ));
        let ssh = custom("SSH", "ssh {hostname}", &host).unwrap();
        assert_eq!(ssh.args, ["oProxyCommand=touch /tmp/x"]);
        assert_eq!(custom("Open quote", "ssh 'x", &host), None);
    }

    #[test]
    fn splitting_keeps_quotes_and_empty_words() {
        assert_eq!(split(r#"a "b c" '' d"#).unwrap(), ["a", "b c", "", "d"]);
    }
}
