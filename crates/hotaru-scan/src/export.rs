//! Writing scan results as CSV, JSON, aligned text or a plain `ip:port` list.

use serde::Serialize;
use std::fmt::Write as _;
use std::io::{self, Write};

use crate::device::{self, Kind, Known};
use crate::host::Host;
use crate::ports;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    Csv,
    Json,
    Text,
    /// One `ip:port` line per open port, for other tools.
    IpPort,
}

impl Format {
    pub const ALL: [Format; 4] = [Format::Csv, Format::Json, Format::Text, Format::IpPort];

    pub fn extension(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Json => "json",
            Format::Text | Format::IpPort => "txt",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Format::Csv => "CSV",
            Format::Json => "JSON",
            Format::Text => "Text",
            Format::IpPort => "IP:port list",
        }
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// A host with the guesses made about it, as exported.
#[derive(Debug, Serialize)]
struct Exported<'a> {
    #[serde(flatten)]
    host: &'a Host,
    name: Option<&'a str>,
    kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

/// One host and what the user called it, ready to export.
#[derive(Debug, Clone, Copy)]
pub struct Row<'a> {
    pub host: &'a Host,
    pub label: Option<&'a str>,
}

pub fn write(
    rows: &[Row<'_>],
    format: Format,
    known: &Known,
    out: &mut impl Write,
) -> io::Result<()> {
    match format {
        Format::Csv => csv(rows, known, out),
        Format::Json => {
            let exported: Vec<_> = rows
                .iter()
                .map(|row| Exported {
                    host: row.host,
                    name: row.host.name(),
                    kind: device::classify(row.host, known),
                    label: row.label,
                })
                .collect();
            serde_json::to_writer_pretty(&mut *out, &exported)?;
            writeln!(out)
        }
        Format::Text => text(rows, known, out),
        Format::IpPort => {
            for row in rows {
                for port in row.host.open_ports() {
                    writeln!(out, "{}", crate::scope::socket(row.host.ip, port))?;
                }
            }
            Ok(())
        }
    }
}

const COLUMNS: [&str; 13] = [
    "IP",
    "Status",
    "Name",
    "Label",
    "Hostname",
    "MAC",
    "Vendor",
    "Type",
    "Model",
    "Ping (ms)",
    "Loss",
    "TTL",
    "Open ports",
];

fn cells(row: &Row<'_>, known: &Known) -> [String; 15] {
    let host = row.host;
    let ping = host.ping.filter(|ping| ping.received > 0);
    [
        host.ip.to_string(),
        if host.alive { "up" } else { "down" }.to_owned(),
        host.name().unwrap_or_default().to_owned(),
        row.label.unwrap_or_default().to_owned(),
        host.hostname.clone().unwrap_or_default(),
        host.mac.map(|mac| mac.to_string()).unwrap_or_default(),
        host.vendor.clone().unwrap_or_default(),
        match device::classify(host, known) {
            Kind::Unknown => String::new(),
            kind => kind.label().to_owned(),
        },
        host.model().unwrap_or_default(),
        ping.map(|ping| format!("{:.1}", ping.rtt_ms))
            .unwrap_or_default(),
        host.ping
            .map(|ping| format!("{:.0}%", ping.loss() * 100.0))
            .unwrap_or_default(),
        ping.and_then(|ping| ping.ttl)
            .map(|ttl| ttl.to_string())
            .unwrap_or_default(),
        host.open_ports()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        host.open
            .iter()
            .filter_map(|open| {
                Some(format!(
                    "{}: {}",
                    open.port,
                    open.service.as_ref()?.summary()
                ))
            })
            .collect::<Vec<_>>()
            .join("; "),
        ipv6(host),
    ]
}

/// The device's other IPv6 addresses, separated by spaces.
fn ipv6(host: &Host) -> String {
    host.ipv6
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn csv(rows: &[Row<'_>], known: &Known, out: &mut impl Write) -> io::Result<()> {
    let mut writer = ::csv::Writer::from_writer(out);
    let mut header = COLUMNS.to_vec();
    header.extend(["Services", "IPv6"]);
    writer.write_record(&header)?;
    for row in rows {
        writer.write_record(cells(row, known))?;
    }
    writer.flush()
}

fn text(rows: &[Row<'_>], known: &Known, out: &mut impl Write) -> io::Result<()> {
    let table: Vec<[String; 7]> = rows
        .iter()
        .map(|row| {
            let [ip, _, name, label, _, mac, vendor, kind, _, ping, .., ipv6] = cells(row, known);
            let ports = row
                .host
                .open_ports()
                .map(|port| match ports::service_name(port) {
                    Some(name) => format!("{port}/{name}"),
                    None => port.to_string(),
                })
                .collect::<Vec<_>>()
                .join(" ");
            let ping = if ping.is_empty() {
                ping
            } else {
                format!("{ping} ms")
            };
            let name = if label.is_empty() { name } else { label };
            [
                ip,
                name,
                mac,
                format!("{vendor} {kind}").trim().to_owned(),
                ping,
                ports,
                ipv6,
            ]
        })
        .collect();
    let header = [
        "IP",
        "Name",
        "MAC",
        "Vendor / type",
        "Ping",
        "Open ports",
        "IPv6",
    ];
    let mut widths = header.map(str::len);
    for line in &table {
        for (width, cell) in widths.iter_mut().zip(line) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let mut line = |cells: &[&str]| -> io::Result<()> {
        let mut text = String::new();
        for (index, (cell, width)) in cells.iter().zip(widths).enumerate() {
            if index + 1 == cells.len() {
                text.push_str(cell);
            } else {
                let _ = write!(text, "{cell:<width$}  ");
            }
        }
        writeln!(out, "{}", text.trim_end())
    };
    line(&header)?;
    for cells in &table {
        line(&cells.each_ref().map(String::as_str))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;
    use crate::host::{HostPatch, Mac, Ping};

    fn hosts() -> Vec<Host> {
        let mut router = Host::new(Ipv4Addr::new(192, 168, 1, 1));
        router.apply(HostPatch::Ping(Ping {
            sent: 2,
            received: 2,
            rtt_ms: 1.25,
            min_ms: 1.0,
            max_ms: 1.5,
            ttl: Some(64),
        }));
        router.apply(HostPatch::Mac {
            mac: Mac([0x3c, 0xa6, 0x2f, 1, 2, 3]),
            vendor: Some("AVM".to_owned()),
        });
        router.apply(HostPatch::Hostname("fritz.box".to_owned()));
        router.apply(HostPatch::Ports {
            open: vec![53, 80],
            filtered: vec![],
        });
        let quiet = Host::new(Ipv4Addr::new(192, 168, 1, 2));
        vec![router, quiet]
    }

    fn export(format: Format) -> String {
        let hosts = hosts();
        let rows: Vec<_> = hosts
            .iter()
            .map(|host| Row {
                host,
                label: (host.ip == IpAddr::from([192, 168, 1, 1])).then_some("Our router"),
            })
            .collect();
        let mut out = Vec::new();
        let known = Known {
            gateways: vec![IpAddr::from([192, 168, 1, 1])],
            own: vec![],
        };
        write(&rows, format, &known, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn csv_has_a_header_and_a_row_per_host() {
        let csv = export(Format::Csv);
        let lines: Vec<_> = csv.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("IP,Status,Name,Label,Hostname,MAC"));
        assert_eq!(
            lines[1],
            "192.168.1.1,up,fritz.box,Our router,fritz.box,3c:a6:2f:01:02:03,AVM,Router,,1.2,0%,64,53 80,,"
        );
        assert!(lines[2].starts_with("192.168.1.2,down,"));
    }

    #[test]
    fn json_keeps_everything() {
        let json: serde_json::Value = serde_json::from_str(&export(Format::Json)).unwrap();
        assert_eq!(json[0]["ip"], "192.168.1.1");
        assert_eq!(json[0]["kind"], "Router");
        assert_eq!(json[0]["label"], "Our router");
        assert_eq!(json[0]["open"][1]["port"], 80);
        assert_eq!(json[1]["alive"], false);
        assert!(json[1].get("label").is_none());
    }

    #[test]
    fn text_lines_up() {
        let text = export(Format::Text);
        let lines: Vec<_> = text.lines().collect();
        assert!(lines[0].starts_with("IP           Name"));
        assert!(lines[1].contains("Our router"));
        assert!(lines[1].ends_with("53/DNS 80/HTTP"));
        assert_eq!(lines[1].find("Our router"), lines[0].find("Name"));
    }

    #[test]
    fn ipv6_addresses_are_exported() {
        let mut nas = Host::new(IpAddr::from([192, 168, 1, 5]));
        nas.apply(HostPatch::Ipv6("2001:db8::5".parse().unwrap()));
        nas.apply(HostPatch::Ipv6("fe80::5".parse().unwrap()));
        let mut six = Host::new("2001:db8::9".parse::<IpAddr>().unwrap());
        six.apply(HostPatch::Ports {
            open: vec![22],
            filtered: vec![],
        });
        let rows = [&nas, &six].map(|host| Row { host, label: None });
        let export = |format| {
            let mut out = Vec::new();
            write(&rows, format, &Known::default(), &mut out).unwrap();
            String::from_utf8(out).unwrap()
        };
        let csv = export(Format::Csv);
        assert!(csv.lines().next().unwrap().ends_with(",Services,IPv6"));
        assert!(
            csv.lines()
                .nth(1)
                .unwrap()
                .ends_with(",2001:db8::5 fe80::5")
        );
        assert_eq!(export(Format::IpPort), "[2001:db8::9]:22\n");
        let json: serde_json::Value = serde_json::from_str(&export(Format::Json)).unwrap();
        assert_eq!(json[0]["ipv6"][0], "2001:db8::5");
        assert!(
            export(Format::Text)
                .lines()
                .nth(1)
                .unwrap()
                .ends_with("2001:db8::5 fe80::5")
        );
    }

    #[test]
    fn ip_port_lists_only_open_ports() {
        assert_eq!(export(Format::IpPort), "192.168.1.1:53\n192.168.1.1:80\n");
        assert_eq!(Format::IpPort.extension(), "txt");
    }
}
