//! Hardware vendors by the first three bytes of a MAC address, from the IEEE registry.
//! `scripts/update-oui.sh` refreshes `data/oui.tsv.gz`.

use std::collections::HashMap;
use std::io::Read as _;
use std::sync::LazyLock;

use crate::host::Mac;

static TABLE: LazyLock<HashMap<u32, Box<str>>> = LazyLock::new(|| {
    let mut text = String::new();
    let compressed: &[u8] = include_bytes!("../data/oui.tsv.gz");
    if let Err(error) = flate2::read::GzDecoder::new(compressed).read_to_string(&mut text) {
        tracing::warn!(%error, "the vendor table is unreadable");
        return HashMap::new();
    }
    text.lines()
        .filter_map(|line| {
            let (prefix, name) = line.split_once('\t')?;
            Some((u32::from_str_radix(prefix, 16).ok()?, shorten(name).into()))
        })
        .collect()
});

/// The vendor of `mac`, or `None` for an unknown or randomised address.
pub fn vendor(mac: Mac) -> Option<&'static str> {
    if mac.is_local() || mac.is_zero() {
        return None;
    }
    TABLE.get(&mac.oui()).map(AsRef::as_ref)
}

/// The registry spells names the way company lawyers do; this keeps what people say.
fn shorten(name: &str) -> String {
    const LEGAL: &[&str] = &[
        "&",
        "a/s",
        "ab",
        "ag",
        "as",
        "b.v",
        "bv",
        "co",
        "company",
        "corp",
        "corporation",
        "electronics",
        "gmbh",
        "holdings",
        "inc",
        "incorporated",
        "international",
        "kft",
        "kg",
        "l.l.c",
        "limited",
        "llc",
        "ltd",
        "ltda",
        "n.v",
        "nv",
        "oy",
        "plc",
        "pte",
        "pty",
        "s.a",
        "s.a.s",
        "s.p.a",
        "s.r.l",
        "sa",
        "sarl",
        "sas",
        "spa",
        "srl",
        "systems",
        "technologies",
        "technology",
    ];
    let mut words: Vec<&str> = name
        .split([' ', ','])
        .filter(|word| !word.is_empty())
        .collect();
    while words.len() > 1 {
        let last = words[words.len() - 1]
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if !LEGAL.contains(&last.as_str()) {
            break;
        }
        words.pop();
    }
    words.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_knows_well_known_vendors() {
        assert!(TABLE.len() > 10_000);
        let apple: Mac = "00:03:93:00:00:01".parse().unwrap();
        assert_eq!(vendor(apple), Some("Apple"));
        let raspberry: Mac = "b8:27:eb:12:34:56".parse().unwrap();
        assert_eq!(vendor(raspberry), Some("Raspberry Pi Foundation"));
    }

    #[test]
    fn private_addresses_have_no_vendor() {
        assert_eq!(vendor("02:03:93:00:00:01".parse().unwrap()), None);
        assert_eq!(vendor(Mac([0; 6])), None);
    }

    #[test]
    fn legal_suffixes_are_dropped() {
        assert_eq!(shorten("Apple, Inc."), "Apple");
        assert_eq!(
            shorten("SAMSUNG ELECTRO-MECHANICS(THAILAND)"),
            "SAMSUNG ELECTRO-MECHANICS(THAILAND)"
        );
        assert_eq!(shorten("Huawei Technologies Co.,Ltd"), "Huawei");
        assert_eq!(
            shorten("AVM Audiovisuelles Marketing und Computersysteme GmbH"),
            "AVM Audiovisuelles Marketing und Computersysteme"
        );
        assert_eq!(shorten("Sonos, Inc."), "Sonos");
        assert_eq!(shorten("Inc"), "Inc");
        assert_eq!(shorten("XIAOMI Electronics,CO.,LTD"), "XIAOMI");
        assert_eq!(shorten("Sagemcom Broadband SAS"), "Sagemcom Broadband");
        assert_eq!(shorten("TP-Link Systems Inc"), "TP-Link");
        assert_eq!(
            shorten("Proxmox Server Solutions GmbH"),
            "Proxmox Server Solutions"
        );
    }
}
