//! The Opera region list and bundled edge catalogue shared by the launcher and the client.

pub const COUNTRIES: &[(&str, &str)] = &[
    ("AM", "Americas"),
    ("EU", "Europe"),
    ("AS", "Asia"),
    ("US", "United States"),
    ("CA", "Canada"),
    ("GB", "United Kingdom"),
    ("DE", "Germany"),
    ("FR", "France"),
    ("JP", "Japan"),
    ("SG", "Singapore"),
    ("AU", "Australia"),
];

#[allow(dead_code)]
pub const FALLBACK_SERVERS: &[(&str, &str, &str, [u8; 4], u16)] = &[
    (
        "EU",
        "Europe",
        "eu5.sec-tunnel.com",
        [77, 111, 247, 23],
        443,
    ),
    (
        "EU",
        "Europe",
        "eu7.sec-tunnel.com",
        [77, 111, 247, 36],
        443,
    ),
    (
        "EU",
        "Europe",
        "eu8.sec-tunnel.com",
        [77, 111, 247, 80],
        443,
    ),
    (
        "EU",
        "Europe",
        "eu6.sec-tunnel.com",
        [77, 111, 247, 25],
        443,
    ),
    (
        "AM",
        "Americas",
        "am0.sec-tunnel.com",
        [77, 111, 246, 21],
        443,
    ),
    (
        "AM",
        "Americas",
        "am3.sec-tunnel.com",
        [77, 111, 246, 64],
        443,
    ),
    (
        "AM",
        "Americas",
        "am2.sec-tunnel.com",
        [77, 111, 246, 63],
        443,
    ),
    (
        "AM",
        "Americas",
        "am1.sec-tunnel.com",
        [77, 111, 246, 27],
        443,
    ),
    ("AS", "Asia", "as4.sec-tunnel.com", [77, 111, 245, 14], 443),
];

#[allow(dead_code)]
pub fn ipv4(addr: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
}

#[cfg(test)]
mod tests {
    use super::{FALLBACK_SERVERS, ipv4};

    #[test]
    fn the_bundled_edges_match_the_shared_core_fallback() {
        let source = include_str!("../../ferrox-core/src/opera.rs").replace("\r\n", "\n");
        let marker = "pub const FALLBACK_SERVERS: &str = \"\\";
        let after = source.find(marker).expect("the core fallback is declared") + marker.len();
        let start = source[after..]
            .find('\n')
            .expect("the core fallback line ends")
            + after
            + 1;
        let end = source[start..].find("\";").expect("the core fallback ends") + start;
        let core: Vec<String> = source[start..end]
            .lines()
            .map(|line| {
                let fields: Vec<&str> = line.split(',').collect();
                assert_eq!(fields.len(), 5, "unexpected core fallback row {line}");
                format!(
                    "{},{},{},{},{}",
                    fields[0], fields[1], fields[2], fields[3], fields[4]
                )
            })
            .collect();
        let shared: Vec<String> = FALLBACK_SERVERS
            .iter()
            .map(|(cc, region, host, addr, port)| {
                format!("{cc},{region},{host},{},{port}", ipv4(*addr))
            })
            .collect();
        assert_eq!(shared, core);
    }
}
