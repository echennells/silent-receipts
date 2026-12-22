//! Network names as they appear in receipts.

use bdk_sp::bitcoin::Network;

const NAMES: [(Network, &str); 5] = [
    (Network::Bitcoin, "mainnet"),
    (Network::Testnet, "testnet"),
    (Network::Testnet4, "testnet4"),
    (Network::Signet, "signet"),
    (Network::Regtest, "regtest"),
];

/// The name used in receipts and evidence files.
pub fn network_name(network: Network) -> &'static str {
    NAMES
        .iter()
        .find(|(n, _)| *n == network)
        .map_or("unknown", |(_, name)| name)
}

/// The inverse of [`network_name`].
pub fn parse_network(name: &str) -> Option<Network> {
    NAMES
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(network, _)| *network)
}

/// Whether a silent payment code decoded as `code` may be used on `network`.
/// Every test network except regtest shares the `tsp` prefix, which decodes as testnet.
pub(crate) fn code_fits(code: Network, network: Network) -> bool {
    let prefix = |n| match n {
        Network::Bitcoin => 0,
        Network::Regtest => 1,
        _ => 2,
    };
    prefix(code) == prefix(network)
}
