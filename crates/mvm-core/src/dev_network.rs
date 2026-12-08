/// IPv4 prefix (first three octets) shared by every address in the built-in
/// dev subnet. Per-slot guest addresses append a host octet to this.
const DEFAULT_SUBNET_PREFIX: &str = "172.16.0";

/// Per-slot guest IP in the built-in dev subnet. The host octet is `index + 2`
/// (slot 0 → `.2`), so the gateway (`.1`) is never handed to a guest.
pub fn default_guest_ip_for_index(index: u8) -> String {
    format!("{DEFAULT_SUBNET_PREFIX}.{}", index + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_addresses_start_past_the_gateway() {
        assert_eq!(default_guest_ip_for_index(0), "172.16.0.2");
        assert_eq!(default_guest_ip_for_index(3), "172.16.0.5");
    }
}
