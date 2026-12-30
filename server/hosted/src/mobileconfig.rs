//! Apple configuration profiles that point a device's DNS at a wDNS profile.
//! Output is deterministic: installing again updates the same profile.

use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MobileConfigProto {
    Doh,
    Dot,
}

pub struct MobileConfigParams<'a> {
    pub profile_id: &'a str,
    pub dns_host: &'a str,
    /// Run through `sanitize_device_label` again here, so a raw label is safe too.
    pub device: Option<&'a str>,
    pub protocol: MobileConfigProto,
    pub ipv4: Option<&'a str>,
    pub ipv6: Option<&'a str>,
    /// Wi-Fi networks (SSIDs) where DNS is left to the network.
    pub exclude_wifi: &'a [String],
}

const MAX_DEVICE_LABEL: usize = 32;

/// Lowercase `a-z0-9-` with runs of hyphens collapsed, trimmed, and at most 32
/// characters. None when nothing usable is left.
pub fn sanitize_device_label(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cut: String = out.trim_matches('-').chars().take(MAX_DEVICE_LABEL).collect();
    let label = cut.trim_end_matches('-');
    (!label.is_empty()).then(|| label.to_owned())
}

pub fn generate(params: &MobileConfigParams<'_>) -> String {
    let device = params.device.and_then(sanitize_device_label);
    let device_uuid_part = device.as_deref().unwrap_or("");
    let identifier = match &device {
        Some(d) => format!("app.wdns.{}.{d}", params.profile_id),
        None => format!("app.wdns.{}", params.profile_id),
    };

    let (protocol, name_key, name) = match params.protocol {
        MobileConfigProto::Doh => {
            let path = match &device {
                Some(d) => format!("{}/{d}", params.profile_id),
                None => params.profile_id.to_owned(),
            };
            ("HTTPS", "ServerURL", format!("https://{}/{path}", params.dns_host))
        }
        MobileConfigProto::Dot => {
            let host = match &device {
                Some(d) => format!("{d}-{}", params.profile_id),
                None => params.profile_id.to_owned(),
            };
            ("TLS", "ServerName", format!("{host}.{}", params.dns_host))
        }
    };

    let addresses: Vec<&str> = params.ipv4.into_iter().chain(params.ipv6).collect();
    let server_addresses = if addresses.is_empty() {
        String::new()
    } else {
        format!("<key>ServerAddresses</key>\n<array>{}</array>\n", strings(&addresses))
    };

    let on_demand = if params.exclude_wifi.is_empty() {
        String::new()
    } else {
        let ssids: Vec<&str> = params.exclude_wifi.iter().map(String::as_str).collect();
        format!(
            "<key>OnDemandRules</key>\n<array>\n\
             <dict>\n<key>Action</key>\n<string>Disconnect</string>\n\
             <key>SSIDMatch</key>\n<array>{}</array>\n</dict>\n\
             <dict>\n<key>Action</key>\n<string>Connect</string>\n</dict>\n\
             </array>\n",
            strings(&ssids)
        )
    };

    let dns_payload = format!(
        "<dict>\n<key>DNSSettings</key>\n<dict>\n{}{}{}</dict>\n{}\
         <key>PayloadDescription</key>\n<string>Encrypted DNS through wDNS Everywhere</string>\n\
         <key>PayloadDisplayName</key>\n<string>wDNS Everywhere</string>\n\
         {}\
         <key>PayloadType</key>\n<string>com.apple.dnsSettings.managed</string>\n\
         {}\
         <key>PayloadVersion</key>\n<integer>1</integer>\n</dict>\n",
        kv("DNSProtocol", protocol),
        kv(name_key, &name),
        server_addresses,
        on_demand,
        kv("PayloadIdentifier", &format!("{identifier}.dns")),
        kv("PayloadUUID", &uuid(params.profile_id, device_uuid_part, "dns")),
    );

    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         <key>PayloadContent</key>\n<array>\n{dns_payload}</array>\n\
         <key>PayloadDescription</key>\n<string>Encrypted DNS through wDNS Everywhere</string>\n\
         <key>PayloadDisplayName</key>\n<string>wDNS Everywhere</string>\n\
         {}\
         <key>PayloadScope</key>\n<string>System</string>\n\
         <key>PayloadType</key>\n<string>Configuration</string>\n\
         {}\
         <key>PayloadVersion</key>\n<integer>1</integer>\n\
         </dict>\n</plist>\n",
        kv("PayloadIdentifier", &identifier),
        kv("PayloadUUID", &uuid(params.profile_id, device_uuid_part, "root")),
    )
}

/// `<key>k</key><string>v</string>`, with the value escaped.
fn kv(key: &str, value: &str) -> String {
    format!("<key>{key}</key>\n<string>{}</string>\n", esc(value))
}

fn strings(items: &[&str]) -> String {
    items.iter().map(|s| format!("<string>{}</string>", esc(s))).collect()
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// An RFC 4122 version-5-shaped UUID from SHA-256 over (profile, device, role).
/// The same inputs give the same UUID, so a reinstall replaces the profile.
fn uuid(profile_id: &str, device: &str, role: &str) -> String {
    let mut hasher = Sha256::new();
    for part in ["wdns-mobileconfig", profile_id, device, role] {
        hasher.update(part.as_bytes());
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02X}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params<'a>(protocol: MobileConfigProto, device: Option<&'a str>, exclude: &'a [String]) -> MobileConfigParams<'a> {
        MobileConfigParams {
            profile_id: "k7m2qp",
            dns_host: "d.wdns.app",
            device,
            protocol,
            ipv4: Some("203.0.113.10"),
            ipv6: Some("2001:db8::10"),
            exclude_wifi: exclude,
        }
    }

    #[test]
    fn sanitizes_device_labels() {
        assert_eq!(sanitize_device_label("Mom's iPhone").as_deref(), Some("mom-s-iphone"));
        assert_eq!(sanitize_device_label("Café Wi-Fi").as_deref(), Some("caf-wi-fi"));
        assert_eq!(sanitize_device_label("  --  "), None);
        assert_eq!(sanitize_device_label("").as_deref(), None);
        let long = sanitize_device_label(&"x".repeat(40)).unwrap();
        assert_eq!(long.len(), 32);
        assert_eq!(sanitize_device_label(&format!("{}-y", "x".repeat(31))).as_deref(), Some("x".repeat(31).as_str()));
    }

    #[test]
    fn doh_points_at_the_profile_and_device_path() {
        let plain = generate(&params(MobileConfigProto::Doh, None, &[]));
        assert!(plain.contains("<key>DNSProtocol</key>\n<string>HTTPS</string>"));
        assert!(plain.contains("<string>https://d.wdns.app/k7m2qp</string>"));

        let with_device = generate(&params(MobileConfigProto::Doh, Some("Mom's iPhone"), &[]));
        assert!(with_device.contains("<string>https://d.wdns.app/k7m2qp/mom-s-iphone</string>"));
    }

    #[test]
    fn dot_uses_the_profile_hostname_with_optional_device_prefix() {
        let plain = generate(&params(MobileConfigProto::Dot, None, &[]));
        assert!(plain.contains("<string>TLS</string>"));
        assert!(plain.contains("<key>ServerName</key>\n<string>k7m2qp.d.wdns.app</string>"));

        let with_device = generate(&params(MobileConfigProto::Dot, Some("iPad"), &[]));
        assert!(with_device.contains("<string>ipad-k7m2qp.d.wdns.app</string>"));
    }

    #[test]
    fn uuids_are_stable_per_device_and_role() {
        let a = generate(&params(MobileConfigProto::Doh, Some("iPad"), &[]));
        assert_eq!(a, generate(&params(MobileConfigProto::Doh, Some("iPad"), &[])));
        assert_ne!(a, generate(&params(MobileConfigProto::Doh, Some("iPhone"), &[])));

        let root = uuid("k7m2qp", "ipad", "root");
        let dns = uuid("k7m2qp", "ipad", "dns");
        assert_ne!(root, dns);
        assert!(a.contains(&root) && a.contains(&dns));
        assert_eq!(root.len(), 36);
        assert_eq!(root.as_bytes()[14], b'5', "version nibble");
        assert!(matches!(root.as_bytes()[19], b'8' | b'9' | b'A' | b'B'), "variant bits");
    }

    #[test]
    fn server_addresses_only_when_given() {
        let with = generate(&params(MobileConfigProto::Doh, None, &[]));
        assert!(with.contains("<key>ServerAddresses</key>"));
        assert!(with.contains("<string>203.0.113.10</string>"));
        assert!(with.contains("<string>2001:db8::10</string>"));

        let mut bare = params(MobileConfigProto::Dot, None, &[]);
        bare.ipv4 = None;
        bare.ipv6 = None;
        assert!(!generate(&bare).contains("ServerAddresses"));
    }

    #[test]
    fn excluded_wifi_networks_get_on_demand_rules_with_escaped_names() {
        let ssids = vec!["Office & Home".to_owned(), "<guest>".to_owned()];
        let out = generate(&params(MobileConfigProto::Dot, None, &ssids));
        assert!(out.contains("<key>OnDemandRules</key>"));
        assert!(out.contains("<string>Disconnect</string>"));
        assert!(out.contains("<string>Office &amp; Home</string>"));
        assert!(out.contains("<string>&lt;guest&gt;</string>"));
        assert!(out.contains("<string>Connect</string>"));

        let none = generate(&params(MobileConfigProto::Dot, None, &[]));
        assert!(!none.contains("OnDemandRules"));
    }

    #[test]
    fn escapes_all_five_xml_specials() {
        assert_eq!(esc("a&<>\"'"), "a&amp;&lt;&gt;&quot;&apos;");
    }

    #[test]
    fn output_is_a_balanced_plist_document() {
        let ssids = vec!["Home".to_owned()];
        for protocol in [MobileConfigProto::Doh, MobileConfigProto::Dot] {
            let out = generate(&params(protocol, Some("mac"), &ssids));
            assert!(out.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
            assert!(out.contains("<!DOCTYPE plist PUBLIC"));
            assert!(out.contains("<string>com.apple.dnsSettings.managed</string>"));
            assert!(out.contains("<key>PayloadScope</key>\n<string>System</string>"));
            assert!(out.contains("<string>wDNS Everywhere</string>"));
            assert!(!out.contains("<key>PayloadIdentifier</key>\n<key>PayloadIdentifier</key>"));
            assert!(!out.contains("<key>PayloadUUID</key>\n<key>PayloadUUID</key>"));
            assert_eq!(out.matches("<key>PayloadIdentifier</key>").count(), 2);
            assert_eq!(out.matches("<key>PayloadUUID</key>").count(), 2);
            for tag in ["dict", "array", "plist"] {
                assert_eq!(out.matches(&format!("<{tag}")).count(), out.matches(&format!("</{tag}>")).count(), "{tag}");
            }
        }
    }
}
