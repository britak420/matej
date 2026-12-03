//! Egress inventory guard.
//!
//! A test, not a runtime check: it fails the build if network-capable or
//! process-spawning constructs appear anywhere in this crate except the two
//! modules that are allowed to own them. It keeps "the only way out is the
//! provider" true as the crate changes, by making a new socket constructor a
//! visible, reviewed edit instead of a silent one.
//!
//! It is a source scan. It does not stop another crate or another process from
//! opening a socket, and it is no substitute for OS-level egress policy.

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    /// Needles are assembled at runtime so this file never matches itself.
    fn needle(parts: &[&str]) -> String {
        parts.concat()
    }

    fn sources() -> Vec<(String, String)> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                out.push((name, fs::read_to_string(&path).unwrap()));
            }
        }
        out
    }

    /// Shipped code only: everything before the file's test module. Tests may
    /// dial loopback fixtures; they are not part of the product.
    fn production(text: &str) -> &str {
        let marker = needle(&["#[cfg(", "test)]"]);
        text.find(&marker).map_or(text, |i| &text[..i])
    }

    fn offenders(needle: &str, allowed: &[&str]) -> Vec<String> {
        sources()
            .into_iter()
            .filter(|(name, text)| {
                name != "inventory.rs"
                    && !allowed.contains(&name.as_str())
                    && production(text).contains(needle)
            })
            .map(|(name, _)| name)
            .collect()
    }

    #[test]
    fn only_the_socks_module_dials_a_socket() {
        for n in [
            needle(&["TcpStream", "::connect"]),
            needle(&["TcpBearer", "::connect"]),
            needle(&["Udp", "Socket"]),
            needle(&["To", "SocketAddrs"]),
            needle(&["lookup", "_host"]),
            needle(&["get", "addrinfo"]),
        ] {
            assert_eq!(offenders(&n, &["socks5.rs"]), Vec::<String>::new(), "{n}");
        }
    }

    #[test]
    fn only_the_tor_module_spawns_a_process_and_never_through_a_shell() {
        let spawn = needle(&["Command", "::new"]);
        assert_eq!(offenders(&spawn, &["tor.rs"]), Vec::<String>::new());
        for shell in [
            needle(&["\"s", "h\""]),
            needle(&["\"ba", "sh\""]),
            needle(&["\"c", "md\""]),
            needle(&["\"-", "c\""]),
            needle(&["power", "shell"]),
        ] {
            assert_eq!(offenders(&shell, &[]), Vec::<String>::new(), "{shell}");
        }
    }

    #[test]
    fn no_network_runtime_or_alternate_transport_dependency_is_declared() {
        let manifest =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
        for dep in [
            "tokio",
            "reqwest",
            "hyper",
            "quinn",
            "socket2",
            "mio",
            "libp2p",
            "arti",
            "igd",
            "upnp",
            "mini-net",
            "mini-transport",
        ] {
            assert!(
                !manifest.lines().any(|l| l.trim_start().starts_with(dep)),
                "unexpected dependency {dep}"
            );
        }
    }

    #[test]
    fn route_constructors_stay_crate_private() {
        let profile =
            fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/profile.rs"))
                .unwrap();
        // The session mint is crate-visible only; a public constructor would let
        // any caller turn a raw stream into an "anonymous" session.
        assert!(profile.contains("pub(crate) fn mint"));
        assert!(!profile.contains(&needle(&["pub fn ", "mint"])));
    }
}
