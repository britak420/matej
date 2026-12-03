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

    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, fs::read_to_string(&path).unwrap()));
            }
        }
    }

    /// Every `.rs` file under `src`, recursively, keyed by its path relative
    /// to `src` (so a nested module cannot hide from the scan).
    fn sources() -> Vec<(String, String)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut out = Vec::new();
        walk(&root, &root, &mut out);
        out
    }

    /// Index just past the item that starts at `from` (a `{ ... }` block or a
    /// `;`-terminated item), skipping braces inside comments, strings and
    /// character literals.
    fn item_end(b: &[u8], from: usize) -> usize {
        let mut i = from;
        let mut depth = 0usize;
        while i < b.len() {
            match b[i] {
                b'/' if b.get(i + 1) == Some(&b'/') => {
                    while i < b.len() && b[i] != b'\n' {
                        i += 1;
                    }
                }
                b'/' if b.get(i + 1) == Some(&b'*') => {
                    i += 2;
                    while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                        i += 1;
                    }
                    i += 2;
                }
                b'r' if matches!(b.get(i + 1), Some(b'"') | Some(b'#'))
                    && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_')) =>
                {
                    let mut j = i + 1;
                    let mut hashes = 0;
                    while b.get(j) == Some(&b'#') {
                        hashes += 1;
                        j += 1;
                    }
                    if b.get(j) == Some(&b'"') {
                        j += 1;
                        loop {
                            if j >= b.len() {
                                return b.len();
                            }
                            if b[j] == b'"'
                                && b[j + 1..].iter().take(hashes).all(|c| *c == b'#')
                                && b.len() >= j + 1 + hashes
                            {
                                j += 1 + hashes;
                                break;
                            }
                            j += 1;
                        }
                        i = j;
                    } else {
                        i += 1;
                    }
                }
                b'"' => {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        if b[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    i += 1;
                }
                b'\'' => {
                    // A character literal, not a lifetime: 'x' or '\x'.
                    if b.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        while i < b.len() && b[i] != b'\'' {
                            i += 1;
                        }
                        i += 1;
                    } else if b.get(i + 2) == Some(&b'\'') {
                        i += 3;
                    } else {
                        i += 1;
                    }
                }
                b'{' => {
                    depth += 1;
                    i += 1;
                }
                b'}' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    if depth == 0 {
                        return i;
                    }
                }
                b';' if depth == 0 => return i + 1,
                _ => i += 1,
            }
        }
        b.len()
    }

    /// Shipped code only: the file with every `#[cfg(test)]` item removed
    /// (brace-matched), so production code that follows a test module is
    /// still scanned. Tests may dial loopback fixtures; they are not product.
    fn production(text: &str) -> String {
        let marker = needle(&["#[cfg(", "test)]"]);
        let b = text.as_bytes();
        let mut out = String::new();
        let mut at = 0;
        while let Some(rel) = text[at..].find(&marker) {
            let start = at + rel;
            out.push_str(&text[at..start]);
            at = item_end(b, start + marker.len());
        }
        out.push_str(&text[at..]);
        out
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
    fn production_code_after_a_test_module_is_still_scanned() {
        let marker = needle(&["#[cfg(", "test)]"]);
        let danger = needle(&["Tcp", "Stream::conn", "ect"]);
        let text = format!(
            "fn a() {{}}\n{marker}\nmod tests {{\n    fn t() {{ let s = \"}}\"; let c = '{{'; {danger}(); }}\n}}\nfn later() {{ {danger}(); }}\n"
        );
        let prod = production(&text);
        assert!(prod.contains("fn a()") && prod.contains("fn later()"));
        assert!(
            prod.contains(&danger),
            "code after the test module must be scanned"
        );
        assert!(!prod.contains("fn t()"), "the test module must be removed");
        // A test-only declaration ending in a semicolon is removed too.
        let text = format!("{marker}\nuse x::Y;\nfn kept() {{}}\n");
        assert!(production(&text).contains("fn kept()"));
        assert!(!production(&text).contains("use x"));
    }

    #[test]
    fn the_scan_sees_nested_modules() {
        let dir = std::env::temp_dir().join(format!("mini-anon-inv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("provider")).unwrap();
        fs::write(dir.join("provider/mod.rs"), "fn f() {}").unwrap();
        fs::write(dir.join("top.rs"), "fn g() {}").unwrap();
        let mut out = Vec::new();
        walk(&dir, &dir, &mut out);
        let mut names: Vec<_> = out.into_iter().map(|(n, _)| n).collect();
        names.sort();
        assert_eq!(names, vec!["provider/mod.rs", "top.rs"]);
        fs::remove_dir_all(dir).unwrap();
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
