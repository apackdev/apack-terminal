//! The ConPTY files a Windows release ships are the ones `windows/conpty/README.md` says they are: nothing else
//! reads that record, so a file replaced by mistake would otherwise ship unnoticed.

use std::path::Path;

use sha2::{Digest, Sha256};

#[test]
fn each_bundled_conpty_file_has_the_hash_its_readme_records() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../windows/conpty");
    let readme = std::fs::read_to_string(dir.join("README.md")).expect("the README");
    let mut checked = Vec::new();
    for arch in ["x64", "arm64"] {
        for name in ["conpty.dll", "OpenConsole.exe"] {
            let file = format!("{arch}/{name}");
            let digest = Sha256::digest(std::fs::read(dir.join(&file)).expect("a bundled file"));
            let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(
                readme.contains(&format!("| `{file}` | `{hex}` |")),
                "{file} is {hex}, not what the README records"
            );
            checked.push(file);
        }
    }
    let shipped = readme.lines().filter(|line| line.starts_with("| `x64/") || line.starts_with("| `arm64/")).count();
    assert_eq!(shipped, checked.len(), "a file the README records was not checked");
}
