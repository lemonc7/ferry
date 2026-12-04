use crate::{
    proxy::{ProxyEngine, ProxyRoute},
    read_regular,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
};

const MAX_RULE_FILE: u64 = 256 * 1024;
pub(crate) const INVALID_HOST: &str =
    "主机名须为带点的 ASCII 域名，不含 IP、端口、通配符或末尾的点。";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Rule {
    pub name: String,
    pub host: String,
    pub upstream: String,
    pub enabled: bool,
}

/// Normalize a bare, exact DNS hostname. Callers extract the host from any
/// authority first; ports and a trailing root dot are not part of a rule key.
pub(crate) fn canonical_host(value: &str) -> Option<String> {
    if value.len() > 253
        || !value.contains('.')
        || !value.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
    {
        return None;
    }

    // Do not publish names that browsers interpret as an IPv4 address,
    // including shortened forms and hex/octal components.
    let host = value.to_ascii_lowercase();
    if host.split('.').all(|label| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return None;
    }
    Some(host)
}

#[derive(Debug)]
pub(crate) enum SaveError {
    Conflict,
    Invalid(String),
    Io(io::Error),
}

struct Snapshot {
    rules: Vec<Rule>,
    routes: HashMap<String, Arc<ProxyRoute>>,
    revision: u64,
}

pub(crate) struct Store {
    file: PathBuf,
    engine: ProxyEngine,
    current: RwLock<Snapshot>,
    writer: Mutex<()>,
}

impl Store {
    pub(crate) fn open(file: PathBuf, engine: ProxyEngine) -> io::Result<Self> {
        let rules = read_rules(&file)?;
        let routes = engine.compile(&rules).map_err(invalid_data)?;
        Ok(Self {
            file,
            engine,
            current: RwLock::new(Snapshot {
                rules,
                routes,
                revision: 0,
            }),
            writer: Mutex::new(()),
        })
    }

    pub(crate) fn snapshot(&self) -> (Vec<Rule>, String) {
        let state = self.current.read().expect("snapshot lock poisoned");
        (state.rules.clone(), state.revision.to_string())
    }

    pub(crate) fn route(&self, canonical_host: &str) -> Option<Arc<ProxyRoute>> {
        self.current
            .read()
            .expect("snapshot lock poisoned")
            .routes
            .get(canonical_host)
            .cloned()
    }

    pub(crate) async fn replace(
        self: &Arc<Self>,
        rules: Vec<Rule>,
        revision: &str,
    ) -> Result<(), SaveError> {
        let store = Arc::clone(self);
        let revision = revision.to_owned();
        // The blocking task owns the complete commit. A disconnected HTTP client
        // cannot cancel it between writing the file and publishing the snapshot.
        tokio::task::spawn_blocking(move || store.commit(rules, &revision))
            .await
            .map_err(|err| SaveError::Io(io::Error::other(err)))?
    }

    fn commit(&self, rules: Vec<Rule>, submitted_revision: &str) -> Result<(), SaveError> {
        let _writer = self.writer.lock().expect("writer lock poisoned");
        let revision = self
            .current
            .read()
            .expect("snapshot lock poisoned")
            .revision;
        if submitted_revision != revision.to_string() {
            return Err(SaveError::Conflict);
        }
        let next_revision = revision
            .checked_add(1)
            .ok_or_else(|| SaveError::Io(io::Error::other("revision exhausted")))?;
        let routes = self.engine.compile(&rules).map_err(SaveError::Invalid)?;
        write_rules(&self.file, &rules).map_err(SaveError::Io)?;
        *self.current.write().expect("snapshot lock poisoned") = Snapshot {
            rules,
            routes,
            revision: next_revision,
        };
        Ok(())
    }
}

fn invalid_data(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn read_rules(file: &Path) -> io::Result<Vec<Rule>> {
    let bytes = match read_regular(file, MAX_RULE_FILE) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    serde_json::from_slice(&bytes).map_err(|err| invalid_data(err.to_string()))
}

fn write_rules(file: &Path, rules: &[Rule]) -> io::Result<()> {
    let mut data = serde_json::to_vec_pretty(rules)?;
    data.push(b'\n');
    if data.len() as u64 > MAX_RULE_FILE {
        return Err(invalid_data("rules.json exceeds 256 KiB".into()));
    }
    let dir = file
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(&data)?;
    temp.as_file().sync_all()?;
    temp.persist(file).map_err(|err| err.error)?;
    // Rename has already committed. If directory sync fails, report the durability
    // issue without publishing a snapshot that contradicts the new file.
    if let Err(err) = fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        eprintln!("sync rule directory after commit: {err}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(host: &str) -> Rule {
        Rule {
            host: host.into(),
            name: "Test service".into(),
            upstream: "http://127.0.0.1:8080".into(),
            enabled: true,
        }
    }

    #[test]
    fn canonical_host_accepts_only_exact_dotted_ascii_dns_names() {
        assert_eq!(
            canonical_host("Media-1.Example.COM").as_deref(),
            Some("media-1.example.com")
        );
        for host in [
            "",
            "localhost",
            "*.example.com",
            "media.example.com.",
            "media.example.com:443",
            "https://media.example.com",
            "media..example.com",
            "media.example.com/path",
            "-media.example.com",
            "media-.example.com",
            "med_ia.example.com",
            "媒体.example.com",
            " media.example.com",
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "[::1]",
        ] {
            assert_eq!(canonical_host(host), None, "{host}");
        }
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(longest.len(), 253);
        assert_eq!(canonical_host(&longest).as_deref(), Some(longest.as_str()));
        assert!(canonical_host(&format!("{longest}a")).is_none());
        assert!(canonical_host(&format!("{label}a.example.com")).is_none());
    }

    #[tokio::test]
    async fn commit_keeps_routes_and_disk_in_sync() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules.json");
        let store = Arc::new(Store::open(file.clone(), ProxyEngine::new().unwrap()).unwrap());
        let (_, revision) = store.snapshot();
        store
            .replace(vec![rule("old.example.com")], &revision)
            .await
            .unwrap();
        assert!(store.route("old.example.com").is_some());
        assert!(store.route("sub.old.example.com").is_none());
        assert_eq!(read_rules(&file).unwrap()[0].host, "old.example.com");
        assert!(matches!(
            store.replace(vec![], &revision).await,
            Err(SaveError::Conflict)
        ));
        let (_, revision) = store.snapshot();
        let mut invalid = rule("new.example.com");
        invalid.enabled = false;
        invalid.upstream = "file:///etc/passwd".into();
        assert!(matches!(
            store.replace(vec![invalid], &revision).await,
            Err(SaveError::Invalid(_))
        ));
        assert!(store.route("old.example.com").is_some());
        assert_eq!(read_rules(&file).unwrap()[0].host, "old.example.com");
        // Replace the target with a directory to force a rename failure.
        fs::remove_file(&file).unwrap();
        fs::create_dir(&file).unwrap();
        assert!(matches!(
            store
                .replace(vec![rule("new.example.com")], &revision)
                .await,
            Err(SaveError::Io(_))
        ));
        assert_eq!(store.snapshot().1, revision);
        assert!(store.route("old.example.com").is_some());
        assert!(store.route("new.example.com").is_none());
    }

    #[test]
    fn reject_noncanonical_or_duplicate_persisted_hosts_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules.json");
        for (rules, expected) in [
            (vec![rule("Media.example.com")], "必须使用小写"),
            (
                vec![rule("media.example.com"), rule("MEDIA.EXAMPLE.COM")],
                "已存在",
            ),
        ] {
            let contents = serde_json::to_vec(&rules).unwrap();
            fs::write(&file, &contents).unwrap();
            let err = match Store::open(file.clone(), ProxyEngine::new().unwrap()) {
                Err(err) => err,
                Ok(_) => panic!("invalid persisted host accepted"),
            };
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(expected));
            assert_eq!(fs::read(&file).unwrap(), contents);
        }
    }

    #[test]
    fn reject_legacy_or_invalid_rules_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rules.json");
        for bad in [
            "null",
            "[] []",
            r#"[{"name":"Media","slug":"media","upstream":"http://localhost","enabled":true,"stripPrefix":true}]"#,
            r#"[{"name":"Media","host":"media.example.com","upstream":"http://localhost","enabled":true,"stripPrefix":true}]"#,
        ] {
            fs::write(&file, bad).unwrap();
            assert!(read_rules(&file).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), bad);
        }
    }
}
