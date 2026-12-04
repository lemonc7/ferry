use serde::Deserialize;
use std::{
    collections::HashSet,
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{read_regular, store::canonical_host};

const FNOS_INDEX: &str = "/usr/trim/etc/network_cert_all.conf";
const FNOS_CERT_DIR: &str = "/usr/trim/var/trim_connect/ssls";
const CONFIG_LIMIT: u64 = 32 * 1024;
const INDEX_LIMIT: u64 = 1024 * 1024;
const MAX_CERTIFICATES: usize = 64;

type Pair = (PathBuf, PathBuf);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpsConfig {
    pub listen: SocketAddr,
    pub certificates: CertificateSource,
}

#[derive(Deserialize)]
#[serde(tag = "source", rename_all = "camelCase", deny_unknown_fields)]
pub(crate) enum CertificateSource {
    Fnos { domains: Vec<String> },
    Pem { pairs: Vec<PemPair> },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PemPair {
    fullchain: PathBuf,
    private_key: PathBuf,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FnosCertificate {
    domain: Option<String>,
    certificate: Option<PathBuf>,
    fullchain: Option<PathBuf>,
    private_key: Option<PathBuf>,
    valid_from: Option<u64>,
    valid_to: Option<u64>,
}

impl HttpsConfig {
    pub(crate) fn open(path: &Path) -> io::Result<Option<Self>> {
        let bytes = match read_regular(path, CONFIG_LIMIT) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let mut config: Self = serde_json::from_slice(&bytes).map_err(invalid)?;
        if config.listen.port() == 0 || config.listen.ip().is_multicast() {
            return Err(invalid(
                "HTTPS listen must use a nonzero unicast or wildcard address",
            ));
        }
        config.certificates.normalize()?;
        Ok(Some(config))
    }
}

impl CertificateSource {
    fn normalize(&mut self) -> io::Result<()> {
        match self {
            Self::Fnos { domains } => {
                if domains.is_empty() || domains.len() > MAX_CERTIFICATES {
                    return Err(invalid("provide 1–64 fnOS certificate domains"));
                }
                let mut seen = HashSet::new();
                for domain in domains {
                    let (wild, bare) = match domain.strip_prefix("*.") {
                        Some(bare) => (true, bare),
                        None => (false, domain.as_str()),
                    };
                    let bare = canonical_host(bare)
                        .ok_or_else(|| invalid("invalid fnOS certificate domain"))?;
                    *domain = if wild { format!("*.{bare}") } else { bare };
                    if !seen.insert(domain.clone()) {
                        return Err(invalid("duplicate fnOS certificate domain"));
                    }
                }
            }
            Self::Pem { pairs } => {
                if pairs.is_empty() || pairs.len() > MAX_CERTIFICATES {
                    return Err(invalid("provide 1–64 PEM certificate pairs"));
                }
                if pairs
                    .iter()
                    .any(|pair| !pair.fullchain.is_absolute() || !pair.private_key.is_absolute())
                {
                    return Err(invalid("PEM certificate and key paths must be absolute"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn load(&self) -> io::Result<Vec<Pair>> {
        match self {
            Self::Fnos { domains } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(invalid)?
                    .as_millis();
                fnos_paths(
                    Path::new(FNOS_INDEX),
                    Path::new(FNOS_CERT_DIR),
                    domains,
                    now,
                )
            }
            Self::Pem { pairs } => Ok(pairs
                .iter()
                .map(|pair| (pair.fullchain.clone(), pair.private_key.clone()))
                .collect()),
        }
    }
}

fn fnos_paths(index: &Path, root: &Path, domains: &[String], now: u128) -> io::Result<Vec<Pair>> {
    let records: Vec<FnosCertificate> =
        serde_json::from_slice(&read_regular(index, INDEX_LIMIT)?).map_err(invalid)?;
    let root = fs::canonicalize(root)?;
    let mut pairs = Vec::new();
    for domain in domains {
        // fnOS can leave old records around and can replace the paths on renewal.
        // Re-read the index and prefer the currently valid record ending latest.
        let record = records
            .iter()
            .filter(|record| {
                record
                    .domain
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case(domain))
                    && record
                        .valid_from
                        .is_none_or(|start| u128::from(start) <= now)
                    && record.valid_to.is_none_or(|end| now < u128::from(end))
            })
            .max_by_key(|record| record.valid_to.unwrap_or_default())
            .ok_or_else(|| invalid(format!("no current fnOS certificate record for {domain}")))?;
        let cert = record
            .fullchain
            .as_deref()
            .filter(|path| !path.as_os_str().is_empty())
            .or(record.certificate.as_deref())
            .ok_or_else(|| invalid("missing fnOS certificate path"))?;
        let key = record
            .private_key
            .as_deref()
            .ok_or_else(|| invalid("missing fnOS private key path"))?;
        let pair = (path_beneath(cert, &root)?, path_beneath(key, &root)?);
        if !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    Ok(pairs)
}

fn path_beneath(path: &Path, root: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid("fnOS certificate path is not absolute"));
    }
    let target = fs::canonicalize(path)?;
    if target == root || !target.starts_with(root) {
        return Err(invalid(
            "fnOS certificate path is outside the system certificate directory",
        ));
    }
    Ok(target)
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn config_is_opt_in_and_validates_source() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("https.json");
        assert!(HttpsConfig::open(&path).unwrap().is_none());
        for bad in [
            json!({"listen":"0.0.0.0:0", "certificates":{"source":"fnos", "domains":["example.test"]}}),
            json!({"listen":"0.0.0.0:8443", "certificates":{"source":"fnos", "domains":["example.test", "Example.Test"]}}),
            json!({"listen":"0.0.0.0:8443", "certificates":{"source":"pem", "pairs":[{"fullchain":"relative.pem","privateKey":"/key.pem"}]}}),
        ] {
            fs::write(&path, bad.to_string()).unwrap();
            assert!(HttpsConfig::open(&path).is_err());
        }
        fs::write(&path, json!({"listen":"[::]:8443", "certificates":{"source":"fnos", "domains":["*.EXAMPLE.test"]}}).to_string()).unwrap();
        let config = HttpsConfig::open(&path).unwrap().unwrap();
        let CertificateSource::Fnos { domains } = config.certificates else {
            panic!("expected fnOS source")
        };
        assert_eq!(domains, ["*.example.test"]);
    }

    #[test]
    fn reads_current_fullchain_and_tracks_index_path_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("ssls");
        fs::create_dir(&root).unwrap();
        let index = dir.path().join("network_cert_all.conf");
        let old = root.join("old.crt");
        let leaf = root.join("leaf.crt");
        let chain = root.join("fullchain.crt");
        let key = root.join("new.key");
        for path in [&old, &leaf, &chain, &key] {
            fs::write(path, "test").unwrap();
        }
        let domains = ["jellyfin.example.test".into()];
        let old_record =
            json!({"domain":domains[0], "certificate":old, "privateKey":key, "validTo":12});
        let new_record = json!({"domain":domains[0], "certificate":leaf, "fullchain":chain, "privateKey":key, "validFrom":6, "validTo":20});
        fs::write(&index, json!([old_record, new_record]).to_string()).unwrap();
        assert_eq!(
            fnos_paths(&index, &root, &domains, 5).unwrap(),
            [(old, key.clone())]
        );
        assert_eq!(
            fnos_paths(&index, &root, &domains, 9).unwrap(),
            [(chain, key)]
        );
        assert!(fnos_paths(&index, &root, &domains, 20).is_err());
        assert!(path_beneath(&index, &root).is_err());
    }
}
