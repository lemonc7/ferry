use crate::{config_io::read_regular, store::canonical_host};
use serde::Deserialize;
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

// (证书链路径, 私钥路径)
type Pair = (PathBuf, PathBuf);

// 证书索引文件
const FNOS_INDEX: &str = "/usr/trim/etc/network_cert_all.conf";
// 允许使用的证书目录
const FNOS_CERT_DIR: &str = "/usr/trim/var/trim_connect/ssls";
// 索引最大读取大小
const INDEX_LIMIT: u64 = 1024 * 1024;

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

pub(crate) fn load(domain: &str) -> io::Result<Pair> {
    fnos_paths(
        Path::new(FNOS_INDEX),
        Path::new(FNOS_CERT_DIR),
        domain,
        current_time_ms()?,
    )
}

// 读取索引
fn read_index(index: &Path) -> io::Result<Vec<FnosCertificate>> {
    serde_json::from_slice(&read_regular(index, INDEX_LIMIT)?).map_err(invalid)
}

fn current_time_ms() -> io::Result<u128> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_millis())
        .map_err(invalid)
}

impl FnosCertificate {
    // 判断记录是否处于有效期
    fn is_current(&self, now: u128) -> bool {
        self.valid_from.is_none_or(|start| u128::from(start) <= now)
            && self.valid_to.is_none_or(|end| now < u128::from(end))
    }
}

pub(crate) fn domains() -> io::Result<Vec<String>> {
    listed_domains(Path::new(FNOS_INDEX), current_time_ms()?)
}

fn listed_domains(index: &Path, now: u128) -> io::Result<Vec<String>> {
    let mut domains = read_index(index)?
        .into_iter()
        // 排除无效的记录
        .filter(|record| record.is_current(now))
        // 规范化域名
        .filter_map(|record| normalize_domain(&record.domain?))
        .collect::<Vec<_>>();

    domains.sort_unstable();
    domains.dedup();

    Ok(domains)
}

pub(crate) fn normalize_domain(domain: &str) -> Option<String> {
    match domain.strip_prefix("*.") {
        Some(bare) => canonical_host(bare).map(|host| format!("*.{host}")),
        None => canonical_host(domain),
    }
}

// 将选中的证书域名转化成 证书路径
fn fnos_paths(index: &Path, root: &Path, domain: &str, now: u128) -> io::Result<Pair> {
    let records = read_index(index)?;
    let root = fs::canonicalize(root)?;
    // 找出同名、有效且最晚到期的记录；泛域名由后续 TLS SAN 校验匹配。
    let record = records
        .iter()
        .filter(|record| {
            record
                .domain
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(domain))
                && record.is_current(now)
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

    Ok((path_beneath(cert, &root)?, path_beneath(key, &root)?))
}

fn path_beneath(path: &Path, root: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid("fnOS certificate path is not absolute"));
    }

    let target = fs::canonicalize(path)?;

    // 确保证书在目录下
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
    fn certificate_catalog_only_returns_current_domain_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let index = dir.path().join("network_cert_all.conf");
        fs::write(
            &index,
            json!([
                {"domain":"*.Example.test", "privateKey":"/unreadable/key.pem", "validTo":20},
                {"domain":"*.example.test", "validTo":20},
                {"domain":"expired.example.test", "validTo":9},
                {"domain":"future.example.test", "validFrom":11},
                {"domain":"not a hostname"}
            ])
            .to_string(),
        )
        .unwrap();
        assert_eq!(listed_domains(&index, 10).unwrap(), ["*.example.test"]);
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
        let domain = "*.example.test";
        let old_record =
            json!({"domain":domain, "certificate":old, "privateKey":key, "validTo":12});
        let new_record = json!({"domain":domain, "certificate":leaf, "fullchain":chain, "privateKey":key, "validFrom":6, "validTo":20});
        fs::write(&index, json!([old_record, new_record]).to_string()).unwrap();
        // fnos_paths resolves aliases such as macOS's /var -> /private/var.
        let old = fs::canonicalize(old).unwrap();
        let chain = fs::canonicalize(chain).unwrap();
        let key = fs::canonicalize(key).unwrap();
        assert_eq!(
            fnos_paths(&index, &root, domain, 5).unwrap(),
            (old, key.clone())
        );
        assert_eq!(fnos_paths(&index, &root, domain, 9).unwrap(), (chain, key));
        assert!(fnos_paths(&index, &root, domain, 20).is_err());
        assert!(path_beneath(&index, &root).is_err());
    }
}
