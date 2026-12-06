use crate::{
    config_io::{read_regular, write_json_owned},
    fnos_certs,
    security::SecurityConfig,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};
const CONFIG_LIMIT: u64 = 32 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpsConfig {
    pub port: u16,           // 反代共用的HTTPS端口
    pub certificate: String, // 飞牛证书记录名称，例如*.example.com
    pub security: SecurityConfig,
}

impl HttpsConfig {
    pub(crate) fn open(path: &Path) -> io::Result<Option<Self>> {
        // 读取配置
        let bytes = match read_regular(path, CONFIG_LIMIT) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        Self::decode(&bytes).map(Some)
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut config: Self = serde_json::from_slice(bytes).map_err(invalid)?;
        // 校验配置
        config.normalize()?;
        Ok(config)
    }

    // 从飞牛安装或配置向导构建
    pub(crate) fn new(port: u16, certificate: String) -> io::Result<Self> {
        let mut config = Self {
            port,
            certificate,
            security: SecurityConfig::default(),
        };

        config.normalize()?;
        Ok(config)
    }

    fn normalize(&mut self) -> io::Result<()> {
        self.security.validate().map_err(invalid)?;
        if self.port == 0 || self.port == 80 {
            return Err(invalid(
                "反代端口请使用 443 或其他非零端口；80 用于标准 HTTP 跳转。",
            ));
        }
        self.certificate = fnos_certs::normalize_domain(self.certificate.trim())
            .ok_or_else(|| invalid("请选择一个有效的飞牛系统证书。"))?;
        Ok(())
    }

    // 找到所选的证书文件
    pub(crate) fn certificate_paths(&self) -> io::Result<(PathBuf, PathBuf)> {
        fnos_certs::load(&self.certificate)
    }

    // HTTP的重定向端口
    pub(crate) fn http_port(&self) -> Option<u16> {
        (self.port == 443).then_some(80)
    }

    pub(crate) fn save_for(&self, path: &Path, uid: u32, gid: u32) -> io::Result<()> {
        self.security.validate().map_err(invalid)?;
        write_json_owned(path, self, CONFIG_LIMIT, Some((uid, gid)))
    }

    #[cfg(test)]
    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        write_json_owned(path, self, CONFIG_LIMIT, None)
    }
}

fn invalid(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    #[test]
    fn config_requires_one_certificate_and_a_valid_unified_port() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("https.json");
        assert!(HttpsConfig::open(&path).unwrap().is_none());
        for mut bad in [
            json!({"port":0, "certificate":"*.example.test"}),
            json!({"port":80, "certificate":"*.example.test"}),
            json!({"port":65536, "certificate":"*.example.test"}),
            json!({"port":443, "certificate":""}),
            json!({"port":443, "certificate":"a.example.test,b.example.test"}),
            json!({"port":443, "certificate":"*.example.test", "httpRedirect":{"mode":"disabled"}}),
        ] {
            bad["security"] = serde_json::to_value(SecurityConfig::default()).unwrap();
            fs::write(&path, bad.to_string()).unwrap();
            assert!(HttpsConfig::open(&path).is_err());
        }
        fs::write(&path, r#"{"port":443,"certificate":"*.example.test"}"#).unwrap();
        assert!(HttpsConfig::open(&path).is_err());
        for port in [443, 9443, 65535] {
            HttpsConfig::new(port, " *.EXAMPLE.test ".into())
                .unwrap()
                .save(&path)
                .unwrap();
            let config = HttpsConfig::open(&path).unwrap().unwrap();
            assert_eq!(config.certificate, "*.example.test");
            assert_eq!(config.port, port);
        }
    }

    #[test]
    fn lifecycle_save_assigns_the_open_file_owner_without_following_target_links() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        let dir = tempfile::tempdir().unwrap();
        let owner = fs::metadata(dir.path()).unwrap();
        let original = dir.path().join("other.json");
        fs::write(&original, "unchanged").unwrap();
        let path = dir.path().join("https.json");
        symlink(&original, &path).unwrap();
        let mut config = HttpsConfig::new(9443, "*.example.test".into()).unwrap();
        config.security = SecurityConfig {
            requests_per_second: 20,
            ..Default::default()
        };
        config.save_for(&path, owner.uid(), owner.gid()).unwrap();
        assert_eq!(fs::read_to_string(original).unwrap(), "unchanged");
        let saved = fs::symlink_metadata(&path).unwrap();
        assert!(saved.is_file());
        assert_eq!((saved.uid(), saved.gid()), (owner.uid(), owner.gid()));
        assert_eq!(saved.permissions().mode() & 0o777, 0o600);
        let loaded = HttpsConfig::open(&path).unwrap().unwrap();
        assert_eq!(loaded.port, 9443);
        assert_eq!(loaded.security.requests_per_second, 20);
        let saved = fs::read(&path).unwrap();
        config.port = 1234;
        config.security.max_connections = 100_001;
        assert!(config.save_for(&path, owner.uid(), owner.gid()).is_err());
        assert_eq!(fs::read(&path).unwrap(), saved);
    }
}
