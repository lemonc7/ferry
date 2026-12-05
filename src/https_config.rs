use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    sync::Mutex,
};

use crate::{
    config_io::{read_regular, write_json},
    fnos_certs, tls,
};
use sha2::{Digest, Sha256};

const CONFIG_LIMIT: u64 = 32 * 1024;

pub(crate) struct HttpsSettings {
    path: PathBuf,
    writer: Mutex<()>,
}

pub(crate) struct SettingsSnapshot {
    pub revision: String,
    pub config: io::Result<Option<HttpsConfig>>,
}

#[derive(Debug)]
pub(crate) enum SettingsError {
    Stale,
    Invalid(io::Error),
    Io(io::Error),
}

impl HttpsSettings {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            writer: Mutex::new(()),
        }
    }

    // 读取配置, 同时记录版本
    pub(crate) fn snapshot(&self) -> io::Result<SettingsSnapshot> {
        match read_regular(&self.path, CONFIG_LIMIT) {
            Ok(bytes) => Ok(SettingsSnapshot {
                revision: hex::encode(Sha256::digest(&bytes)),
                config: HttpsConfig::decode(&bytes).map(Some),
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(SettingsSnapshot {
                revision: "missing".into(),
                config: Ok(None),
            }),
            Err(err) => Err(err),
        }
    }

    // 保存前验证证书确实可用
    pub(crate) fn save(&self, config: HttpsConfig, revision: &str) -> Result<(), SettingsError> {
        self.save_with(config, revision, |config| {
            config
                .certificate_paths()
                .and_then(tls::load_config)
                .map(|_| ())
        })
    }

    fn save_with(
        &self,
        mut config: HttpsConfig,
        revision: &str,
        validate_certificate: impl FnOnce(&HttpsConfig) -> io::Result<()>,
    ) -> Result<(), SettingsError> {
        // 取得写锁
        let _writer = self.writer.lock().expect("HTTPS settings lock poisoned");
        // 重新读取当前版本
        let current = self.snapshot().map_err(SettingsError::Io)?;
        // 页面版本过期
        if revision != current.revision {
            return Err(SettingsError::Stale);
        }
        // 检查配置
        config.normalize().map_err(SettingsError::Invalid)?;
        // 检查证书
        validate_certificate(&config).map_err(SettingsError::Invalid)?;
        // 写入配置文件
        config.save(&self.path).map_err(SettingsError::Io)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpsConfig {
    pub port: u16,           // 反代共用的HTTPS端口
    pub certificate: String, // 飞牛证书记录名称，例如*.example.com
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

    // 从管理页表单构建
    pub(crate) fn new(port: u16, certificate: String) -> io::Result<Self> {
        let mut config = Self { port, certificate };

        config.normalize()?;
        Ok(config)
    }

    fn normalize(&mut self) -> io::Result<()> {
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

    pub(crate) fn save(&self, path: &Path) -> io::Result<()> {
        write_json(path, self, CONFIG_LIMIT)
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

    fn config(port: u16) -> HttpsConfig {
        HttpsConfig::new(port, "*.example.test".into()).unwrap()
    }

    // The fnOS index is unavailable on development machines. Keep the actual
    // transaction and substitute only the platform certificate validation.
    fn save(settings: &HttpsSettings, port: u16, revision: &str) -> Result<(), SettingsError> {
        settings.save_with(config(port), revision, |_| Ok(()))
    }

    #[test]
    fn concurrent_saves_accept_only_one_version() {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("https.json");
        let settings = Arc::new(HttpsSettings::new(path.clone()));
        let revision = settings.snapshot().unwrap().revision;
        let barrier = Arc::new(Barrier::new(2));
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = [443, 9443]
                .into_iter()
                .map(|port| {
                    let settings = settings.clone();
                    let revision = revision.clone();
                    let barrier = barrier.clone();
                    scope.spawn(move || {
                        barrier.wait();
                        (port, save(&settings, port, &revision))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results.iter().filter(|(_, result)| result.is_ok()).count(),
            1
        );
        assert_eq!(
            results
                .iter()
                .filter(|(_, result)| matches!(result, Err(SettingsError::Stale)))
                .count(),
            1
        );
        let winner = results.iter().find(|(_, result)| result.is_ok()).unwrap().0;
        assert_eq!(HttpsConfig::open(&path).unwrap().unwrap().port, winner);
    }

    #[test]
    fn external_edits_and_invalid_updates_do_not_overwrite_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("https.json");
        let settings = HttpsSettings::new(path.clone());
        let initial = settings.snapshot().unwrap().revision;
        config(443).save(&path).unwrap();
        let original = fs::read(&path).unwrap();
        assert!(matches!(
            save(&settings, 9443, &initial),
            Err(SettingsError::Stale)
        ));
        assert_eq!(fs::read(&path).unwrap(), original);

        let snapshot = settings.snapshot().unwrap();
        let mut invalid = config(9443);
        invalid.port = 0;
        assert!(matches!(
            settings.save_with(invalid, &snapshot.revision, |_| Ok(())),
            Err(SettingsError::Invalid(_))
        ));
        assert!(matches!(
            settings.save_with(config(9443), &snapshot.revision, |_| Err(io::Error::other(
                "unreadable certificate"
            ))),
            Err(SettingsError::Invalid(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), original);

        // A malformed file can be deliberately repaired from its own snapshot,
        // but a stale page must not overwrite it.
        fs::write(&path, b"invalid JSON").unwrap();
        assert!(matches!(
            save(&settings, 9443, &snapshot.revision),
            Err(SettingsError::Stale)
        ));
        let broken = settings.snapshot().unwrap();
        assert!(broken.config.is_err());
        save(&settings, 9443, &broken.revision).unwrap();
        assert_eq!(HttpsConfig::open(&path).unwrap().unwrap().port, 9443);
    }

    #[test]
    fn config_requires_one_certificate_and_a_valid_unified_port() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("https.json");
        assert!(HttpsConfig::open(&path).unwrap().is_none());
        for bad in [
            json!({"port":0, "certificate":"*.example.test"}),
            json!({"port":80, "certificate":"*.example.test"}),
            json!({"port":65536, "certificate":"*.example.test"}),
            json!({"port":443, "certificate":""}),
            json!({"port":443, "certificate":"a.example.test,b.example.test"}),
            json!({"port":443, "certificate":"*.example.test", "httpRedirect":{"mode":"disabled"}}),
        ] {
            fs::write(&path, bad.to_string()).unwrap();
            assert!(HttpsConfig::open(&path).is_err());
        }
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
}
