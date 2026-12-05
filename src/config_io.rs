use serde::Serialize;
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

// 读取有大小限制的文件
pub(crate) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let read = || {
        let check = |meta: fs::Metadata| {
            // 确保是文件
            if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected a regular file",
                ));
            }
            // 文件过大
            if meta.len() > limit {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "file exceeds size limit",
                ));
            }
            Ok(())
        };

        check(fs::metadata(path)?)?;
        let file = File::open(path)?;
        // 第二次检查实际打开的文件, 避免打开前文件被替换
        check(file.metadata()?)?;

        let mut bytes = Vec::new();
        // 如果文件读取过程中增长, 最多读limit+1字节
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file exceeds size limit",
            ));
        }

        Ok(bytes)
    };

    read().map_err(|err| io::Error::new(err.kind(), format!("read {path:?}: {err}")))
}

// 通过临时文件替换配置
pub(crate) fn write_json(path: &Path, value: &impl Serialize, limit: u64) -> io::Result<()> {
    write_json_owned(path, value, limit, None)
}

pub(crate) fn write_json_owned(
    path: &Path,
    value: &impl Serialize,
    limit: u64,
    owner: Option<(u32, u32)>,
) -> io::Result<()> {
    // 生成完全JSON, 检查大小
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    if bytes.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration exceeds size limit",
        ));
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    // 在目标目录创建临时文件
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    // 写入完整内容
    temp.write_all(&bytes)?;
    // Set ownership on the open temporary file, never through a replaceable path.
    if let Some((uid, gid)) = owner {
        std::os::unix::fs::fchown(temp.as_file(), Some(uid), Some(gid))?;
    }
    // 同步文件
    temp.as_file().sync_all()?;
    // 原子替换目标文件
    temp.persist(path).map_err(|err| err.error)?;
    // 同步父目录
    if let Err(err) = File::open(parent).and_then(|dir| dir.sync_all()) {
        tracing::warn!(path = %parent.display(), error = %err, "Configuration saved but directory sync failed");
    }
    Ok(())
}
