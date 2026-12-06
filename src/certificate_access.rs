//! One-shot lifecycle commands. The HTTP service never calls these commands.
use crate::{directory, fnos_certs, https_config::HttpsConfig, security::SecurityConfig, tls};
use std::{
    collections::BTreeSet,
    env, fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const TREE_LIMIT: usize = 4096;

// Lifecycle scripts run as root, but the service owns only its data directory
// and these fixed files. Preserve their contents and lock inodes across upgrades.
fn prepare_data(dir: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let directory = fs::File::open(dir)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        return Err(invalid("应用数据路径必须是目录。"));
    }
    for name in [
        ".lifecycle.lock",
        ".lock",
        "service.pid",
        "ferry.log",
        "rules.json",
        "https.json",
    ] {
        let path = dir.join(name);
        let before = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err),
        };
        if !before.is_file() || before.nlink() != 1 {
            return Err(invalid(format!(
                "应用数据文件 {path:?} 必须是普通文件，不能使用符号链接或硬链接。"
            )));
        }
        // Read/write avoids blocking if a file is replaced by a FIFO while
        // opening it. Do not truncate, read, or write its contents.
        let file = fs::OpenOptions::new().read(true).write(true).open(&path)?;
        let opened = file.metadata()?;
        if !opened.is_file()
            || opened.nlink() != 1
            || opened.dev() != before.dev()
            || opened.ino() != before.ino()
        {
            return Err(invalid(format!(
                "应用数据文件 {path:?} 在权限准备时发生变化。"
            )));
        }
        std::os::unix::fs::fchown(&file, Some(uid), Some(gid))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    std::os::unix::fs::fchown(&directory, Some(uid), Some(gid))?;
    directory.set_permissions(fs::Permissions::from_mode(metadata.mode() | 0o700))
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn checked_output(command: &mut Command) -> io::Result<Output> {
    let output = command.output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "{}: {}",
            command.get_program().to_string_lossy(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output)
}

fn number(command: &mut Command) -> io::Result<u32> {
    String::from_utf8_lossy(&checked_output(command)?.stdout)
        .trim()
        .parse()
        .map_err(|_| invalid("invalid application user ID"))
}

struct PackageUser {
    name: String,
    uid: u32,
    gid: u32,
}

impl PackageUser {
    fn load() -> io::Result<Self> {
        let name = env::var("TRIM_USERNAME").map_err(|_| invalid("缺少飞牛应用用户。"))?;
        if name.is_empty() || name.starts_with('-') {
            return Err(invalid("无效的应用用户。"));
        }
        let uid = number(Command::new("id").args(["-u", &name]))?;
        let gid = number(Command::new("id").args(["-g", &name]))?;
        if uid == 0 {
            return Err(invalid("应用用户不能是 root。"));
        }
        Ok(Self { name, uid, gid })
    }

    fn can(&self, flag: &str, path: &Path) -> io::Result<bool> {
        Ok(Command::new("setpriv")
            .arg(format!("--reuid={}", self.uid))
            .arg(format!("--regid={}", self.gid))
            .args([
                "--init-groups",
                "--inh-caps=-all",
                "--ambient-caps=-all",
                "--bounding-set=-all",
                "--no-new-privs",
                "test",
                flag,
            ])
            .arg(path)
            .status()?
            .success())
    }
}

struct Layout {
    root: PathBuf,
    index: PathBuf,
    parents: BTreeSet<PathBuf>,
}

impl Layout {
    fn load() -> io::Result<Self> {
        let existing_or_original = |path: &str| match fs::canonicalize(path) {
            Ok(path) => Ok(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(PathBuf::from(path)),
            Err(error) => Err(error),
        };
        let root = existing_or_original(fnos_certs::FNOS_CERT_DIR)?;
        let index = existing_or_original(fnos_certs::FNOS_INDEX)?;
        let mut parents = BTreeSet::new();
        for path in [
            Path::new(fnos_certs::FNOS_CERT_DIR),
            Path::new(fnos_certs::FNOS_INDEX).parent().unwrap(),
            root.as_path(),
            index.parent().unwrap(),
        ] {
            for parent in path.ancestors().filter(|p| p.parent().is_some()) {
                match fs::canonicalize(parent) {
                    Ok(path) => {
                        parents.insert(path);
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                    Err(error) => return Err(error),
                }
            }
        }
        Ok(Self {
            root,
            index,
            parents,
        })
    }

    fn domain(&self, files: &(PathBuf, PathBuf)) -> io::Result<PathBuf> {
        let first = |path: &Path| -> io::Result<PathBuf> {
            let relative = path
                .strip_prefix(&self.root)
                .map_err(|_| invalid("证书不在系统证书目录中。"))?;
            let component = relative
                .components()
                .next()
                .ok_or_else(|| invalid("无效的证书目录。"))?;
            let domain = self.root.join(component);
            if !domain.is_dir() || domain == path {
                return Err(invalid("证书必须位于独立的域名目录中。"));
            }
            Ok(domain)
        };
        let domain = first(&files.0)?;
        if domain != first(&files.1)? {
            return Err(invalid("证书和私钥不在同一域名目录中。"));
        }
        Ok(domain)
    }
}

// Inspect only ordinary files/directories; never follow links encountered in a tree.
fn tree(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut entries = Vec::new();
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if !meta.is_dir() && !meta.is_file() {
            continue;
        }
        if entries.len() >= TREE_LIMIT {
            return Err(invalid("证书目录条目过多。"));
        }
        if meta.is_dir() {
            for child in fs::read_dir(&path)? {
                if pending.len() + entries.len() >= TREE_LIMIT {
                    return Err(invalid("证书目录条目过多。"));
                }
                pending.push(child?.path());
            }
        }
        entries.push(path);
    }
    Ok(entries)
}

fn acl(path: &Path) -> io::Result<String> {
    String::from_utf8(
        checked_output(Command::new("getfacl").args(["-cpn", "--"]).arg(path))?.stdout,
    )
    .map_err(|_| invalid("invalid ACL output"))
}

fn permissions(text: &str) -> u8 {
    text.bytes().fold(0, |bits, b| {
        bits | match b {
            b'r' => 4,
            b'w' => 2,
            b'x' => 1,
            _ => 0,
        }
    })
}

fn permission_text(bits: u8) -> String {
    [(4, 'r'), (2, 'w'), (1, 'x')]
        .map(|(bit, c)| if bits & bit != 0 { c } else { '-' })
        .into_iter()
        .collect()
}

// Expanding a mask must not silently activate permissions of another ACL entry.
fn grant_spec(text: &str, uid: u32, requested: u8, default: bool) -> io::Result<String> {
    let entries: Vec<_> = text
        .lines()
        .map(|line| line.split('#').next().unwrap().trim())
        .filter(|line| !line.is_empty())
        .collect();
    let prefix = if default { "default:" } else { "" };
    let mut relevant: Vec<&str> = entries
        .iter()
        .filter_map(|line| {
            if default {
                line.strip_prefix(prefix)
            } else if !line.starts_with("default:") {
                Some(*line)
            } else {
                None
            }
        })
        .collect();
    let new_default = default && relevant.is_empty();
    if new_default {
        relevant = entries
            .iter()
            .copied()
            .filter(|line| {
                line.starts_with("user::")
                    || line.starts_with("group::")
                    || line.starts_with("other::")
            })
            .collect();
    }
    let current = relevant
        .iter()
        .find_map(|line| line.strip_prefix("mask::"))
        .or_else(|| {
            relevant
                .iter()
                .find_map(|line| line.strip_prefix("group::"))
        })
        .ok_or_else(|| invalid("ACL 缺少基础用户组权限。"))?;
    let old_mask = permissions(current);
    let added = requested & !old_mask;
    let own = format!("user:{uid}:");
    for entry in &relevant {
        if (entry.starts_with("group:")
            || (entry.starts_with("user:")
                && !entry.starts_with("user::")
                && !entry.starts_with(&own)))
            && permissions(entry.rsplit(':').next().unwrap()) & added != 0
        {
            return Err(invalid(
                "证书 ACL mask 限制了读取权限；自动放宽会影响其他授权，请管理员检查 getfacl。",
            ));
        }
    }
    let mut spec = format!(
        "{prefix}user:{uid}:{},{prefix}mask::{}",
        permission_text(requested),
        permission_text(old_mask | requested)
    );
    if new_default {
        // Default ACLs replace umask. Do not copy a public directory's read
        // bit into future private-key files; retain only directory traversal.
        let other = relevant
            .iter()
            .find_map(|line| line.strip_prefix("other::"))
            .ok_or_else(|| invalid("ACL 缺少其他用户权限。"))?;
        spec.push_str(&format!(
            ",default:other::{}",
            permission_text(permissions(other) & 1)
        ));
    }
    Ok(spec)
}

fn grant(path: &Path, uid: u32, requested: u8, default: bool) -> io::Result<()> {
    let spec = grant_spec(&acl(path)?, uid, requested, default)?;
    checked_output(
        Command::new("setfacl")
            .args(["-n", "-m", &spec, "--"])
            .arg(path),
    )?;
    Ok(())
}

fn revoke(path: &Path, uid: u32) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let text = acl(path)?;
    for prefix in ["", "default:"] {
        let entry = format!("{prefix}user:{uid}:");
        if text.lines().any(|line| line.starts_with(&entry)) {
            let entry = format!("{prefix}user:{uid}");
            checked_output(
                Command::new("setfacl")
                    .args(["-n", "-x", &entry, "--"])
                    .arg(path),
            )?;
        }
    }
    Ok(())
}

fn cleanup(layout: &Layout, user: &PackageUser, keep: Option<&Path>) -> io::Result<()> {
    let entries = if layout.root.is_dir() {
        tree(&layout.root)?
    } else {
        vec![]
    };
    for path in entries {
        if keep.is_none_or(|domain| !path.starts_with(domain)) && path != layout.root {
            revoke(&path, user.uid)?;
        }
    }
    if keep.is_none() {
        for path in &layout.parents {
            revoke(path, user.uid)?;
        }
        revoke(&layout.index, user.uid)?;
    }
    Ok(())
}

fn prepare(layout: &Layout, user: &PackageUser, config: &HttpsConfig) -> io::Result<PathBuf> {
    let files = config.certificate_paths()?;
    tls::load_config(files.clone())?;
    let domain = layout.domain(&files)?;
    let mut directories = BTreeSet::from([domain.clone()]);
    for path in [&files.0, &files.1] {
        // A named-user ACL cannot restrict the file owner; refuse that layout.
        if fs::metadata(path)?.uid() == user.uid {
            return Err(invalid("系统证书不应属于 Ferry 应用用户。"));
        }
        for parent in path
            .parent()
            .unwrap()
            .ancestors()
            .take_while(|p| p.starts_with(&domain))
        {
            directories.insert(parent.to_owned());
        }
    }
    for path in &directories {
        if fs::metadata(path)?.uid() == user.uid {
            return Err(invalid("系统证书目录不应属于 Ferry 应用用户。"));
        }
    }
    for path in &layout.parents {
        if !user.can("-x", path)? {
            grant(path, user.uid, 1, false)?;
        }
    }
    if !user.can("-r", &layout.index)? {
        grant(&layout.index, user.uid, 4, false)?;
    }
    for path in [&files.0, &files.1] {
        grant(path, user.uid, 4, false)?;
    }
    for path in &directories {
        grant(path, user.uid, 5, false)?;
        grant(path, user.uid, 5, true)?;
        if !user.can("-x", path)? || user.can("-w", path)? {
            return Err(invalid(format!(
                "应用用户对证书目录 {path:?} 未获得预期的只读权限。"
            )));
        }
    }
    for path in [&files.0, &files.1] {
        if !user.can("-r", path)? || user.can("-w", path)? {
            return Err(invalid(format!(
                "应用用户对 {path:?} 未获得预期的只读权限。"
            )));
        }
    }
    Ok(domain)
}

fn wizard_config() -> io::Result<HttpsConfig> {
    let port = env::var("wizard_https_port")
        .map_err(|_| invalid("请在飞牛应用设置中填写 HTTPS 端口。"))?
        .trim()
        .parse()
        .map_err(|_| invalid("HTTPS 端口必须是 1–65535 的整数。"))?;
    let certificate = env::var("wizard_certificate")
        .map_err(|_| invalid("请在飞牛应用设置中填写系统证书名称。"))?;
    let mut config = HttpsConfig::new(port, certificate)?;
    config.security = SecurityConfig::from_wizard(|name| match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => Err(invalid("应用安全设置须为 UTF-8 文本。")),
    })?;
    Ok(config)
}

pub(crate) fn run(action: &str) -> io::Result<()> {
    if !matches!(
        action,
        "check-settings"
            | "configure"
            | "prepare-data"
            | "prepare-certificates"
            | "revoke-certificates"
    ) {
        return Err(invalid("unknown Ferry command"));
    }
    if number(Command::new("id").arg("-u"))? != 0 {
        return Err(invalid("应用权限准备命令只能由 root 生命周期脚本执行。"));
    }
    if action == "prepare-data" {
        let user = PackageUser::load()?;
        return prepare_data(&directory("TRIM_PKGVAR")?, user.uid, user.gid);
    }
    // Fail before modifying ACLs if either tool is missing.
    checked_output(Command::new("getfacl").arg("--version"))?;
    checked_output(Command::new("setfacl").arg("--version"))?;
    let user = PackageUser::load()?;
    let layout = Layout::load()?;
    if action == "revoke-certificates" {
        cleanup(&layout, &user, None)?;
        tracing::info!(user = %user.name, "Certificate ACLs revoked");
        return Ok(());
    }
    let config_path = directory("TRIM_PKGVAR")?.join("https.json");
    let config = if matches!(action, "check-settings" | "configure") {
        wizard_config()?
    } else {
        let Some(config) = HttpsConfig::open(&config_path)? else {
            return Ok(());
        };
        config
    };
    if action == "check-settings" {
        tls::load_config(config.certificate_paths()?)?;
        return Ok(());
    }
    let domain = prepare(&layout, &user, &config)?;
    if action == "configure" {
        config.save_for(&config_path, user.uid, user.gid)?;
    }
    cleanup(&layout, &user, Some(&domain))?;
    tracing::info!(user = %user.name, certificate = %config.certificate, port = config.port, "Certificate access prepared");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn data_preparation_preserves_contents_and_lock_inodes_and_ignores_other_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let owner = fs::metadata(dir).unwrap();
        let names = [
            ".lifecycle.lock",
            ".lock",
            "service.pid",
            "ferry.log",
            "rules.json",
            "https.json",
        ];
        let mut inodes = Vec::new();
        for name in names {
            let path = dir.join(name);
            fs::write(&path, name).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            inodes.push(fs::metadata(path).unwrap().ino());
        }
        let unrelated = dir.join("other-data");
        fs::write(&unrelated, "untouched").unwrap();
        let unrelated_mode = fs::metadata(&unrelated).unwrap().mode();
        for _ in 0..2 {
            prepare_data(dir, owner.uid(), owner.gid()).unwrap();
            for (name, inode) in names.into_iter().zip(&inodes) {
                let path = dir.join(name);
                let metadata = fs::metadata(&path).unwrap();
                assert_eq!(metadata.ino(), *inode);
                assert_eq!(metadata.uid(), owner.uid());
                assert_eq!(metadata.gid(), owner.gid());
                assert_eq!(metadata.mode() & 0o777, 0o600);
                assert_eq!(fs::read_to_string(path).unwrap(), name);
            }
        }
        assert_eq!(fs::metadata(&unrelated).unwrap().mode(), unrelated_mode);
        assert_eq!(fs::read_to_string(unrelated).unwrap(), "untouched");
    }

    #[test]
    fn data_preparation_rejects_links_and_non_regular_files_without_changing_their_targets() {
        for hard_link in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path().join("data");
            fs::create_dir(&dir).unwrap();
            let target = temp.path().join("outside");
            fs::write(&target, "private").unwrap();
            let before = fs::metadata(&target).unwrap();
            let link = dir.join(".lifecycle.lock");
            if hard_link {
                fs::hard_link(&target, &link).unwrap();
            } else {
                symlink(&target, &link).unwrap();
            }
            assert!(prepare_data(&dir, before.uid(), before.gid()).is_err());
            let after = fs::metadata(&target).unwrap();
            assert_eq!(after.mode(), before.mode());
            assert_eq!(after.uid(), before.uid());
            assert_eq!(after.gid(), before.gid());
            assert_eq!(fs::read_to_string(target).unwrap(), "private");
        }
        let temp = tempfile::tempdir().unwrap();
        let owner = fs::metadata(temp.path()).unwrap();
        fs::create_dir(temp.path().join(".lifecycle.lock")).unwrap();
        assert!(prepare_data(temp.path(), owner.uid(), owner.gid()).is_err());
    }

    struct Lifecycle {
        temp: tempfile::TempDir,
    }

    impl Lifecycle {
        fn new() -> Self {
            let temp = tempfile::tempdir().unwrap();
            for path in [
                "cmd",
                "app",
                "volume/@appdata/ferry",
                "volume/@appconf/ferry",
                "volume/@apptemp/ferry",
                "volume/@apphome/ferry",
            ] {
                fs::create_dir_all(temp.path().join(path)).unwrap();
            }
            for (name, script) in [
                (
                    "config_callback",
                    include_str!("../fpk/cmd/config_callback"),
                ),
                ("uninstall_init", include_str!("../fpk/cmd/uninstall_init")),
            ] {
                fs::write(temp.path().join("cmd").join(name), script).unwrap();
            }
            for (path, script) in [
                (
                    "cmd/main",
                    "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$TRACE\"\nif [ \"$1\" = status ]; then exit \"${STATUS:-0}\"; fi\nexit 0\n",
                ),
                (
                    "cmd/certificate",
                    "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$TRACE\"\ncase \"$1\" in configure) exit \"${CONFIGURE_CODE:-0}\" ;; revoke-certificates) exit \"${REVOKE_CODE:-0}\" ;; esac\n",
                ),
            ] {
                let path = temp.path().join(path);
                fs::write(&path, script).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            fs::write(
                temp.path().join("volume/@appdata/ferry/rules.json"),
                "retained",
            )
            .unwrap();
            Self { temp }
        }

        fn command(&self, script: &str) -> Command {
            let root = self.temp.path();
            let mut command = Command::new("sh");
            command
                .arg(root.join("cmd").join(script))
                .env("TRACE", root.join("trace"))
                .env("TRIM_APPDEST", root.join("app"))
                .env("TRIM_APPDEST_VOL", root.join("volume"))
                .env("TRIM_PKGVAR", root.join("volume/@appdata/ferry"))
                .env("TRIM_PKGETC", root.join("volume/@appconf/ferry"))
                .env("TRIM_PKGTMP", root.join("volume/@apptemp/ferry"))
                .env("TRIM_PKGHOME", root.join("volume/@apphome/ferry"));
            command
        }

        fn trace(&self) -> String {
            fs::read_to_string(self.temp.path().join("trace")).unwrap_or_default()
        }
    }

    #[test]
    fn startup_tool_failures_reach_the_application_center_after_certificate_preparation() {
        for (failure, expected) in [
            ("data", "data permission denied"),
            ("privilege", "setpriv: permission denied"),
            ("lock", "flock: permission denied"),
        ] {
            let fixture = Lifecycle::new();
            let root = fixture.temp.path();
            let tools = root.join("tools");
            fs::create_dir(&tools).unwrap();
            let script = include_str!("../fpk/cmd/main").replace(
                "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
                &format!("PATH={}:\"$PATH\"", tools.display()),
            );
            fs::write(root.join("cmd/main"), script).unwrap();
            for (name, script) in [
                (
                    "id",
                    "#!/bin/sh\nif [ \"${2:-}\" = ferry ] || [ \"${TEST_DROPPED:-}\" = 1 ]; then echo 1001; else echo 0; fi\n",
                ),
                (
                    "setpriv",
                    "#!/bin/sh\nif [ \"$START_FAILURE\" = privilege ]; then echo 'setpriv: permission denied' >&2; exit 1; fi\nexport TEST_DROPPED=1\nwhile [ \"$#\" -gt 0 ]; do case \"$1\" in --*) shift ;; *) exec \"$@\" ;; esac; done\nexit 1\n",
                ),
                ("start-stop-daemon", "#!/bin/sh\nexit 3\n"),
                (
                    "flock",
                    "#!/bin/sh\necho 'flock: permission denied' >&2\nexit 1\n",
                ),
            ] {
                let path = tools.join(name);
                fs::write(&path, script).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            for (name, script) in [
                ("ferry", "#!/bin/sh\nexit 1\n"),
                (
                    "certificate",
                    "#!/bin/sh\nprintf '%s\\n' \"$1\" >> \"$TRACE\"\nif [ \"$1\" = prepare-data ] && [ \"$START_FAILURE\" = data ]; then echo 'data permission denied' >&2; exit 1; fi\nif [ \"$1\" = prepare-certificates ]; then echo 'Certificate access prepared' >&2; fi\n",
                ),
            ] {
                let path = root.join("cmd").join(name);
                fs::write(&path, script).unwrap();
                fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let log = root.join("application-center.log");
            let output = fixture
                .command("main")
                .arg("start")
                .env("TRIM_USERNAME", "ferry")
                .env("TRIM_GROUPNAME", "ferry")
                .env("TRIM_TEMP_LOGFILE", &log)
                .env("START_FAILURE", failure)
                .env_remove("TEST_DROPPED")
                .output()
                .unwrap();
            assert!(!output.status.success());
            let log = fs::read_to_string(log).unwrap();
            if failure == "data" {
                assert_eq!(fixture.trace(), "prepare-data\n");
                assert!(!log.contains("Certificate access prepared"));
            } else {
                assert_eq!(fixture.trace(), "prepare-data\nprepare-certificates\n");
                assert_eq!(log.matches("Certificate access prepared").count(), 1);
            }
            assert_eq!(log.matches(expected).count(), 1, "{log}");
            if failure == "lock" {
                assert_eq!(log.matches("无法取得服务启停锁。").count(), 1, "{log}");
            }
        }
    }

    #[test]
    fn configuration_restarts_only_running_services_after_successful_save() {
        for (status, configure, success, expected) in [
            ("0", "0", true, "status\nconfigure\nstop\nstart\n"),
            ("3", "0", true, "status\nconfigure\n"),
            ("0", "1", false, "status\nconfigure\n"),
            ("1", "0", false, "status\n"),
        ] {
            let fixture = Lifecycle::new();
            let output = fixture
                .command("config_callback")
                .env("STATUS", status)
                .env("CONFIGURE_CODE", configure)
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                success,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(fixture.trace(), expected);
        }
    }

    #[test]
    fn uninstall_revokes_access_before_delete_and_also_when_data_is_retained() {
        for (choice, revoke, success, data_retained) in [
            ("keep", "0", true, true),
            ("delete", "0", true, false),
            ("delete", "1", false, true),
        ] {
            let fixture = Lifecycle::new();
            let output = fixture
                .command("uninstall_init")
                .env("wizard_data_action", choice)
                .env("REVOKE_CODE", revoke)
                .output()
                .unwrap();
            assert_eq!(
                output.status.success(),
                success,
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(fixture.trace(), "stop\nrevoke-certificates\n");
            assert_eq!(
                fixture
                    .temp
                    .path()
                    .join("volume/@appdata/ferry/rules.json")
                    .exists(),
                data_retained
            );
        }
        let fixture = Lifecycle::new();
        let output = fixture
            .command("uninstall_init")
            .env("wizard_data_action", "delete")
            .env("TRIM_PKGVAR", fixture.temp.path())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(fixture.trace().is_empty());
    }

    #[test]
    fn grants_read_only_without_changing_group_write_permissions() {
        let acl = "user::rw-\ngroup::rw-\nother::---\n";
        assert_eq!(
            grant_spec(acl, 948, 4, false).unwrap(),
            "user:948:r--,mask::rw-"
        );
    }

    #[test]
    fn masks_do_not_reactivate_other_users_or_groups() {
        let acl = "user::rw-\nuser:1000:rw-\ngroup::---\nmask::---\nother::---\n";
        assert!(grant_spec(acl, 948, 4, false).is_err());
        let own = "user::rw-\nuser:948:rw-\ngroup::---\nmask::---\nother::---\n";
        assert_eq!(
            grant_spec(own, 948, 4, false).unwrap(),
            "user:948:r--,mask::r--"
        );
    }

    #[test]
    fn default_acl_keeps_existing_rules_and_adds_no_write_permission() {
        let acl = "user::rwx\ngroup::r-x\nother::---\n";
        assert_eq!(
            grant_spec(acl, 948, 5, true).unwrap(),
            "default:user:948:r-x,default:mask::r-x,default:other::---"
        );
        let acl = format!(
            "{acl}default:user::rwx\ndefault:user:1000:rwx\ndefault:group::---\ndefault:mask::---\ndefault:other::---\n"
        );
        assert!(grant_spec(&acl, 948, 5, true).is_err());
    }

    #[test]
    fn new_default_does_not_make_private_files_world_readable() {
        let acl = "user::rwx\ngroup::r-x\nother::r-x\n";
        assert!(
            grant_spec(acl, 948, 5, true)
                .unwrap()
                .ends_with("default:other::--x")
        );
    }

    #[test]
    fn tree_does_not_follow_links_or_include_external_files() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret"), b"test").unwrap();
        fs::write(dir.path().join("cert"), b"test").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let entries = tree(dir.path()).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(!entries.iter().any(|p| p.starts_with(outside.path())));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn real_acls_inherit_read_access_and_cleanup_preserves_other_users() {
        checked_output(Command::new("getfacl").arg("--version"))
            .expect("install the acl package to run Linux ACL tests");
        let root = tempfile::tempdir().unwrap();
        let selected = root.path().join("selected");
        let old = root.path().join("old");
        fs::create_dir(&selected).unwrap();
        fs::create_dir(&old).unwrap();
        fs::set_permissions(&selected, fs::Permissions::from_mode(0o755)).unwrap();
        grant(&selected, 948, 5, false).unwrap();
        grant(&selected, 948, 5, true).unwrap();
        let renewed = selected.join("renewed");
        fs::create_dir(&renewed).unwrap();
        let key = renewed.join("key.pem");
        fs::write(&key, b"test only").unwrap();
        assert!(acl(&key).unwrap().contains("user:948:r-x"));
        assert!(acl(&key).unwrap().contains("effective:r--"));
        assert_eq!(fs::metadata(&key).unwrap().permissions().mode() & 0o004, 0);
        grant(&old, 948, 5, false).unwrap();
        grant(&old, 948, 5, true).unwrap();
        grant(&old, 949, 5, false).unwrap();
        let layout = Layout {
            root: root.path().to_owned(),
            index: root.path().join("missing-index"),
            parents: BTreeSet::new(),
        };
        let user = PackageUser {
            name: "test".into(),
            uid: 948,
            gid: 0,
        };
        cleanup(&layout, &user, Some(&selected)).unwrap();
        assert!(!acl(&old).unwrap().contains("user:948:"));
        assert!(acl(&old).unwrap().contains("user:949:r-x"));
        assert!(acl(&key).unwrap().contains("user:948:r-x"));
        assert!(acl(&key).unwrap().contains("effective:r--"));
        cleanup(&layout, &user, None).unwrap();
        for path in tree(root.path()).unwrap() {
            assert!(!acl(&path).unwrap().contains("user:948:"));
        }
        assert!(acl(&old).unwrap().contains("user:949:r-x"));
    }

    #[test]
    fn certificate_and_key_must_share_a_domain_directory() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("one")).unwrap();
        fs::create_dir(dir.path().join("two")).unwrap();
        let layout = Layout {
            root: dir.path().to_owned(),
            index: dir.path().join("index"),
            parents: BTreeSet::new(),
        };
        assert!(
            layout
                .domain(&(dir.path().join("one/cert"), dir.path().join("two/key")))
                .is_err()
        );
        assert!(
            layout
                .domain(&(dir.path().join("one/cert"), PathBuf::from("/etc/shadow")))
                .is_err()
        );
        assert_eq!(
            layout
                .domain(&(dir.path().join("one/cert"), dir.path().join("one/key")))
                .unwrap(),
            dir.path().join("one")
        );
    }
}
