//! Run the verified candidate before replacing the installed image. The original
//! process retains the service PID and supervises subsequent upgrades too.
use super::*;
use tokio::process::{Child, Command};
use tokio::time::{Instant, sleep};

use std::ffi::OsString;

struct LaunchContext {
    cwd: PathBuf,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
}
static CONTEXT: OnceLock<LaunchContext> = OnceLock::new();

pub(super) fn capture_context() -> Result<()> {
    let context = LaunchContext {
        cwd: std::env::current_dir()?,
        args: std::env::args_os().skip(1).collect(),
        env: std::env::vars_os().collect(),
    };
    let _ = CONTEXT.set(context);
    Ok(())
}

pub(super) fn preflight() -> Result<()> {
    let ctx = CONTEXT.get().context("启动上下文不可用")?;
    ensure!(ctx.cwd.is_dir(), "原始工作目录不存在");
    ensure!(std::env::current_exe()?.is_file(), "当前程序已被删除");
    Ok(())
}

pub(super) fn outcome() -> &'static str {
    if inherited_dir()
        .is_some_and(|d| fs::read(d.join("accepted")).unwrap_or_default() == b"restart")
    {
        "restarted"
    } else {
        "updated"
    }
}

const RESULT: &str = "VNT_UPDATE_RESULT";
const TOKEN: &str = "VNT_UPDATE_TOKEN";
const RESTART: i32 = 75;
fn inherited_dir() -> Option<PathBuf> {
    std::env::var_os(WORK).map(PathBuf::from)
}
pub fn inherited_token() -> Option<String> {
    std::env::var(TOKEN).ok()
}
pub(super) fn workspace() -> Result<PathBuf> {
    if let Some(dir) = inherited_dir() {
        return Ok(dir);
    }
    let exe = std::env::current_exe()?;
    ensure!(exe.is_file(), "当前可执行文件已被替换");
    let mut guard = DIR.lock();
    if guard.is_none() {
        *guard = Some(
            tempfile::Builder::new()
                .prefix(".vnt-update-")
                .tempdir_in(exe.parent().context("缺少程序目录")?)
                .context("程序目录不可写")?,
        );
    }
    Ok(guard.as_ref().unwrap().path().to_owned())
}
pub(super) fn accepted() -> bool {
    inherited_dir().is_some_and(|dir| dir.join("accepted").is_file())
}

// Called only after binding the HTTP listener. Require all previously active
// networks to be running for consecutive observations before committing.
pub fn heartbeat(healthy: impl Fn(&[String]) -> bool + Send + 'static) {
    if std::env::var(RESULT).as_deref() != Ok("trial") {
        return;
    }
    let Some(dir) = inherited_dir() else { return };
    tokio::spawn(async move {
        let Ok(data) = fs::read(dir.join("active")) else {
            return;
        };
        let Ok(names) = serde_json::from_slice::<Vec<String>>(&data) else {
            return;
        };
        let mut ticks = 0;
        while !accepted() {
            sleep(Duration::from_secs(1)).await;
            ticks = if healthy(&names) { ticks + 1 } else { 0 };
            if ticks >= 6 {
                let _ = fs::write(dir.join("ready_build"), current_build().to_string());
                let _ = fs::write(dir.join("ready"), VERSION);
            }
        }
    });
}

fn launch(exe: &Path, dir: &Path, phase: &str, token: &str) -> Result<Child> {
    let ctx = CONTEXT.get().context("启动上下文不可用")?;
    Ok(Command::new(exe)
        .current_dir(&ctx.cwd)
        .args(&ctx.args)
        .env_clear()
        .envs(ctx.env.iter().map(|(k, v)| (k, v)))
        .env(WORK, dir)
        .env(RESULT, phase)
        .env(TOKEN, token)
        .kill_on_drop(true)
        .spawn()?)
}

fn commit(dir: &Path, exe: &Path) -> Result<()> {
    let next = dir.join("candidate.exe");
    #[cfg(unix)]
    {
        // If power is lost before the rename the original remains bootable.
        fs::rename(next, exe)?;
        if let Some(parent) = exe.parent() {
            let _ = fs::File::open(parent).and_then(|f| f.sync_all());
        }
    }
    #[cfg(windows)]
    {
        let previous = dir.join(format!("old-{}.exe", uuid::Uuid::new_v4()));
        fs::rename(exe, &previous)?;
        if let Err(e) = fs::rename(next, exe) {
            fs::rename(previous, exe)?;
            return Err(e.into());
        }
        if let Err(error) = fs::remove_file(&previous) {
            log::warn!("旧程序仍被占用，退出时清理: {error}");
        }
    }
    Ok(())
}

pub(super) fn cleanup_staging(dir: &Path) {
    for name in [
        "active",
        "version",
        "build",
        "operation",
        "ready",
        "ready_build",
        "package.zip",
        "candidate.exe",
    ] {
        if let Err(e) = fs::remove_file(dir.join(name))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            log::warn!("清理重启文件 {name} 失败: {e}");
        }
    }
}

async fn trial(dir: &Path, exe: &Path, token: &str, timeout: Duration) -> Result<Child> {
    let version = fs::read_to_string(dir.join("version"))?;
    let expected_build = fs::read_to_string(dir.join("build"))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let operation = fs::read_to_string(dir.join("operation"))?;
    let candidate = dir.join("candidate.exe");
    let program = match operation.as_str() {
        "restart" => exe,
        "update" => candidate.as_path(),
        _ => bail!("未知的重启方式"),
    };
    for name in ["accepted", "ready", "ready_build"] {
        if let Err(e) = fs::remove_file(dir.join(name))
            && e.kind() != std::io::ErrorKind::NotFound
        {
            return Err(e.into());
        }
    }
    let mut child = launch(program, dir, "trial", token)?;
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("新内核提前退出 {status}")
        }
        let version_ready = fs::read_to_string(dir.join("ready")).ok().as_ref() == Some(&version);
        let build_ready = expected_build == 0
            || fs::read_to_string(dir.join("ready_build"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                == Some(expected_build);
        if version_ready && build_ready {
            if operation == "update"
                && let Err(e) = commit(dir, exe)
            {
                let _ = child.kill().await;
                return Err(e);
            }
            if let Err(e) = fs::write(dir.join("accepted"), &operation) {
                log::error!("确认升级状态失败 {e}");
            }
            cleanup_staging(dir);
            return Ok(child);
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            bail!("新内核未通过启动检查")
        }
        sleep(Duration::from_millis(250)).await;
    }
}

async fn supervise_loop(dir: &Path, exe: &Path, token: &str, timeout: Duration) -> Result<()> {
    loop {
        let mut child = match trial(dir, exe, token, timeout).await {
            Ok(child) => child,
            Err(err) => {
                log::error!("更新失败，正在回滚: {err:#}");
                cleanup_staging(dir);
                launch(exe, dir, "rollback", token).context("旧版本重新启动失败")?
            }
        };
        #[cfg(unix)]
        let status = {
            use tokio::signal::unix::{SignalKind, signal};
            let mut terminate = signal(SignalKind::terminate())?;
            tokio::select! {
                result = child.wait() => result?,
                _ = terminate.recv() => {
                    if let Some(pid) = child.id() {
                        // The unreaped child owns this PID until wait() completes.
                        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM); }
                    }
                    if tokio::time::timeout(Duration::from_secs(8), child.wait()).await.is_err() {
                        let _ = child.kill().await;
                    }
                    return Ok(());
                }
            }
        };
        #[cfg(not(unix))]
        let status = child.wait().await?;
        if status.code() != Some(RESTART) {
            ensure!(status.success(), "内核退出 {status}");
            return Ok(());
        }
    }
}

pub fn supervise(token: &str) -> Result<()> {
    let Some(dir) = JOB.lock().take() else {
        return Ok(());
    };
    if inherited_dir().is_some() {
        std::process::exit(RESTART)
    }
    let _cleanup = DIR.lock().take();
    let exe = std::env::current_exe()?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(supervise_loop(&dir, &exe, token, Duration::from_secs(75)))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    fn script(path: &Path, body: &str) -> Result<()> {
        fs::write(path, format!("#!/bin/sh\n{body}\n"))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[tokio::test]
    async fn crash_hang_and_wrong_version_restore_old_process() -> Result<()> {
        for body in [
            "exit 1",
            "exec sleep 10",
            r#"echo wrong > "$VNT_UPDATE_WORK/ready"; exec sleep 10"#,
        ] {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let exe = dir.join("installed");
            script(
                &exe,
                r#"printf %s "$VNT_UPDATE_RESULT" > "$VNT_UPDATE_WORK/result""#,
            )?;
            let original = fs::read(&exe)?;
            script(&dir.join("candidate.exe"), body)?;
            capture_context()?;
            fs::write(dir.join("operation"), "update")?;
            fs::write(dir.join("version"), "2.0.28")?;
            fs::write(dir.join("ready"), "2.0.28")?;
            supervise_loop(dir, &exe, "test", Duration::from_millis(400)).await?;
            assert_eq!(fs::read(&exe)?, original);
            assert!(!dir.join("candidate.exe").exists());
            assert!(!dir.join("operation").exists());
            assert_eq!(fs::read_to_string(dir.join("result"))?, "rollback");
        }
        Ok(())
    }

    #[tokio::test]
    async fn commit_requires_fresh_ready_signal() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let exe = dir.join("installed");
        script(&exe, "exit 2")?;
        let next = dir.join("candidate.exe");
        script(
            &next,
            r#"printf 2.0.28 > "$VNT_UPDATE_WORK/ready"
while [ ! -f "$VNT_UPDATE_WORK/accepted" ]; do sleep 0.1; done"#,
        )?;
        let expected = fs::read(&next)?;
        capture_context()?;
        fs::write(dir.join("operation"), "update")?;
        fs::write(dir.join("version"), "2.0.28")?;
        supervise_loop(dir, &exe, "test", Duration::from_secs(3)).await?;
        assert_eq!(fs::read(exe)?, expected);
        assert!(!next.exists());
        assert!(!dir.join("operation").exists());
        assert_eq!(fs::read_to_string(dir.join("accepted"))?, "update");
        Ok(())
    }

    #[tokio::test]
    async fn restart_ignores_leftover_candidate() -> Result<()> {
        capture_context()?;
        let tmp = tempfile::tempdir()?;
        let dir = tmp.path();
        let exe = dir.join("installed");
        script(
            &exe,
            r#"printf 2.0.27 > "$VNT_UPDATE_WORK/ready"
while [ ! -f "$VNT_UPDATE_WORK/accepted" ]; do sleep 0.1; done"#,
        )?;
        script(&dir.join("candidate.exe"), "exit 1")?;
        fs::write(dir.join("operation"), "restart")?;
        fs::write(dir.join("version"), "2.0.27")?;
        tokio::time::timeout(
            Duration::from_secs(5),
            supervise_loop(dir, &exe, "test", Duration::from_secs(3)),
        )
        .await??;
        assert_eq!(fs::read_to_string(dir.join("accepted"))?, "restart");
        assert!(!dir.join("candidate.exe").exists());
        Ok(())
    }

    #[tokio::test]
    async fn same_version_upgrade_requires_matching_build_number() -> Result<()> {
        capture_context()?;
        // Mismatched build number triggers rollback
        {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let exe = dir.join("installed");
            script(
                &exe,
                r#"printf %s "$VNT_UPDATE_RESULT" > "$VNT_UPDATE_WORK/result""#,
            )?;
            let original = fs::read(&exe)?;
            script(
                &dir.join("candidate.exe"),
                r#"printf 42 > "$VNT_UPDATE_WORK/ready_build"
printf 2.0.30 > "$VNT_UPDATE_WORK/ready"
exec sleep 10"#,
            )?;
            fs::write(dir.join("operation"), "update")?;
            fs::write(dir.join("version"), "2.0.30")?;
            fs::write(dir.join("build"), "43")?;
            supervise_loop(dir, &exe, "test", Duration::from_millis(400)).await?;
            assert_eq!(fs::read(&exe)?, original);
            assert_eq!(fs::read_to_string(dir.join("result"))?, "rollback");
        }
        // Matching build number commits cleanly
        {
            let tmp = tempfile::tempdir()?;
            let dir = tmp.path();
            let exe = dir.join("installed");
            script(&exe, "exit 2")?;
            let next = dir.join("candidate.exe");
            script(
                &next,
                r#"printf 43 > "$VNT_UPDATE_WORK/ready_build"
printf 2.0.30 > "$VNT_UPDATE_WORK/ready"
while [ ! -f "$VNT_UPDATE_WORK/accepted" ]; do sleep 0.1; done"#,
            )?;
            let expected = fs::read(&next)?;
            fs::write(dir.join("operation"), "update")?;
            fs::write(dir.join("version"), "2.0.30")?;
            fs::write(dir.join("build"), "43")?;
            supervise_loop(dir, &exe, "test", Duration::from_secs(3)).await?;
            assert_eq!(fs::read(&exe)?, expected);
            assert_eq!(fs::read_to_string(dir.join("accepted"))?, "update");
        }
        Ok(())
    }
}
