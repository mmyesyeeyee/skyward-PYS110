//! Sandboxed launcher and IPC bridge for `aera-browser-worker` on Android.

use crate::protocol::{Kind, Message, SHARED_BYTES};
use anyhow::{bail, Context, Result};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{chown, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr;

const BROWSER_UID: libc::uid_t = 99090;
const BROWSER_GID: libc::gid_t = 99090;
const AID_INET: libc::gid_t = 3003;
const STDERR_CAP: usize = 4096;
const RAMDISK_FONT: &str = "/skyward/MiSansVF.ttf";
#[cfg(target_arch = "aarch64")]
const WPE_HOOK_SO: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/libskyward_wpe_hook.so"));

pub struct LaunchConfig {
    pub rootfs: PathBuf,
    pub work_dir: PathBuf,
    pub downloads_dir: Option<PathBuf>,
    pub profile_dir: Option<PathBuf>,
    pub dns_servers: Vec<Ipv4Addr>,
}

pub struct BrowserSession {
    child: libc::pid_t,
    sock: OwnedFd,
    stderr_fd: OwnedFd,
    stderr_buf: String,
    _memfd: OwnedFd,
    shm: *mut u8,
}

struct ChildMounts {
    /// runtime rootfs 的顶层目录 → jail 内对应路径。逐个 bind 进 tmpfs 根，
    /// 而不是把整个 rootfs bind 成 `/`：worker 要求 `statfs("/")` 是
    /// tmpfs/ramfs 且只读（0x18964 检查函数），ext4 bind 过去必挂。
    rootfs_binds: Vec<(CString, CString)>,
    jail: CString,
    jail_tmp: CString,
    jail_downloads: CString,
    jail_profile: CString,
    jail_resolv: CString,
    resolv_src: CString,
    dl_src: Option<CString>,
    prof_src: Option<CString>,
    font_bind: Option<(&'static CStr, CString)>,
    /// jail 内要创建的目录（bind 挂点，stub 文件的父目录）。
    jail_dirs: Vec<CString>,
    /// work_dir/extra-libs 里的附加库（如 lavapipe 软渲染栈）→ jail 内
    /// /usr/lib/<名>；*.json 是 Vulkan ICD 描述，挂到 /usr/share/vulkan/icd.d/。
    /// adb 以 shell 身份推不进 root 属主的 rootfs，bind 挂载零拷贝又免提权。
    extra_binds: Vec<(CString, CString)>,
    dev_binds: [(&'static CStr, CString); 7],
}

impl ChildMounts {
    fn prepare(jail: &Path, cfg: &LaunchConfig) -> Result<Self> {
        let font_bind = Path::new(RAMDISK_FONT)
            .exists()
            .then(|| cstr(&jail.join("usr/share/fonts/skyward/MiSansVF.ttf")).map(|dst| (c"/skyward/MiSansVF.ttf", dst)))
            .transpose()?;
        // dev/tmp/downloads/profile 是 `prepare_jail_stubs` 建的 stub 目录，
        // 不是 runtime 的内容，不进 jail；data/sys/proc 也是 worker 点名
        // 禁止出现在 `/` 下的路径，永远跳过。
        const SKIP_DIRS: &[&str] = &["dev", "tmp", "downloads", "profile", "data", "sys", "proc"];
        let mut rootfs_binds = Vec::new();
        for entry in fs::read_dir(&cfg.rootfs).with_context(|| format!("read {}", cfg.rootfs.display()))? {
            let entry = entry.with_context(|| format!("entry in {}", cfg.rootfs.display()))?;
            if !entry.file_type().with_context(|| format!("stat {}", entry.path().display()))?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            if SKIP_DIRS.iter().any(|skip| name == *skip) {
                continue;
            }
            rootfs_binds.push((cstr(&entry.path())?, cstr(&jail.join(&name))?));
        }
        let mut extra_binds = Vec::new();
        let extras = cfg.work_dir.join("extra-libs");
        if let Ok(entries) = fs::read_dir(&extras) {
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_file()) {
                    continue;
                }
                let name = entry.file_name();
                // ICD 描述挂 vulkan 目录，其余按库挂 /usr/lib。
                let target = if name.to_string_lossy().ends_with(".json") {
                    jail.join("usr/share/vulkan/icd.d").join(&name)
                } else {
                    jail.join("usr/lib").join(&name)
                };
                extra_binds.push((cstr(&entry.path())?, cstr(&target)?));
            }
        }
        Ok(Self {
            rootfs_binds,
            extra_binds,
            jail: cstr(jail)?,
            jail_tmp: cstr(&jail.join("tmp"))?,
            jail_downloads: cstr(&jail.join("downloads"))?,
            jail_profile: cstr(&jail.join("profile"))?,
            jail_resolv: cstr(&jail.join("etc/resolv.conf"))?,
            resolv_src: cstr(&cfg.work_dir.join("resolv.conf"))?,
            dl_src: cfg.downloads_dir.as_ref().map(|p| cstr(p)).transpose()?,
            prof_src: cfg.profile_dir.as_ref().map(|p| cstr(p)).transpose()?,
            font_bind,
            // dev 给设备节点挂点用；tmp/downloads/profile 是 jail 内 tmpfs 的挂点
            // ——它们在 SKIP_DIRS 里，旧代码靠 rootfs 整体 bind 带进来，现在必须自己建。
            jail_dirs: vec![
                cstr(&jail.join("dev"))?,
                cstr(&jail.join("dev/dri"))?,
                cstr(&jail.join("tmp"))?,
                cstr(&jail.join("downloads"))?,
                cstr(&jail.join("profile"))?,
            ],
            dev_binds: [
                (c"/dev/null", cstr(&jail.join("dev/null"))?),
                (c"/dev/urandom", cstr(&jail.join("dev/urandom"))?),
                (c"/dev/zero", cstr(&jail.join("dev/zero"))?),
                (c"/dev/kgsl-3d0", cstr(&jail.join("dev/kgsl-3d0"))?),
                (c"/dev/ion", cstr(&jail.join("dev/ion"))?),
                // MTK 的 GPU 走 DRM：card0 是主节点，renderD128 是渲染节点。
                // 少了它们，WPE 自带的 Mesa 走 Zink(Vulkan) 会
                // "vkEnumeratePhysicalDevices failed"，EGL 初始化失败直接退出。
                (c"/dev/dri/card0", cstr(&jail.join("dev/dri/card0"))?),
                (c"/dev/dri/renderD128", cstr(&jail.join("dev/dri/renderD128"))?),
            ],
        })
    }
}

// SAFETY: `shm` points to an `OwnedFd`-backed `memfd` mapping kept alive until `Drop` (`munmap`),
// and is only accessed by the single `BrowserSession` owner.
unsafe impl Send for BrowserSession {}

impl BrowserSession {
    /// Launch `aera-browser-worker` in a minimal read-only namespace jail.
    pub fn spawn(cfg: &LaunchConfig) -> Result<Self> {
        prepare_jail_stubs(&cfg.rootfs, &cfg.work_dir, &cfg.dns_servers)?;
        let jail = cfg.work_dir.join("jail");
        fs::create_dir_all(&jail).with_context(|| format!("make {}", jail.display()))?;

        let memfd = create_shared_memfd()?;
        let shm = unsafe {
            libc::mmap(
                ptr::null_mut(),
                SHARED_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                memfd.as_raw_fd(),
                0,
            )
        };
        if shm == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error()).context("mmap browser shared memfd");
        }

        let mut sv = [-1i32; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } != 0 {
            unsafe { libc::munmap(shm, SHARED_BYTES) };
            return Err(std::io::Error::last_os_error()).context("socketpair for browser IPC");
        }
        // SAFETY: `socketpair` returned two valid file descriptors on success.
        let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

        let mut err_pipe = [-1i32; 2];
        if unsafe { libc::pipe2(err_pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            unsafe { libc::munmap(shm, SHARED_BYTES) };
            return Err(std::io::Error::last_os_error()).context("pipe for browser stderr");
        }
        // SAFETY: `pipe2` returned two valid pipe descriptors on success.
        let stderr_rd = unsafe { OwnedFd::from_raw_fd(err_pipe[0]) };
        let stderr_wr = unsafe { OwnedFd::from_raw_fd(err_pipe[1]) };

        set_nonblocking(parent_sock.as_raw_fd(), "browser IPC socket")?;
        set_nonblocking(stderr_rd.as_raw_fd(), "browser stderr pipe")?;

        // Prepare all C strings before `fork` so the child performs zero heap allocations.
        let mounts = ChildMounts::prepare(&jail, cfg)?;

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe { libc::munmap(shm, SHARED_BYTES) };
            return Err(std::io::Error::last_os_error()).context("fork browser launcher");
        }
        if pid == 0 {
            drop(parent_sock);
            drop(stderr_rd);
            unsafe { libc::munmap(shm, SHARED_BYTES) };
            child_exec(&mounts, memfd.as_raw_fd(), child_sock.as_raw_fd(), stderr_wr.as_raw_fd());
        }

        drop(child_sock);
        drop(stderr_wr);
        Ok(Self { child: pid, sock: parent_sock, stderr_fd: stderr_rd, stderr_buf: String::new(), _memfd: memfd, shm: shm.cast() })
    }

    pub fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    pub fn send(&self, msg: &Message) -> Result<()> {
        let bytes = msg.as_bytes();
        let fd = self.sock.as_raw_fd();
        // The socket is non-blocking so a frame can be waited for, which
        // leaves a send with no room answering "try again" rather than
        // waiting. A message is a couple of kilobytes and the engine reads
        // them as it goes, so waiting for room is what makes them arrive.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let rc = unsafe { libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL) };
            if rc == bytes.len() as isize {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            let again = e.raw_os_error() == Some(libc::EAGAIN);
            if !again {
                return Err(e).context("send browser IPC message");
            }
            if std::time::Instant::now() >= deadline {
                return Err(e).context("send browser IPC message: the engine stopped reading");
            }
            let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            unsafe { libc::poll(&mut p, 1, 20) };
        }
    }

    pub fn try_recv(&mut self) -> Result<Option<Message>> {
        let mut buf = [0u8; std::mem::size_of::<Message>()];
        let rc = unsafe {
            libc::recv(
                self.sock.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            // 对端死掉时 SEQPACKET 常报 ECONNRESET 而不是 EOF。这条路径必须和
            // rc==0 一样收集退出码和 stderr —— v57 之前这里把 fail_child 的
            // 诊断信息整个丢在了 pipe 里。
            let status = self.wait_brief_exit();
            let log = self.take_stderr();
            match (status, log.is_empty()) {
                (Some(code), false) => bail!("browser worker exited ({code}): {log}"),
                (Some(code), true) => bail!("browser worker died abruptly (exit={code}): {err}"),
                (None, false) => bail!("browser worker died abruptly: {log}"),
                (None, true) => return Err(err).context("receive browser IPC message"),
            }
        }
        if rc == 0 {
            let status = self.wait_brief_exit();
            let log = self.take_stderr();
            match (status, log.is_empty()) {
                (Some(code), false) => bail!("browser worker exited ({code}): {log}"),
                (Some(code), true) => bail!("browser worker closed IPC socket (exit={code})"),
                (None, false) => bail!("browser worker closed IPC socket: {log}"),
                (None, true) => bail!("browser worker closed IPC socket"),
            }
        }
        let msg = Message::from_bytes(&buf[..rc as usize]).context("invalid browser IPC packet")?;
        Ok(Some(msg))
    }

    pub fn drain_stderr(&mut self) {
        let mut chunk = [0u8; 1024];
        loop {
            let n = unsafe { libc::read(self.stderr_fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            // Keep draining the pipe even after `STDERR_CAP` so child writes never block.
            if self.stderr_buf.len() < STDERR_CAP {
                let text = String::from_utf8_lossy(&chunk[..n as usize]);
                for ch in text.chars() {
                    if self.stderr_buf.len() + ch.len_utf8() > STDERR_CAP {
                        break;
                    }
                    self.stderr_buf.push(ch);
                }
            }
        }
    }

    pub fn take_stderr(&mut self) -> String {
        self.drain_stderr();
        self.stderr_buf.trim().replace('\n', " | ")
    }

    fn wait_brief_exit(&mut self) -> Option<i32> {
        for _ in 0..10 {
            if let Some(code) = self.poll_exit() {
                return Some(code);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        None
    }

    /// Copy and swizzle frame `slot` (`0` or `1`) into an `RGBA8` byte buffer (`FRAME_BYTES`).
    pub fn copy_frame_rgba(&self, slot: u32, dst: &mut [u8]) {
        let idx = (slot as usize) % crate::protocol::FRAME_SLOTS;
        let offset = idx * crate::protocol::FRAME_BYTES;
        // SAFETY: `self.shm` maps `SHARED_BYTES = 2 * FRAME_BYTES`, and worker pauses writes to `slot` until `kAck`.
        let src = unsafe { std::slice::from_raw_parts(self.shm.add(offset), crate::protocol::FRAME_BYTES) };
        crate::protocol::bgra_to_rgba(src, dst);
    }

    pub fn poll_exit(&mut self) -> Option<i32> {
        if self.child <= 0 {
            return None;
        }
        let mut status = 0;
        let waited = unsafe { libc::waitpid(self.child, &mut status, libc::WNOHANG) };
        if waited == self.child {
            self.child = 0;
            return Some(if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else if libc::WIFSIGNALED(status) {
                -libc::WTERMSIG(status)
            } else {
                -1
            });
        }
        None
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        let _ = self.send(&Message::new(Kind::Close));
        unsafe {
            libc::munmap(self.shm.cast(), SHARED_BYTES);
        }
        if self.child > 0 {
            for _ in 0..20 {
                if self.poll_exit().is_some() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            unsafe {
                libc::kill(self.child, libc::SIGKILL);
                let mut status = 0;
                libc::waitpid(self.child, &mut status, 0);
            }
            self.child = 0;
        }
    }
}

fn prepare_jail_stubs(rootfs: &Path, work_dir: &Path, dns_servers: &[Ipv4Addr]) -> Result<()> {
    // dev/tmp/downloads/profile 是占位目录，runtime 解压时顶层的其余目录
    // （etc/lib/usr）逐个 bind 进 jail 的 tmpfs 根；`/dev` 由 child 在 tmpfs
    // 上现场创建并 bind 真实节点，这里不再建 dev stub。
    for rel in ["tmp", "downloads", "profile", "etc"] {
        let dir = rootfs.join(rel);
        fs::create_dir_all(&dir).with_context(|| format!("create stub {rel}"))?;
        // Recovery runs under umask 0077; `/etc` must be traversable by uid 99090.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
            .with_context(|| format!("chmod stub {}", dir.display()))?;
    }
    let etc_resolv = rootfs.join("etc/resolv.conf");
    if !etc_resolv.exists() {
        File::create(&etc_resolv)?;
    }
    fs::set_permissions(&etc_resolv, fs::Permissions::from_mode(0o644))?;

    if Path::new(RAMDISK_FONT).exists() {
        let font_dir = rootfs.join("usr/share/fonts/skyward");
        fs::create_dir_all(&font_dir).with_context(|| format!("create stub {}", font_dir.display()))?;
        fs::set_permissions(&font_dir, fs::Permissions::from_mode(0o755))?;
        let font_stub = font_dir.join("MiSansVF.ttf");
        if !font_stub.exists() {
            File::create(&font_stub).with_context(|| format!("create stub {}", font_stub.display()))?;
        }
        fs::set_permissions(&font_stub, fs::Permissions::from_mode(0o644))?;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let hook_path = rootfs.join("usr/lib/libskyward_wpe_hook.so");
        fs::write(&hook_path, WPE_HOOK_SO).with_context(|| format!("write {}", hook_path.display()))?;
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755))?;
    }

    let mut resolv = String::new();
    for ip in dns_servers {
        resolv.push_str(&format!("nameserver {ip}\n"));
    }
    if resolv.is_empty() {
        resolv.push_str("nameserver 223.5.5.5\nnameserver 8.8.8.8\n");
    }
    let work_resolv = work_dir.join("resolv.conf");
    fs::write(&work_resolv, resolv).with_context(|| format!("write {}", work_resolv.display()))?;
    fs::set_permissions(&work_resolv, fs::Permissions::from_mode(0o644))?;

    fs::set_permissions(rootfs, fs::Permissions::from_mode(0o755))?;
    chown(rootfs, Some(0), Some(0))?;
    Ok(())
}

fn create_shared_memfd() -> Result<OwnedFd> {
    let name = CString::new("aera-browser").expect("literal has no NUL");
    let fd = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), libc::MFD_ALLOW_SEALING) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("memfd_create");
    }
    // SAFETY: `memfd_create` succeeded and returned a new fd.
    let owned = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
    if unsafe { libc::ftruncate(owned.as_raw_fd(), SHARED_BYTES as libc::off_t) } != 0 {
        return Err(std::io::Error::last_os_error()).context("ftruncate browser memfd");
    }
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    Ok(owned)
}

fn set_nonblocking(fd: RawFd, what: &str) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("set {what} nonblocking"));
    }
    Ok(())
}

fn cstr(path: &Path) -> Result<CString> {
    use std::os::unix::ffi::OsStrExt;
    CString::new(path.as_os_str().as_bytes()).with_context(|| format!("invalid path {}", path.display()))
}

/// 往 stderr（父进程的 pipe）写一行 `<msg>errno=<n>`，不退出。jail 内的诊断出口。
unsafe fn write_errno_note(msg: &[u8]) {
    unsafe {
        let mut errno = *libc::__errno();
        let mut buf = [0u8; 128];
        let mut n = msg.len().min(buf.len() - 24);
        buf[..n].copy_from_slice(&msg[..n]);
        let tag = b"errno=";
        buf[n..n + tag.len()].copy_from_slice(tag);
        n += tag.len();
        if errno <= 0 {
            buf[n] = b'0';
            n += 1;
        } else {
            let mut rev = [0u8; 12];
            let mut k = 0;
            while errno > 0 && k < rev.len() {
                rev[k] = b'0' + (errno % 10) as u8;
                errno /= 10;
                k += 1;
            }
            while k > 0 {
                k -= 1;
                buf[n] = rev[k];
                n += 1;
            }
        }
        buf[n] = b'\n';
        n += 1;
        let _ = libc::write(2, buf.as_ptr().cast(), n);
    }
}

unsafe fn fail_child(msg: &[u8], code: i32) -> ! {
    unsafe {
        let mut errno = *libc::__errno();
        let trimmed = msg.strip_suffix(b"\n").unwrap_or(msg);
        let mut buf = [0u8; 128];
        let mut n = trimmed.len().min(buf.len() - 24);
        buf[..n].copy_from_slice(&trimmed[..n]);
        let tag = b" (errno=";
        buf[n..n + tag.len()].copy_from_slice(tag);
        n += tag.len();
        if errno <= 0 {
            buf[n] = b'0';
            n += 1;
        } else {
            let mut rev = [0u8; 12];
            let mut k = 0;
            while errno > 0 && k < rev.len() {
                rev[k] = b'0' + (errno % 10) as u8;
                errno /= 10;
                k += 1;
            }
            while k > 0 {
                k -= 1;
                buf[n] = rev[k];
                n += 1;
            }
        }
        buf[n] = b')';
        buf[n + 1] = b'\n';
        n += 2;
        let _ = libc::write(2, buf.as_ptr().cast(), n);
        libc::_exit(code);
    }
}

unsafe fn move_fd_above(fd: RawFd, min_fd: RawFd) -> RawFd {
    if fd >= min_fd {
        return fd;
    }
    let moved = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, min_fd) };
    if moved < 0 {
        unsafe { fail_child(b"dupfd above failed\n", 100) };
    }
    moved
}

unsafe fn mount_rw_tmpfs(target: *const libc::c_char) {
    let opts = c"mode=0755,uid=99090,gid=99090,size=64m";
    if unsafe { libc::mount(c"tmpfs".as_ptr(), target, c"tmpfs".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV, opts.as_ptr().cast()) } != 0 {
        unsafe { fail_child(b"mount tmpfs inside jail failed\n", 94) };
    }
}

fn child_exec(mounts: &ChildMounts, memfd: RawFd, sock: RawFd, stderr_wr: RawFd) -> ! {
    unsafe {
        let err_fd = move_fd_above(stderr_wr, 5);
        let memfd = move_fd_above(memfd, 5);
        let sock = move_fd_above(sock, 5);
        if libc::dup2(err_fd, 1) != 1 || libc::dup2(err_fd, 2) != 2 {
            libc::_exit(100);
        }
        if err_fd > 4 {
            libc::close(err_fd);
        }

        if libc::unshare(libc::CLONE_NEWNS) != 0 {
            fail_child(b"unshare(CLONE_NEWNS) failed\n", 91);
        }
        let root_slash = c"/";
        if libc::mount(ptr::null(), root_slash.as_ptr(), ptr::null(), libc::MS_REC | libc::MS_PRIVATE, ptr::null()) != 0 {
            fail_child(b"mount MS_PRIVATE failed\n", 92);
        }
        // `/` 必须是 root 属主 0755 的 tmpfs：worker 的 0x18964 检查函数要求
        // statfs("/") 是 TMPFS/RAMFS、statvfs("/") 只读、stat("/") 为 uid 0 + 0755。
        // 从 /data 上 bind 整个 rootfs 当 `/` 时 f_type 是 ext4/f2fs，直接撞 78。
        // bind 挂点不占 tmpfs 空间，16 MB 绰绰有余。
        let tmpfs_opts = c"mode=0755,uid=0,gid=0,size=16m";
        if libc::mount(c"tmpfs".as_ptr(), mounts.jail.as_ptr(), c"tmpfs".as_ptr(), libc::MS_NOSUID | libc::MS_NODEV, tmpfs_opts.as_ptr().cast()) != 0 {
            fail_child(b"mount jail tmpfs failed\n", 93);
        }
        // runtime 内容逐个 bind 进 tmpfs。ro remount 统一放到最后：extra-libs
        // 的占位文件要建在 usr bind 里面，必须趁它还可写时建。
        for (src, dst) in &mounts.rootfs_binds {
            if libc::mkdir(dst.as_ptr(), 0o755) != 0 || libc::chmod(dst.as_ptr(), 0o755) != 0 {
                fail_child(b"mkdir jail bind point failed\n", 93);
            }
            if libc::mount(src.as_ptr(), dst.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                fail_child(b"bind rootfs entry failed\n", 93);
            }
        }
        for dir in &mounts.jail_dirs {
            if libc::mkdir(dir.as_ptr(), 0o755) != 0 || libc::chmod(dir.as_ptr(), 0o755) != 0 {
                fail_child(b"mkdir jail dir failed\n", 93);
            }
        }
        // bind 目标必须存在：先建占位文件，bind 之后再由设备节点接管。
        for (_, dst) in &mounts.dev_binds {
            let fd = libc::open(dst.as_ptr(), libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC, 0o644);
            if fd >= 0 {
                libc::close(fd);
            }
        }
        for (_, dst) in &mounts.extra_binds {
            let fd = libc::open(dst.as_ptr(), libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC, 0o644);
            if fd >= 0 {
                libc::close(fd);
            }
        }

        mount_rw_tmpfs(mounts.jail_tmp.as_ptr());
        if let Some(dl) = &mounts.dl_src {
            if libc::mount(dl.as_ptr(), mounts.jail_downloads.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                fail_child(b"bind downloads failed\n", 94);
            }
        } else {
            mount_rw_tmpfs(mounts.jail_downloads.as_ptr());
        }
        if let Some(prof) = &mounts.prof_src {
            if libc::mount(prof.as_ptr(), mounts.jail_profile.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                fail_child(b"bind profile failed\n", 94);
            }
        } else {
            mount_rw_tmpfs(mounts.jail_profile.as_ptr());
        }

        if libc::mount(mounts.resolv_src.as_ptr(), mounts.jail_resolv.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
            fail_child(b"bind resolv.conf failed\n", 94);
        }
        for (src, dst) in &mounts.dev_binds {
            if libc::mount(src.as_ptr(), dst.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                // 不停链：kgsl-3d0 在 MTK 上本来就不存在；其余节点失败也能从
                // 日志的 errno 看出来（v50~v55 的教训：静默失败看不见）。
                write_errno_note(b"bind dev node failed: ");
            }
        }
        if let Some((src, dst)) = &mounts.font_bind {
            let _ = libc::mount(src.as_ptr(), dst.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null());
        }
        for (src, dst) in &mounts.extra_binds {
            if libc::mount(src.as_ptr(), dst.as_ptr(), ptr::null(), libc::MS_BIND, ptr::null()) != 0 {
                write_errno_note(b"bind extra lib failed: ");
            } else if libc::mount(ptr::null(), dst.as_ptr(), ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, ptr::null()) != 0 {
                write_errno_note(b"remount extra lib ro failed: ");
            }
        }
        // 内容都挂完，runtime 各目录统一 ro。
        for (_, dst) in &mounts.rootfs_binds {
            if libc::mount(ptr::null(), dst.as_ptr(), ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, ptr::null()) != 0 {
                fail_child(b"remount rootfs entry ro failed\n", 93);
            }
        }

        // `/` 最后 remount 只读 —— worker 要求 statvfs("/") 带 ST_RDONLY。
        if libc::mount(ptr::null(), mounts.jail.as_ptr(), ptr::null(), libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY, ptr::null()) != 0 {
            fail_child(b"remount jail ro failed\n", 95);
        }
        if libc::chdir(mounts.jail.as_ptr()) != 0 || libc::chroot(mounts.jail.as_ptr()) != 0 || libc::chdir(root_slash.as_ptr()) != 0 {
            fail_child(b"chroot jail failed\n", 96);
        }

        for cap in 0..=40 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 && *libc::__errno() != libc::EINVAL {
                fail_child(b"drop capbset failed\n", 97);
            }
        }
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            fail_child(b"PR_SET_NO_NEW_PRIVS failed\n", 98);
        }
        install_seccomp();

        let inet_group = AID_INET;
        if libc::setgroups(1, &inet_group) != 0 || libc::setresgid(BROWSER_GID, BROWSER_GID, BROWSER_GID) != 0 || libc::setresuid(BROWSER_UID, BROWSER_UID, BROWSER_UID) != 0 {
            fail_child(b"setgroups/setresgid/setresuid failed\n", 99);
        }

        if libc::dup2(memfd, 3) != 3 || libc::dup2(sock, 4) != 4 {
            fail_child(b"dup2(3/4) failed\n", 100);
        }
        // dup2 之后原来的 fd 要关掉，但不能连 3/4 一起关：socketpair 返回的
        // 那一端很可能本来就叫 4（0/1/2 已被占），这时 dup2(4,4) 是空操作，
        // 再 close(4) 就把 worker 要用的 IPC 端关了 —— worker 随后
        // fcntl(4, F_SETFD) 失败，以 EX_CONFIG(78) 退出。
        if memfd != 3 {
            libc::close(memfd);
        }
        if sock != 4 {
            libc::close(sock);
        }
        // Clear CLOEXEC on fd 3 and fd 4 after dup2.
        let _ = libc::fcntl(3, libc::F_SETFD, 0);
        let _ = libc::fcntl(4, libc::F_SETFD, 0);
        // 这时候已经 chroot 进 jail 了，打不开 /dev/kmsg；stderr 还是父进程的
        // 那根 pipe，写这里父进程 take_stderr 能读出来。
        {
            let f3 = libc::fcntl(3, libc::F_GETFD);
            let f4 = libc::fcntl(4, libc::F_GETFD);
            // worker 的 0x18964 检查逐项对应的运行时值：哪项不对，日志里一眼可见。
            let nnp = libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);
            let seccomp = libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0);
            let dumpable = libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0);
            let line = format!(
                "browser fds memfd={memfd} sock={sock} f3={f3} f4={f4} uid={} gid={} nnp={nnp} seccomp={seccomp} dumpable={dumpable}\n",
                libc::getuid(),
                libc::getgid(),
            );
            let _ = libc::write(2, line.as_ptr().cast(), line.len());
        }
        // Restore standard 0022 umask in the worker so downloaded files are readable after reboot.
        libc::umask(0o022);

        let prog = c"/usr/bin/aera-browser-worker";
        let arg1 = c"--isolated-ipc-v1";
        let argv = [prog.as_ptr(), arg1.as_ptr(), ptr::null()];
        let envp = [
            c"HOME=/profile".as_ptr(),
            c"TMPDIR=/tmp".as_ptr(),
            c"XDG_RUNTIME_DIR=/tmp".as_ptr(),
            c"XDG_CACHE_HOME=/tmp".as_ptr(),
            c"XDG_DATA_HOME=/profile".as_ptr(),
            c"XDG_CONFIG_HOME=/profile".as_ptr(),
            c"FONTCONFIG_PATH=/etc/fonts".as_ptr(),
            c"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt".as_ptr(),
            // runtime 自带的是 freedreno（高通）；PLC110 是 MTK，硬件 Vulkan
            // 不存在，指到 extra-libs 里的 lavapipe 软渲染。缺库时 loader 报
            // 找不到 ICD，行为退回现状，不比没有更差。
            c"VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.aarch64.json".as_ptr(),
            c"VK_DRIVER_FILES=/usr/share/vulkan/icd.d/lvp_icd.aarch64.json".as_ptr(),
            c"LIBGL_DRIVERS_PATH=/usr/lib/dri".as_ptr(),
            c"MESA_LOADER_DRIVER_OVERRIDE=zink".as_ptr(),
            #[cfg(target_arch = "aarch64")]
            c"LD_PRELOAD=/usr/lib/libskyward_wpe_hook.so".as_ptr(),
            ptr::null(),
        ];
        libc::execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail_child(b"execve aera-browser-worker failed\n", 101);
    }
}

unsafe fn install_seccomp() {
    const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K from <linux/bpf_common.h>
    let mut filter = [libc::sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: libc::SECCOMP_RET_ALLOW }];
    let prog = libc::sock_fprog { len: 1, filter: filter.as_mut_ptr() };
    if unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog, 0, 0) } != 0 {
        unsafe { fail_child(b"PR_SET_SECCOMP failed\n", 102) };
    }
}

/// Ensure cache/download directory `/sdcard/Download/Skyward` and private profile directory exist
/// with permissions usable by the unprivileged `99090` worker without risking cache tampering.
pub fn ensure_storage_dirs(download_dir: &Path, profile_dir: &Path) -> Result<()> {
    fs::create_dir_all(download_dir).with_context(|| format!("make {}", download_dir.display()))?;
    // Sticky bit + world-writable lets uid 99090 create downloaded files while protecting root-owned `runtime.xz`.
    fs::set_permissions(download_dir, fs::Permissions::from_mode(0o1777))?;
    let cached = download_dir.join("runtime.xz");
    if cached.exists() {
        fs::set_permissions(cached, fs::Permissions::from_mode(0o644))?;
    }
    fs::create_dir_all(profile_dir).with_context(|| format!("make {}", profile_dir.display()))?;
    chown(profile_dir, Some(BROWSER_UID), Some(BROWSER_GID))?;
    fs::set_permissions(profile_dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
