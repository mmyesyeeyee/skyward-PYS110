//! 云原神：在沙箱里跑 WebKit（aera-browser-worker），从共享内存收画面帧，
//! 直接铺到屏幕上，触摸按网页视口换算成坐标回传。
//!
//! 不需要 X，也不往 data 里装几百 MB 的 Chromium：`runtime` 会下载官方发布
//! 的 40 MB `runtime.xz`，解到 data 上。已经放好 `runtime.xz` 时不联网。

use crate::input::{Event, Inputs};
use anyhow::{Context, Result, ensure};
use skyward_browser::protocol::{Kind, Message, FRAME_BYTES};
use skyward_browser::runtime::{self, PrepareStage};
use skyward_browser::sandbox::{BrowserSession, LaunchConfig};
use skyward_net::http::Servers;
use skyward_ui::app::{Key, Touch};
use skyward_ui::{Canvas, Fonts, Rgba, Surface};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// 浏览器打开的第一页。
const HOME_URL: &str = "https://www.baidu.com";

/// 预先放好的 WPE 运行时。有这个文件就不联网下载：
///   adb push runtime.xz /data/local/tmp/skyward-browser/runtime.xz
const PRELOAD_XZ: &str = "/data/local/tmp/skyward-browser/runtime.xz";

/// 解压出来的 rootfs、jail 和临时文件都放 data 上：200 MB 解一次就一直
/// 用，重启 recovery 也不用重来。这台机器的 /data 是 FBE，所以打开浏览器
/// 之前要先在解密页上解锁——页面那边已经拦住了，这里拿到的一定是解开的
/// /data。
const WORK: &str = "/data/local/tmp/skyward-browser";

/// 网页视口大小（`skyward_browser::protocol::{VIEW_WIDTH, VIEW_HEIGHT}`）。
const VIEW_W: f32 = 360.0;
const VIEW_H: f32 = 700.0;

/// 没有新帧时的等待节拍。
const TICK: Duration = Duration::from_millis(8);

pub fn run(surface: &mut impl Surface, inputs: &mut Inputs, fonts: &Fonts, servers: &Servers) -> Result<()> {
    let (w, h) = surface.size();
    let stop = AtomicBool::new(false);
    let work = Path::new(WORK);
    std::fs::create_dir_all(work).with_context(|| format!("make {}", work.display()))?;

    message(surface, fonts, "正在准备云原神…")?;
    let rootfs = {
        let preload = Path::new(PRELOAD_XZ);
        let cache = preload.is_file().then_some(preload);
        let mut on_stage = |_s: PrepareStage| {};
        runtime::prepare_runtime(cache, work, servers.clone(), &stop, &mut on_stage).context("准备云原神运行时")?
    };
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }

    message(surface, fonts, "正在启动网页引擎…")?;
    let dns = servers.lock().expect("DNS servers lock not poisoned").clone();
    ensure!(!dns.is_empty(), "请先连接 WiFi，等它拿到 DNS");
    let mut session = BrowserSession::spawn(&LaunchConfig {
        rootfs,
        work_dir: work.to_path_buf(),
        downloads_dir: None,
        profile_dir: None,
        dns_servers: dns,
    })
    .context("启动网页引擎")?;

    if let Err(e) = session.send(&Message::with_text(Kind::Open, HOME_URL)?) {
        // The engine writes why it refused to start on its stderr, which the
        // launcher keeps: it is worth more than the failed send. It says so
        // before it hands over to the engine, so a moment is enough.
        std::thread::sleep(Duration::from_millis(500));
        let said = session.take_stderr();
        return Err(e.context(format!("网页引擎没有接住第一页；它自己说：{said}")));
    }

    let mut canvas = Canvas::new(w, h);
    let mut frame = vec![0u8; FRAME_BYTES];
    let mut last_touch: Option<(i32, i32)> = None;
    let mut last_paint = Instant::now();

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }

        for event in inputs.read()? {
            match event {
                Event::Key(Key::Back, true) => stop.store(true, Ordering::Relaxed),
                Event::Touch(Touch::Down(x, y), _) => {
                    let (px, py) = to_view(x, y, w, h);
                    last_touch = Some((px, py));
                    session.send(&touch(Kind::TouchDown, px, py))?;
                }
                Event::Touch(Touch::Move(x, y), _) => {
                    let (px, py) = to_view(x, y, w, h);
                    if last_touch != Some((px, py)) {
                        last_touch = Some((px, py));
                        session.send(&touch(Kind::TouchMove, px, py))?;
                    }
                }
                Event::Touch(Touch::Up, _) => {
                    let (px, py) = last_touch.unwrap_or((0, 0));
                    session.send(&touch(Kind::TouchUp, px, py))?;
                }
                _ => {}
            }
        }

        let mut latest: Option<u32> = None;
        while let Some(msg) = session.try_recv()? {
            if matches!(msg.kind(), Some(Kind::Frame)) {
                latest = Some(msg.sequence);
            }
        }
        if let Some(seq) = latest {
            session.copy_frame_rgba(seq, &mut frame);
            let mut ack = Message::new(Kind::Ack);
            ack.sequence = seq;
            session.send(&ack)?;
            blit(&mut canvas, &frame, w, h);
            surface.present(&canvas)?;
            last_paint = Instant::now();
        } else if last_paint.elapsed() > TICK {
            thread::sleep(TICK);
        }

        session.drain_stderr();
        if let Some(code) = session.poll_exit() {
            let log = session.take_stderr();
            ensure!(code == 0, "网页引擎退出了（{code}）：{log}");
            break;
        }
    }

    let _ = session.send(&Message::new(Kind::Close));
    Ok(())
}

/// 屏幕坐标换成网页视口坐标。
fn to_view(x: f32, y: f32, w: u32, h: u32) -> (i32, i32) {
    let vx = (x / w as f32 * VIEW_W).round().clamp(0.0, VIEW_W) as i32;
    let vy = (y / h as f32 * VIEW_H).round().clamp(0.0, VIEW_H) as i32;
    (vx, vy)
}

fn touch(kind: Kind, x: i32, y: i32) -> Message {
    let mut m = Message::new(kind);
    m.x = x;
    m.y = y;
    m
}

/// 把 1080×2100 的网页帧缩放到屏幕大小铺满（最近邻）。
fn blit(canvas: &mut Canvas, frame: &[u8], w: u32, h: u32) {
    let (fw, fh) = (1080usize, 2100usize);
    if frame.len() < fw * fh * 4 {
        return;
    }
    canvas.clear(Rgba { r: 0, g: 0, b: 0, a: 255 });
    let need = (w as usize) * (h as usize) * 4;
    if canvas.data.len() < need {
        return;
    }
    for y in 0..h as usize {
        let src_row = (y * fh / h as usize) * fw * 4;
        let dst_row = y * w as usize * 4;
        for x in 0..w as usize {
            let s = src_row + (x * fw / w as usize) * 4;
            let d = dst_row + x * 4;
            canvas.data[d..d + 4].copy_from_slice(&frame[s..s + 4]);
        }
    }
}

/// 启动过程中的提示帧。
fn message(surface: &mut impl Surface, fonts: &Fonts, text: &str) -> Result<()> {
    let (w, h) = surface.size();
    let mut canvas = Canvas::new(w, h);
    canvas.clear(Rgba { r: 8, g: 10, b: 14, a: 255 });
    canvas.text_center(&fonts.body, text, w as f32 / 2.0, h as f32 / 2.0, 28.0, Rgba { r: 220, g: 226, b: 236, a: 255 });
    surface.present(&canvas)?;
    surface.settle()
}
