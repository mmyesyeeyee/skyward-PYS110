//! Build a Skyward vendor_boot image on top of the device's stock one.
//!
//! A phone with no recovery partition of its own keeps its recovery in a
//! fragment of vendor_boot: the image is a header, one ramdisk of the
//! platform's own files, the device tree, a table naming the fragments and
//! the fragments themselves. Skyward takes the place of the recovery program
//! inside the recovery fragment and leaves every other byte as the phone's
//! own build made it, so the system still boots from the same image.

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use skyward_bootimg::{lz4_legacy, Ramdisk};
use std::fs;
use std::path::Path;

use crate::avb;

/// What a vendor_boot image begins with.
const MAGIC: &[u8; 8] = b"VNDRBOOT";
/// The legacy LZ4 framing's magic number, which both fragments begin with.
const LZ4_LEGACY_MAGIC: u32 = 0x184C_2102;
/// The most a block of that framing unpacks to.
const LZ4_LEGACY_BLOCK: usize = 8 << 20;
/// The commands the recovery's own system/bin gains, each standing for the
/// recovery program as toybox's do.
const COMMANDS: [&str; 5] = ["7za", "avbctl", "resetprop", "unzip", "zstd"];
/// The properties that say which build the recovery is: they are dropped
/// from the stock file so that the installed system's are the ones the
/// pages read.
const BUILD_VERSION: [&str; 3] =
    ["ro.build.version.release", "ro.build.version.security_patch", "ro.vendor.build.security_patch"];

/// What the packer is given to build with.
pub struct Inputs<'a> {
    pub stock: &'a Path,
    pub binary: &'a Path,
    pub system_init: &'a Path,
    pub config: &'a Path,
    pub font: &'a Path,
    pub mono: &'a Path,
    pub mono_license: &'a Path,
    pub task_profiles: &'a Path,
    pub mtp_rc: &'a Path,
    pub adbd_root_lib: &'a Path,
    pub wifi_lib: Option<&'a Path>,
    pub drops: Vec<String>,
    pub out: &'a Path,
}

/// The linker configuration the recovery's init copies to
/// `/linkerconfig/ld.config.txt` at early-init. The stock ramdisk names it
/// there and carries nothing at that path, so the copy fails and the linker
/// says on every program it starts that it could not find one.
const LD_CONFIG: &[u8] = include_bytes!("../assets/ld.config.txt");

/// A fragment the table names.
struct Fragment {
    kind: u32,
    name: [u8; 32],
    board: [u8; 64],
    data: Vec<u8>,
}

/// An image as the phone holds it, in the parts the header names.
struct Image {
    page: usize,
    header: Vec<u8>,
    dtb: Vec<u8>,
    vendor_ramdisk_size: usize,
    fragments: Vec<Fragment>,
    bootconfig: Vec<u8>,
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn page_up(len: usize, page: usize) -> usize {
    len.div_ceil(page) * page
}

impl Image {
    fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= 2128, "the image is too short to hold a vendor_boot header");
        ensure!(&bytes[..8] == MAGIC, "not a vendor_boot image");
        let version = u32_at(bytes, 8);
        ensure!(version == 4, "vendor_boot header version {version}, and only 4 is known");
        let page = u32_at(bytes, 12) as usize;
        ensure!(page.is_power_of_two() && page >= 512, "page size {page}");
        let vendor_ramdisk_size = u32_at(bytes, 24) as usize;
        let header_size = u32_at(bytes, 2096) as usize;
        let dtb_size = u32_at(bytes, 2100) as usize;
        let table_size = u32_at(bytes, 2112) as usize;
        let entry_num = u32_at(bytes, 2116) as usize;
        let entry_size = u32_at(bytes, 2120) as usize;
        let bootconfig_size = u32_at(bytes, 2124) as usize;
        ensure!(header_size >= 2128, "header size {header_size}");
        ensure!(entry_size >= 108, "entry size {entry_size}");
        let header = bytes[..page_up(header_size, page)].to_vec();
        let mut at = header.len();
        let blob = bytes.get(at..at + vendor_ramdisk_size).context("the image ends inside its ramdisk")?.to_vec();
        at += page_up(vendor_ramdisk_size, page);
        let dtb = bytes.get(at..at + dtb_size).context("the image ends inside its device tree")?.to_vec();
        at += page_up(dtb_size, page);
        let table = bytes.get(at..at + table_size).context("the image ends inside its fragment table")?.to_vec();
        at += page_up(table_size, page);
        let bootconfig = bytes.get(at..at + bootconfig_size).map(<[u8]>::to_vec).unwrap_or_default();
        let mut fragments = Vec::new();
        for i in 0..entry_num {
            let e = &table[i * entry_size..(i + 1) * entry_size];
            let size = u32_at(e, 0) as usize;
            let offset = u32_at(e, 4) as usize;
            let kind = u32_at(e, 8);
            let mut name = [0u8; 32];
            name.copy_from_slice(&e[12..44]);
            let mut board = [0u8; 64];
            board.copy_from_slice(&e[44..108]);
            let data = blob.get(offset..offset + size).context("a fragment is named outside the ramdisk")?.to_vec();
            fragments.push(Fragment { kind, name, board, data });
        }
        Ok(Self { page, header, dtb, vendor_ramdisk_size, fragments, bootconfig })
    }

    /// The image as the partition holds it, with the fragments as they now
    /// are and the header's sizes brought up to date.
    fn to_bytes(&self) -> Result<Vec<u8>> {
        let blob: Vec<u8> = self.fragments.iter().flat_map(|f| f.data.iter().copied()).collect();
        let mut table = Vec::new();
        let mut offset = 0usize;
        for f in &self.fragments {
            let size = u32::try_from(f.data.len()).context("a fragment is larger than 4 GiB")?;
            table.extend_from_slice(&size.to_le_bytes());
            table.extend_from_slice(&(offset as u32).to_le_bytes());
            table.extend_from_slice(&f.kind.to_le_bytes());
            table.extend_from_slice(&f.name);
            table.extend_from_slice(&f.board);
            offset += f.data.len();
        }
        let mut header = self.header.clone();
        header[24..28].copy_from_slice(&u32::try_from(blob.len()).context("the ramdisks are larger than 4 GiB")?.to_le_bytes());
        header[2100..2104].copy_from_slice(&u32::try_from(self.dtb.len()).context("the device tree is larger than 4 GiB")?.to_le_bytes());
        header[2112..2116].copy_from_slice(&u32::try_from(table.len()).context("the table is larger than 4 GiB")?.to_le_bytes());
        header[2124..2128].copy_from_slice(&u32::try_from(self.bootconfig.len()).context("the bootconfig is larger than 4 GiB")?.to_le_bytes());
        let page = self.page;
        let mut out = header;
        out.resize(page_up(out.len(), page), 0);
        out.extend_from_slice(&blob);
        out.resize(page_up(out.len(), page), 0);
        out.extend_from_slice(&self.dtb);
        out.resize(page_up(out.len(), page), 0);
        out.extend_from_slice(&table);
        out.resize(page_up(out.len(), page), 0);
        out.extend_from_slice(&self.bootconfig);
        out.resize(page_up(out.len(), page), 0);
        Ok(out)
    }

    fn name_of(f: &Fragment) -> String {
        let end = f.name.iter().position(|&b| b == 0).unwrap_or(f.name.len());
        String::from_utf8_lossy(&f.name[..end]).into_owned()
    }
}

/// `input` unpacked from LZ4's legacy framing: the magic number, then each
/// block with its compressed length before it, which the kernel's initramfs
/// unpacker reads.
fn lz4_legacy_decode(input: &[u8]) -> Result<Vec<u8>> {
    ensure!(input.len() >= 4, "the ramdisk is too short to hold a magic number");
    ensure!(u32::from_le_bytes([input[0], input[1], input[2], input[3]]) == LZ4_LEGACY_MAGIC, "the ramdisk is not LZ4 in its legacy framing");
    let mut out = Vec::new();
    let mut block = vec![0u8; LZ4_LEGACY_BLOCK];
    let mut at = 4;
    while at < input.len() {
        ensure!(at + 4 <= input.len(), "the ramdisk ends inside a block's length");
        let len = u32::from_le_bytes([input[at], input[at + 1], input[at + 2], input[at + 3]]) as usize;
        at += 4;
        ensure!(at + len <= input.len(), "the ramdisk ends inside a block");
        let chunk = &input[at..at + len];
        at += len;
        // A block that did not compress is stored as it is.
        if len >= LZ4_LEGACY_BLOCK {
            out.extend_from_slice(chunk);
            continue;
        }
        let wrote = lz4_flex::block::decompress_into(chunk, &mut block).context("a ramdisk block unpacks to more than it may")?;
        out.extend_from_slice(&block[..wrote]);
    }
    Ok(out)
}

/// `rc` with the recovery program's own lines changed to Skyward's.
fn patch_init_rc(rc: &[u8]) -> Result<Vec<u8>> {
    let mut text = String::from_utf8(rc.to_vec()).context("init.rc is not text")?;
    let phoenix_start = "    start phoenix_recovery\n";
    ensure!(text.contains(phoenix_start), "init.rc does not start phoenix_recovery: the layout changed");
    text = text.replace(phoenix_start, "    start recovery\n");
    let adbd = "service adbd /system/bin/adbd --root_seclabel=u:r:recovery:s0 --device_banner=recovery\n";
    ensure!(text.contains(adbd), "init.rc has no adbd service as expected: the layout changed");
    text = text.replace(adbd, &format!("{adbd}    setenv LD_PRELOAD /system/lib64/libadb_root.so\n"));
    let service = "service phoenix_recovery /system/bin/phoenix_recovery\n";
    ensure!(text.contains(service), "init.rc has no phoenix_recovery service: the layout changed");
    text = text.replace(service, &format!("{service}    disabled\n"));
    let mount = "    mount ext4 /dev/block/by-name/persist /mnt/vendor/persist rw\n";
    ensure!(text.contains(mount), "init.rc does not mount persist: the layout changed");
    text = text.replace(mount, &format!("{mount}    write /mnt/vendor/persist/skyward-stage init-ran\n"));
    text.push_str(
        "\non property:sys.usb.config=mtp,adb\n\
         \x20   start adbd\n\
         \non property:sys.usb.config=adb\n\
         \x20   write /mnt/vendor/persist/skyward-stage usb-adb\n\
         \non property:init.svc.recovery=running\n\
         \x20   write /mnt/vendor/persist/skyward-stage recovery-running\n\
         \non property:init.svc.recovery=stopped\n\
         \x20   exec u:r:recovery:s0 root root -- /system/bin/sh -c \"cp -f /skyward/run/recovery.log /mnt/vendor/persist/skyward-recovery.log; dmesg > /mnt/vendor/persist/skyward-dmesg.txt\"\n\
         \non property:init.svc.recovery=restarting\n\
         \x20   exec u:r:recovery:s0 root root -- /system/bin/sh -c \"cp -f /skyward/run/recovery.log /mnt/vendor/persist/skyward-recovery.log; dmesg >> /mnt/vendor/persist/skyward-dmesg.txt\"\n\
         \nservice skyward-dump /system/bin/sh -c \"sleep 20; dmesg > /mnt/vendor/persist/skyward-dmesg.txt; ps -A > /mnt/vendor/persist/skyward-ps.txt; getprop > /mnt/vendor/persist/skyward-props.txt; cp -f /skyward/run/recovery.log /mnt/vendor/persist/skyward-recovery.log\"\n\
         \x20   oneshot\n\
         \x20   seclabel u:r:recovery:s0\n\
         \non boot\n\
         \x20   start skyward-dump\n",
    );
    Ok(text.into_bytes())
}

/// `props` without the lines naming any of `names`.
fn without(props: &[u8], names: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for line in props.split_inclusive(|&b| b == b'\n') {
        let key = line.split(|&b| b == b'=').next().unwrap_or_default();
        let key = String::from_utf8_lossy(key);
        if !names.contains(&key.trim()) {
            out.extend_from_slice(line);
        }
    }
    out
}

/// The name an entry has without the `./` some archives put in front of it.
fn bare(name: &str) -> &str {
    name.strip_prefix("./").unwrap_or(name)
}

pub fn build(i: &Inputs) -> Result<()> {
    let stock = fs::read(i.stock).with_context(|| format!("read {}", i.stock.display()))?;
    let mut image = Image::parse(&stock)?;
    ensure!(image.fragments.len() == 2, "the image holds {} fragments, and a recovery is in two", image.fragments.len());
    ensure!(image.fragments[0].kind == 1, "the first fragment is not the platform's");
    ensure!(
        image.fragments[1].kind == 2 && Image::name_of(&image.fragments[1]) == "recovery",
        "the second fragment is not the recovery's"
    );
    eprintln!("fragment: type=1 size={}", image.fragments[0].data.len());
    eprintln!("fragment: type=2 size={}", image.fragments[1].data.len());

    let cpio = lz4_legacy_decode(&image.fragments[1].data)?;
    let mut rd = Ramdisk::from_cpio(&cpio)?;
    eprintln!("stock recovery ramdisk: {} entries, {} bytes", rd.entries.len(), cpio.len());

    if !i.drops.is_empty() {
        let before = rd.entries.len();
        rd.entries.retain(|e| {
            let name = bare(&e.name);
            !i.drops.iter().any(|d| name == d || name.starts_with(&format!("{}/", d.trim_end_matches('/'))))
        });
        eprintln!("dropped {} entries: {}", before - rd.entries.len(), i.drops.join(", "));
    }

    let read = |p: &Path| -> Result<Vec<u8>> { fs::read(p).with_context(|| format!("read {}", p.display())) };

    // A library in front of liblog, so that the shell adb gives has the
    // recovery's own rights: adbd asks whether it may run as root and this
    // one answers yes, where the vendor's own build.prop says no.
    rd.add("system/lib64/libadb_root.so", 0o100644, read(i.adbd_root_lib)?)?;
    // The supplicant's helper links against a library the recovery's own
    // system/lib64 does not carry, which is in the system partition.
    if let Some(lib) = i.wifi_lib {
        rd.add("system/lib64/libnl.so", 0o100644, read(lib)?)?;
    }
    let binary = read(i.binary)?;
    rd.replace("system/bin/recovery", binary)?;
    let rc = rd.find("system/etc/init/hw/init.rc").context("the stock ramdisk has no init.rc")?.data.clone();
    rd.replace("system/etc/init/hw/init.rc", patch_init_rc(&rc)?)?;
    for command in COMMANDS {
        rd.link(&format!("system/bin/{command}"), "recovery")?;
    }
    let fixed: [(&str, u32, &Path); 6] = [
        ("skyward/system-init", 0o100755, i.system_init),
        ("skyward/device.toml", 0o100644, i.config),
        ("skyward/MiSansVF.ttf", 0o100644, i.font),
        ("skyward/KirkMono-Regular.ttf", 0o100644, i.mono),
        ("skyward/KirkMono-OFL.txt", 0o100644, i.mono_license),
        ("system/etc/init/skyward-mtp.rc", 0o100644, i.mtp_rc),
    ];
    for (name, mode, path) in fixed {
        rd.add(name, mode, read(path)?)?;
    }
    rd.add("system/etc/ld.config.txt", 0o100644, LD_CONFIG.to_vec())?;
    if rd.find("system/etc/task_profiles.json").is_none() {
        rd.add("system/etc/task_profiles.json", 0o100644, read(i.task_profiles)?)?;
    }

    // `ro.` properties may be set once, so these go ahead of the stock
    // build's own lines and are the ones init keeps.
    let props = rd.find("prop.default").context("the stock ramdisk has no prop.default")?.data.clone();
    let mut names: Vec<&str> = BUILD_VERSION.to_vec();
    names.extend(["ro.secure", "ro.adb.secure", "ro.debuggable", "ro.ota.allow_downgrade"]);
    let props = without(&props, &names);
    let mut head = b"ro.secure=0\nro.adb.secure=0\nro.debuggable=1\nro.ota.allow_downgrade=true\n".to_vec();
    head.extend_from_slice(&props);
    rd.replace("prop.default", head)?;

    let cpio = rd.archive()?;
    let compressed = lz4_legacy(&cpio);
    eprintln!(
        "recovery fragment: {} -> {} bytes compressed ({} uncompressed)",
        image.fragments[1].data.len(),
        compressed.len(),
        cpio.len()
    );
    image.fragments[1].data = compressed;
    image.vendor_ramdisk_size = image.fragments.iter().map(|f| f.data.len()).sum();

    let built = image.to_bytes()?;
    ensure!(built.len() <= stock.len(), "{} bytes do not fit the {} byte partition", built.len(), stock.len());
    let salt = Sha256::digest(&built);
    let out = avb::footed(&built, "vendor_boot", stock.len(), &salt)?;
    fs::write(i.out, &out).with_context(|| format!("write {}", i.out.display()))?;
    eprintln!(
        "wrote {}: {} bytes, partition {} bytes, {}% full",
        i.out.display(),
        out.len(),
        stock.len(),
        out.len() * 100 / stock.len()
    );
    Ok(())
}
