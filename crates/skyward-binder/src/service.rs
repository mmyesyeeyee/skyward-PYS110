// The numbering serves the phone's own driver and the host tests.
#![cfg_attr(not(target_os = "android"), allow(dead_code))]

#[cfg(target_os = "android")]
use crate::parcel::Parcel;
#[cfg(target_os = "android")]
use crate::status;
use anyhow::{Context, Result};

/// The directory every program registers with and looks things up in.
const DIRECTORY: &str = "android.os.IServiceManager";

/// What the directory numbers the methods it is asked by here. It numbers
/// its methods in the order its interface declares them, and Android 16
/// declared two lookups of its own ahead of the rest; the directory is the
/// recovery's own program, so the version the recovery was built as says
/// which numbering it keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Methods {
    /// Ask for a service without waiting for one that has not registered
    /// yet.
    check_service: u32,
    /// Register a service.
    add_service: u32,
    /// List the names registered at the dump priorities given.
    list_services: u32,
    /// Ask whether the phone says it has a service, whether or not it is
    /// running.
    is_declared: u32,
}

/// The first version of Android whose directory declares the two lookups.
const LOOKUPS_DECLARED: u32 = 36;

/// How the directory of a recovery built as Android version `sdk` numbers
/// its methods.
fn methods_of(sdk: u32) -> Methods {
    match sdk >= LOOKUPS_DECLARED {
        true => Methods { check_service: 3, add_service: 5, list_services: 6, is_declared: 9 },
        false => Methods { check_service: 2, add_service: 3, list_services: 4, is_declared: 7 },
    }
}

/// The recovery's own version, which its property files give.
const SDK: &str = "ro.build.version.sdk";

fn methods() -> Result<Methods> {
    let sdk = skyward_sys::prop(SDK).with_context(|| format!("the recovery says no {SDK}"))?;
    Ok(methods_of(sdk.parse().with_context(|| format!("{SDK} is {sdk:?}"))?))
}

/// The numbering `binder`'s directory keeps, found by trying.
///
/// Two things have to be right before the directory answers at all, and
/// neither can be read off the phone:
///
/// * the mark its libbinder puts in every call header. A call opening with
///   the other build's mark is answered by libbinder's own object methods,
///   which never look at it, and turned away by every method of an interface,
///   which does;
/// * the number the directory gives each of its methods, which follows the
///   build it was made as.
///
/// So each mark is tried with each of the codes a lookup is numbered at, and
/// the first that answers a lookup of a service nobody registered with a
/// null object settles both. What was tried goes to the kernel log, so a
/// directory that answers none of them says so there rather than leaving the
/// recovery silent.
#[cfg(target_os = "android")]
fn numbering(binder: &crate::driver::Binder) -> Result<Methods> {
    static FOUND: std::sync::OnceLock<Methods> = std::sync::OnceLock::new();
    if let Some(found) = FOUND.get() {
        return Ok(*found);
    }
    let mut said = Vec::new();
    let mut found = None;
    // The codes `checkService` is given by the builds known here: two before
    // Android 16 declared its own lookups, three after.
    for (mark, name) in [(super::parcel::HEADER, "recovery"), (super::parcel::HEADER_SYSTEM, "system")] {
        for code in [2u32, 3] {
            let mut why = String::new();
            let answer = asked(binder, mark, code, &mut why);
            said.push(format!("{name}/{code}:{}", match &answer {
                Some(Some(_)) => "object".to_string(),
                Some(None) => "null".to_string(),
                None => format!("{why}"),
            }));
            if answer == Some(None) && found.is_none() {
                super::parcel::settle_mark(mark);
                found = Some(match code {
                    3 => Methods { check_service: 3, add_service: 5, list_services: 6, is_declared: 9 },
                    _ => Methods { check_service: 2, add_service: 3, list_services: 4, is_declared: 7 },
                });
            }
        }
    }
    let _ = skyward_sys::kmsg(&format!("the service directory was tried: {}", said.join(" ")));
    let found = found.unwrap_or_else(|| methods().unwrap_or(methods_of(LOOKUPS_DECLARED)));
    let _ = skyward_sys::kmsg(&format!(
        "the service directory numbers its lookups at {} and was reached under the {} mark (the recovery's own build says {})",
        found.check_service,
        if super::parcel::recovery_mark() { "recovery" } else { "system" },
        skyward_sys::prop("ro.build.version.sdk").unwrap_or_default()
    ));
    let _ = FOUND.set(found);
    Ok(found)
}

/// What the directory answered to a lookup of a service nobody registered,
/// the call opening with `mark` and numbered `code`: the object it named,
/// none for a null one, or why nothing could be read. `why` says what went
/// wrong.
///
/// A directory may answer a lookup in either of two layouts: with the mark
/// every call is answered by first, which a method that went through writes,
/// or with the object alone, as the older copies of its interface do for
/// lookups. Both are read, the object alone only where the marked one leaves
/// nothing readable behind it.
#[cfg(target_os = "android")]
fn asked(binder: &crate::driver::Binder, mark: i32, code: u32, why: &mut String) -> Option<Option<u32>> {
    let directory = match binder.directory() {
        Ok(directory) => directory,
        Err(e) => {
            *why = format!("{e:#}");
            return None;
        }
    };
    let mut call = Parcel::call_with(mark, DIRECTORY);
    call.string("skyward.this.service.is.not.registered");
    let reply = match directory.transact(code, &call) {
        Ok(reply) => reply,
        Err(e) => {
            *why = format!("{e:#}");
            return None;
        }
    };
    let bytes = reply.bytes();
    let mut read = reply.read();
    match status::ok(&mut read) {
        Ok(()) => match read.object() {
            Ok(object) => return Some(object),
            Err(e) => *why = format!("after the mark: {e:#}"),
        },
        Err(e) => *why = format!("{e:#}"),
    }
    let mut plain = crate::parcel::Reader::new(bytes);
    match plain.object() {
        Ok(object) => {
            why.clear();
            Some(object)
        }
        Err(e) => {
            *why = format!("{why}; unmarked: {e:#}");
            None
        }
    }
}

/// Every dump priority a service can register at, and the one a service
/// registers at that asks for none.
const DUMP_PRIORITY_ALL: i32 = 0b1111;
const DUMP_PRIORITY_DEFAULT: i32 = 0b1000;

/// Ask any object which process serves it. libbinder answers this itself,
/// for every object, before any interface sees the call.
const DEBUG_PID: u32 = u32::from_be_bytes(*b"_PID");

/// Ask any object which interface it serves, which libbinder answers the
/// same way.
const INTERFACE: u32 = u32::from_be_bytes(*b"_NTF");

/// Ask a service which version of its interface it serves. Every service
/// of the newer kind answers this, numbered from the top of the range its
/// own methods are numbered from the bottom of.
const INTERFACE_VERSION: u32 = 0x00ff_ffff;

/// Which version of `interface` a service serves. It answers this only
/// once it has taken the call as one for that interface, so a service that
/// will not answer it is one that turns the call away before reading
/// anything of what it carries.
#[cfg(target_os = "android")]
pub fn version(service: &crate::driver::Handle, interface: &str) -> Result<i32> {
    let what = format!("ask which version of {interface} is served");
    let reply = service.transact(INTERFACE_VERSION, &Parcel::call(interface)).with_context(|| what.clone())?;
    let mut read = reply.read();
    status::ok(&mut read).with_context(|| what.clone())?;
    read.i32().with_context(|| what)
}

/// The service registered under `name`, or `None` while nothing has
/// registered it.
#[cfg(target_os = "android")]
pub fn find<'a>(binder: &'a crate::driver::Binder, name: &str) -> Result<Option<crate::driver::Handle<'a>>> {
    let directory = binder.directory()?;
    let mut call = Parcel::call(DIRECTORY);
    call.string(name);
    let reply = directory.transact(numbering(binder)?.check_service, &call).with_context(|| format!("look up {name}"))?;
    let mut read = reply.read();
    status::ok(&mut read).with_context(|| format!("look up {name}"))?;
    match read.object().with_context(|| format!("read what the directory answered for {name}"))? {
        Some(handle) => Ok(Some(crate::driver::Handle::hold(binder, handle)?)),
        None => Ok(None),
    }
}

/// Register the object this program serves under `number`, through
/// `binder`, as the service `name`: for every program to find, none of
/// them in a sandbox, at no dump priority of its own. The directory takes
/// a hardware service only where the phone's description names it.
#[cfg(target_os = "android")]
pub fn add(binder: &crate::driver::Binder, name: &str, number: u64) -> Result<()> {
    let directory = binder.directory()?;
    let mut call = Parcel::call(DIRECTORY);
    call.string(name);
    call.object(number);
    call.bool(false);
    call.i32(DUMP_PRIORITY_DEFAULT);
    let reply = directory.transact(numbering(binder)?.add_service, &call).with_context(|| format!("register {name}"))?;
    status::ok(&mut reply.read()).with_context(|| format!("register {name}"))
}

/// Every name registered with the directory, the directory's own among
/// them.
#[cfg(target_os = "android")]
pub fn names(binder: &crate::driver::Binder) -> Result<Vec<String>> {
    let directory = binder.directory()?;
    let mut call = Parcel::call(DIRECTORY);
    call.i32(DUMP_PRIORITY_ALL);
    let reply = directory.transact(numbering(binder)?.list_services, &call).context("list what has registered")?;
    let mut read = reply.read();
    status::ok(&mut read).context("list what has registered")?;
    let count = read.i32().context("read how many have registered")?;
    anyhow::ensure!(count >= 0, "the directory says {count} have registered");
    (0..count).map(|_| read.string().context("read a registered name")).collect()
}

/// The process that serves an object.
#[cfg(target_os = "android")]
pub fn pid(service: &crate::driver::Handle) -> Result<u32> {
    let reply = service.transact(DEBUG_PID, &Parcel::default()).context("ask which process serves an object")?;
    let pid = reply.read().i32().context("read which process serves an object")?;
    u32::try_from(pid).with_context(|| format!("an object says process {pid} serves it"))
}

/// The interface an object serves, by its full name.
#[cfg(target_os = "android")]
pub fn interface(service: &crate::driver::Handle) -> Result<String> {
    let reply = service.transact(INTERFACE, &Parcel::default()).context("ask which interface an object serves")?;
    reply.read().string().context("read which interface an object serves")
}

/// Whether the phone's own description says it has this service. The
/// directory turns away a hardware service the description does not name,
/// so a service that will not register is often one the directory cannot
/// see described.
///
/// The directory is the recovery's own program, and a recovery ramdisk
/// taken from a stock build is older than the system beside it: its
/// directory may keep the numbering of the build it was made as, whatever
/// the recovery's property files say, and one that keeps a numbering from
/// before this call was declared answers it with "unsupported operation"
/// rather than with a name. A directory that turns the question away is
/// taken not to know the service described, which has the directory read
/// the descriptions again, as the caller goes on to have it do either way.
#[cfg(target_os = "android")]
pub fn declared(binder: &crate::driver::Binder, name: &str) -> Result<bool> {
    let ask = |which: u32| -> Result<bool> {
        let directory = binder.directory()?;
        let mut call = Parcel::call(DIRECTORY);
        call.string(name);
        let reply = directory.transact(which, &call).with_context(|| format!("ask whether {name} is described"))?;
        let mut read = reply.read();
        status::ok(&mut read).with_context(|| format!("ask whether {name} is described"))?;
        read.bool().with_context(|| format!("read whether {name} is described"))
    };
    let methods = numbering(binder)?;
    let other = match methods.is_declared {
        7 => 9,
        _ => 7,
    };
    match ask(methods.is_declared) {
        Ok(answer) => Ok(answer),
        Err(e) => match ask(other) {
            Ok(answer) => Ok(answer),
            Err(_) => {
                // A directory of a build before this call existed: it is
                // told of the service by the recovery's own description
                // being written again, and it reads it as it starts again.
                eprintln!("the service directory cannot be asked whether {name} is described: {e:#}");
                Ok(false)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The positions of getService, checkService, addService, listServices,
    /// registerForNotifications, unregisterForNotifications and isDeclared
    /// in IServiceManager.aidl, and of the two lookups Android 16 put after
    /// the first and the second of them.
    #[test]
    fn the_directory_of_android_16_numbers_its_methods_two_and_four_further_on() {
        assert_eq!(methods_of(33), Methods { check_service: 2, add_service: 3, list_services: 4, is_declared: 7 }, "the 13 Ultra's recovery");
        assert_eq!(methods_of(35), methods_of(33));
        assert_eq!(methods_of(36), Methods { check_service: 3, add_service: 5, list_services: 6, is_declared: 9 }, "the 17 Ultra's recovery");
        assert_eq!(methods_of(37), methods_of(36));
    }
}
