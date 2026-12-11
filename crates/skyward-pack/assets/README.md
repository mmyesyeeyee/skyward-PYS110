# What a build needs that is not in the repository

`skyward-pack vendor-boot` takes the platform's own files as arguments, so
none of them are kept here: the typeface the pages draw with, the library
the phone's `wlan_assistant` links against, and anything else that belongs to
the phone's build rather than to Skyward.

Two files that are Skyward's own are here:

* `ld.config.txt` — the linker configuration the stock ramdisk names at
  `/linkerconfig/ld.config.txt` and does not carry. It is compiled into the
  packer, so a build needs nothing else for it.
* `adb-root/libadb_root.c` — the one call adbd asks about the build it runs
  on, answered as a build whose adb may run as root. Built for the phone and
  given to the packer with `--adbd-root-lib`:

  ```sh
  $ANDROID_NDK/toolchains/llvm/prebuilt/<host>/bin/aarch64-linux-android30-clang \
      -shared -fPIC -O2 -o libadb_root.so libadb_root.c
  ```

  It answers `__android_log_is_debuggable()` and links against nothing but
  libc, so it adds no library of its own to what adbd loads.
