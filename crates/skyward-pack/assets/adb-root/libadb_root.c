// The one thing adbd asks about the build it runs on, answered as a build
// whose adb may run as root.
//
// A recovery's adbd is built without the option that lets it run as root, so
// it asks the platform instead: `__android_log_is_debuggable()` reads
// `ro.debuggable`, and a production build answers no, whatever the recovery
// has set. The property cannot be changed back — init sets a `ro.` property
// once, and this phone's vendor partition sets this one after the recovery's
// own build.prop does — but the call can be answered here, before liblog's.
//
// Loaded through LD_PRELOAD for adbd alone, this answers that one call and
// passes every other to the library behind it. It is written in C and linked
// against nothing but libc, so that it adds no library of its own to what
// adbd loads.

#include <dlfcn.h>
#include <string.h>
#include <unistd.h>

// adbd asks this before it will run a shell as root.
int __android_log_is_debuggable(void) {
    return 1;
}

// The older name the same answer goes by, for a build that asks this way.
int __android_log_is_debuggable_legacy(void) {
    return 1;
}
