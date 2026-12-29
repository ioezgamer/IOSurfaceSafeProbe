//
//  worse_query.m
//  CacheWipe
//
//  Reimplementation of worse_query by Taj C (forcequit) - GPL-3.0-or-later.
//  Safe cache swap pattern adapted from WQFiles by kolbicz - GPL-3.0-or-later.
//

#import <Foundation/Foundation.h>
#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <xpc/xpc.h>
#include "worse_query.h"

#pragma mark - Log

static NSLock *gLogLock;
static NSMutableString *gLog;

__attribute__((constructor))
static void wq_log_init(void) {
    gLogLock = [NSLock new];
    gLog = [NSMutableString new];
}

static void wq_log(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void wq_log(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    printf("[WQ] %s\n", line.UTF8String);
    fflush(stdout);
    [gLogLock lock];
    [gLog appendFormat:@"%@\n", line];
    [gLogLock unlock];
}

NSString *wq_log_text(void) {
    [gLogLock lock];
    NSString *text = [gLog copy] ?: @"";
    [gLogLock unlock];
    return text;
}

#pragma mark - App group (SecTask via extern, no framework link needed)

typedef struct __SecTask *SecTaskRef;
extern SecTaskRef SecTaskCreateFromSelf(CFAllocatorRef allocator);
extern CFTypeRef SecTaskCopyValueForEntitlement(SecTaskRef task, CFStringRef entitlement, CFErrorRef *error);

NSString *wq_app_group(void) {
    static NSString *group;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *groups = nil;
        SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
        if (task) {
            CFTypeRef value = SecTaskCopyValueForEntitlement(task, CFSTR("com.apple.security.application-groups"), NULL);
            if (value) groups = (__bridge_transfer NSArray *)value;
            CFRelease(task);
        }
        for (id candidate in groups) {
            if (![candidate isKindOfClass:NSString.class]) continue;
            NSURL *root = [NSFileManager.defaultManager containerURLForSecurityApplicationGroupIdentifier:candidate];
            if (root) {
                group = candidate;
                break;
            }
        }
        wq_log(@"App group: %@ (entitled: %@)", group ?: @"NONE",
               groups.count ? [groups componentsJoinedByString:@", "] : @"none");
    });
    return group;
}

#pragma mark - Safe cache swap helpers

static BOOL WQSameObject(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static NSString *WQCanonicalVarPath(NSString *path) {
    if ([path isEqualToString:@"/var"] || [path hasPrefix:@"/var/"])
        return [@"/private" stringByAppendingString:path];
    return path;
}

static int WQOpenDirectoryNoLinks(NSString *path) {
    path = WQCanonicalVarPath(path);
    if (![path hasPrefix:@"/"] || [path rangeOfString:@"\0"].location != NSNotFound) { errno = EINVAL; return -1; }
    int fd = open("/", O_SEARCH | O_CLOEXEC);
    if (fd < 0) return -1;
    for (NSString *part in [path componentsSeparatedByString:@"/"]) {
        if (!part.length) continue;
        if ([part isEqualToString:@"."] || [part isEqualToString:@".."]) { close(fd); errno = EINVAL; return -1; }
        int next = openat(fd, part.fileSystemRepresentation, O_SEARCH | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        int err = errno;
        close(fd);
        if (next < 0) { errno = err; return -1; }
        fd = next;
    }
    int result = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    int err = errno;
    close(fd);
    if (result < 0) errno = err;
    return result;
}

static int WQOpenRegularAt(int parent, const char *name, int flags, mode_t mode) {
    if (flags & O_TRUNC) { errno = EINVAL; return -1; }
    struct stat entry;
    if (fstatat(parent, name, &entry, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISREG(entry.st_mode)) { errno = EINVAL; return -1; }
    } else if (errno != ENOENT || !(flags & O_CREAT)) return -1;
    int fd = openat(parent, name, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    struct stat st = {0};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int err2 = errno;
        if (!S_ISREG(st.st_mode)) err2 = EINVAL;
        close(fd); errno = err2; return -1;
    }
    return fd;
}

static BOOL WQSyncDirectory(int fd) {
    int readable = openat(fd, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (readable < 0) return NO;
    BOOL ok = fsync(readable) == 0;
    int err = errno;
    if (close(readable) != 0 && ok) { ok = NO; err = errno; }
    if (!ok) errno = err;
    return ok;
}

static BOOL WQWriteBytes(int fd, NSData *data) {
    const uint8_t *bytes = data.bytes;
    size_t done = 0;
    while (done < data.length) {
        ssize_t n = write(fd, bytes + done, data.length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { if (n == 0) errno = EIO; return NO; }
        done += (size_t)n;
    }
    return fsync(fd) == 0;
}

static const char *const WQCacheMarker = ".wq-caches-swap.plist";
static const char *const WQCacheMarkerTemp = ".wq-caches-swap.plist.tmp";
static const char *const WQCacheSaved = ".wq-caches-preserved";

static BOOL WQCacheInvalidMarkerCanBeDiscarded(int library) {
    struct stat saved, caches;
    if (fstatat(library, WQCacheSaved, &saved, AT_SYMLINK_NOFOLLOW) == 0) { errno = EEXIST; return NO; }
    if (errno != ENOENT) return NO;
    if (fstatat(library, "Caches", &caches, AT_SYMLINK_NOFOLLOW) != 0) return NO;
    if (!S_ISDIR(caches.st_mode)) { errno = EINVAL; return NO; }
    if (unlinkat(library, WQCacheMarker, 0) != 0) return NO;
    return fsync(library) == 0;
}

static BOOL WQCacheSwapRecover(int library) {
    int marker = WQOpenRegularAt(library, WQCacheMarker, O_RDONLY, 0);
    if (marker < 0) {
        if (errno != ENOENT) return NO;
        struct stat saved;
        if (fstatat(library, WQCacheSaved, &saved, AT_SYMLINK_NOFOLLOW) == 0) { errno = EEXIST; return NO; }
        return errno == ENOENT;
    }
    struct stat ms;
    if (fstat(marker, &ms) != 0 || ms.st_size <= 0 || ms.st_size > 65536) {
        close(marker);
        errno = EINVAL;
        return WQCacheInvalidMarkerCanBeDiscarded(library);
    }
    NSMutableData *data = [NSMutableData dataWithLength:(NSUInteger)ms.st_size];
    size_t done = 0;
    while (done < data.length) {
        ssize_t n = read(marker, (uint8_t *)data.mutableBytes + done, data.length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(marker);
            errno = EIO;
            return WQCacheInvalidMarkerCanBeDiscarded(library);
        }
        done += (size_t)n;
    }
    close(marker);
    id record = [NSPropertyListSerialization propertyListWithData:data options:0 format:NULL error:nil];
    if (![record isKindOfClass:NSDictionary.class] || ![record[@"Format"] isEqual:@1] ||
        ![record[@"Device"] isKindOfClass:NSNumber.class] || ![record[@"Inode"] isKindOfClass:NSNumber.class] ||
        ![record[@"Target"] isKindOfClass:NSString.class]) {
        errno = EINVAL;
        return WQCacheInvalidMarkerCanBeDiscarded(library);
    }
    struct stat original = {0}, current = {0};
    original.st_dev = [record[@"Device"] intValue];
    original.st_ino = [record[@"Inode"] unsignedLongLongValue];
    BOOL savedExists = fstatat(library, WQCacheSaved, &original, AT_SYMLINK_NOFOLLOW) == 0;
    if (!savedExists && errno != ENOENT) return NO;
    struct stat expected = {0};
    expected.st_dev = [record[@"Device"] intValue];
    expected.st_ino = [record[@"Inode"] unsignedLongLongValue];
    if (savedExists && (!S_ISDIR(original.st_mode) || !WQSameObject(&original, &expected))) { errno = EINVAL; return NO; }
    BOOL cachesExists = fstatat(library, "Caches", &current, AT_SYMLINK_NOFOLLOW) == 0;
    if (!cachesExists && errno != ENOENT) return NO;
    if (savedExists) {
        if (cachesExists) {
            char link[65536];
            ssize_t n = S_ISLNK(current.st_mode) ? readlinkat(library, "Caches", link, sizeof(link) - 1) : -1;
            if (n < 0) { errno = EEXIST; return NO; }
            link[n] = 0;
            if (![record[@"Target"] isEqualToString:[NSString stringWithUTF8String:link]]) { errno = EEXIST; return NO; }
            if (unlinkat(library, "Caches", 0) != 0) return NO;
        }
        if (renameatx_np(library, WQCacheSaved, library, "Caches", RENAME_EXCL) != 0) return NO;
    } else if (!cachesExists || !S_ISDIR(current.st_mode) || !WQSameObject(&current, &expected)) {
        errno = EINVAL; return NO;
    }
    return unlinkat(library, WQCacheMarker, 0) == 0;
}

static BOOL WQCacheSwapBegin(int library, NSString *target) {
    if (!WQCacheSwapRecover(library)) return NO;
    struct stat st;
    if (fstatat(library, "Caches", &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno != ENOENT || mkdirat(library, "Caches", 0755) != 0 ||
            fstatat(library, "Caches", &st, AT_SYMLINK_NOFOLLOW) != 0) return NO;
    }
    if (!S_ISDIR(st.st_mode)) { errno = EINVAL; return NO; }
    NSDictionary *record = @{ @"Format": @1, @"Device": @(st.st_dev), @"Inode": @(st.st_ino), @"Target": target };
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:record format:NSPropertyListBinaryFormat_v1_0 options:0 error:nil];
    if (!data) { errno = EINVAL; return NO; }
    unlinkat(library, WQCacheMarkerTemp, 0);
    int markerFd = WQOpenRegularAt(library, WQCacheMarkerTemp, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (markerFd < 0) return NO;
    BOOL durable = WQWriteBytes(markerFd, data);
    if (close(markerFd) != 0) durable = NO;
    if (!durable) {
        unlinkat(library, WQCacheMarkerTemp, 0);
        return NO;
    }
    if (renameatx_np(library, WQCacheMarkerTemp, library, WQCacheMarker, RENAME_EXCL) != 0) {
        unlinkat(library, WQCacheMarkerTemp, 0);
        return NO;
    }
    if (renameatx_np(library, "Caches", library, WQCacheSaved, RENAME_EXCL) != 0) return NO;
    return symlinkat(target.fileSystemRepresentation, library, "Caches") == 0;
}

#pragma mark - worse_query core

typedef void *(*cq_create_fn)(void);
typedef void (*cq_set_u64_fn)(void *, uint64_t);
typedef void (*cq_set_ids_fn)(void *, xpc_object_t);
typedef void *(*cq_result_fn)(void *);
typedef void (*cq_free_fn)(void *);
typedef char *(*cq_token_fn)(void *);
typedef int64_t (*ext_consume_fn)(const char *);
typedef int (*ext_release_fn)(int64_t);

static cq_create_fn s_create;
static cq_set_u64_fn s_setClass, s_setFlags, s_setPart;
static cq_set_ids_fn s_setGroups;
static cq_result_fn s_single;
static cq_free_fn s_freeQuery;
static cq_token_fn s_copyToken;
static ext_consume_fn s_consume;
static ext_release_fn s_release;

static BOOL wq_load_symbols(void) {
    static BOOL loaded = NO, ok = NO;
    if (loaded) return ok;
    loaded = YES;
    void *mgr = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL);
    if (!mgr) return NO;
    s_create = (cq_create_fn)dlsym(mgr, "container_query_create");
    s_setClass = (cq_set_u64_fn)dlsym(mgr, "container_query_set_class");
    s_setGroups = (cq_set_ids_fn)dlsym(mgr, "container_query_set_group_identifiers");
    s_setFlags = (cq_set_u64_fn)dlsym(mgr, "container_query_operation_set_flags");
    s_setPart = (cq_set_u64_fn)dlsym(mgr, "container_query_operation_set_part");
    s_single = (cq_result_fn)dlsym(mgr, "container_query_get_single_result");
    s_freeQuery = (cq_free_fn)dlsym(mgr, "container_query_free");
    s_copyToken = (cq_token_fn)dlsym(mgr, "container_copy_sandbox_token");
    s_consume = (ext_consume_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_consume");
    s_release = (ext_release_fn)dlsym(RTLD_DEFAULT, "sandbox_extension_release");
    ok = s_create && s_setClass && s_setGroups && s_setFlags && s_setPart && s_single && s_freeQuery && s_copyToken && s_consume;
    if (!ok) wq_log(@"dlsym: missing symbols");
    return ok;
}

static int64_t wq_query_token(NSString *group, BOOL altFlags) {
    if (!wq_load_symbols()) return -2;
    void *query = s_create();
    if (!query) return -3;
    char *token = NULL;
    @try {
        s_setClass(query, 7);
        xpc_object_t ident = xpc_string_create(group.UTF8String);
        s_setGroups(query, ident);
        s_setPart(query, 3);
        s_setFlags(query, altFlags ? 0x0000000800000000ULL : 0x0000008000000000ULL);
        void *result = s_single(query);
        token = result ? s_copyToken(result) : NULL;
        int64_t handle = token ? s_consume(token) : (result ? -6 : -5);
        return token && handle < 0 ? -7 : handle;
    } @finally {
        if (token) free(token);
        s_freeQuery(query);
    }
}

static void wq_release_handle(int64_t handle) {
    if (s_release && handle >= 0) s_release(handle);
}

static int64_t wq_query(NSString *target, BOOL altFlags) {
    NSString *group = wq_app_group();
    if (!group) return -1;
    NSFileManager *files = NSFileManager.defaultManager;
    NSURL *root = [files containerURLForSecurityApplicationGroupIdentifier:group];
    if (!root) return -1;
    NSString *libraryPath = [root.path stringByAppendingPathComponent:@"Library"];
    if (![files createDirectoryAtPath:libraryPath withIntermediateDirectories:YES attributes:nil error:nil]) return -4;
    int library = WQOpenDirectoryNoLinks(libraryPath);
    if (library < 0) return -4;
    int lock = WQOpenRegularAt(library, ".wq-caches-lock", O_RDWR | O_CREAT, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) {
        if (lock >= 0) close(lock);
        close(library);
        return -4;
    }
    int64_t handle = -4;
    @try {
        if (WQCacheSwapBegin(library, target)) handle = wq_query_token(group, altFlags);
    } @catch (NSException *exception) {
        wq_log(@"token query exception: %@", exception.reason);
        handle = -9;
    } @finally {
        if (!WQCacheSwapRecover(library)) {
            wq_log(@"cache recovery failed: %@; preserved contents retained", libraryPath);
            if (handle >= 0) wq_release_handle(handle);
            handle = -8;
        }
        close(lock);
        close(library);
    }
    return handle;
}

#pragma mark - Grant cache (LRU, max 192)

static NSMutableDictionary<NSString *, NSNumber *> *gGrants;
static NSMutableArray<NSString *> *gGrantOrder;
static NSRecursiveLock *gGrantLock;
static const NSUInteger kMaxGrants = 192;

static NSString *wq_norm(NSString *path) {
    NSString *p = path.stringByStandardizingPath;
    if ([p hasPrefix:@"/var/"]) p = [@"/private" stringByAppendingString:p];
    return p;
}

static BOOL wq_grant_opens(NSString *path) {
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd >= 0) { close(fd); return YES; }
    return errno != EPERM;
}

BOOL wq_grant(NSString *path) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gGrants = [NSMutableDictionary new];
        gGrantOrder = [NSMutableArray new];
        gGrantLock = [NSRecursiveLock new];
    });
    NSString *key = wq_norm(path);
    [gGrantLock lock];
    NSNumber *known = gGrants[key];
    if (known) {
        [gGrantOrder removeObject:key];
        [gGrantOrder addObject:key];
        [gGrantLock unlock];
        return YES;
    }
    while (gGrantOrder.count >= kMaxGrants) {
        NSString *oldest = gGrantOrder.firstObject;
        wq_release_handle(gGrants[oldest].longLongValue);
        [gGrants removeObjectForKey:oldest];
        [gGrantOrder removeObjectAtIndex:0];
    }
    struct stat st;
    if (lstat(key.fileSystemRepresentation, &st) != 0) {
        [gGrantLock unlock];
        return NO;
    }

    static int preferAlt = -1;
    BOOL altFirst = preferAlt >= 0 ? (BOOL)preferAlt : (NSProcessInfo.processInfo.operatingSystemVersion.majorVersion < 27);
    int64_t handle = wq_query(key, altFirst);
    BOOL usedAlt = altFirst;
    if (handle >= 0 && !wq_grant_opens(key)) {
        wq_log(@"grant: token for %@ doesn't open it (%@ flags); trying other", key, altFirst ? @"alt" : @"std");
        wq_release_handle(handle);
        handle = -8;
    }
    if (handle < 0 && handle != -1 && handle != -2) {
        int64_t alt = wq_query(key, !altFirst);
        if (alt >= 0 && !wq_grant_opens(key)) {
            wq_release_handle(alt);
            alt = -8;
        }
        if (alt >= 0) {
            handle = alt;
            usedAlt = !altFirst;
        }
    }
    if (handle >= 0 && preferAlt != (int)usedAlt) {
        wq_log(@"grant: %@ flags work on this device", usedAlt ? @"alt" : @"std");
        preferAlt = usedAlt;
    }
    if (handle >= 0) {
        gGrants[key] = @(handle);
        [gGrantOrder addObject:key];
        wq_log(@"grant OK: %@", key);
    } else {
        wq_log(@"grant FAIL (%lld): %@", (long long)handle, key);
    }
    [gGrantLock unlock];
    return handle >= 0;
}

void wq_release_all(void) {
    if (!gGrantLock) return;
    [gGrantLock lock];
    for (NSString *key in gGrants) {
        wq_release_handle(gGrants[key].longLongValue);
    }
    [gGrants removeAllObjects];
    [gGrantOrder removeAllObjects];
    [gGrantLock unlock];
    wq_log(@"released all grants");
}

#pragma mark - Container enumeration via fsgetpath (from KAMUI)

extern ssize_t fsgetpath(char *buf, size_t buflen, fsid_t *fsid, uint64_t objid);

static const int64_t kInodeMargin = 100000;

static int64_t wq_volume_max_inode(fsid_t fsid) {
    NSArray *dirs = @[
        NSTemporaryDirectory() ?: @"",
        [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"],
    ];
    for (NSString *dir in dirs) {
        if (!dir.length) continue;
        NSString *probe = [dir stringByAppendingPathComponent:
            [NSString stringWithFormat:@"wq-inode-%u", arc4random()]];
        int fd = open(probe.fileSystemRepresentation, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (fd < 0) continue;
        struct stat st = {0};
        struct statfs sfs = {0};
        BOOL ok = fstat(fd, &st) == 0 && fstatfs(fd, &sfs) == 0;
        close(fd);
        unlink(probe.fileSystemRepresentation);
        if (!ok) continue;
        if (memcmp(&sfs.f_fsid, &fsid, sizeof(fsid)) != 0) continue;
        if ((uint64_t)st.st_ino > (uint64_t)INT64_MAX - (uint64_t)kInodeMargin) return 0;
        return (int64_t)st.st_ino + kInodeMargin;
    }
    return 0;
}

NSArray<NSString *> *wq_enumerate(NSString *dir,
    void (^progress)(int64_t done, int64_t total, NSUInteger found))
{
    NSString *base = wq_norm(dir);
    struct statfs sfs;
    if (statfs(base.fileSystemRepresentation, &sfs) != 0) {
        if (statfs("/private/var/mobile", &sfs) != 0) {
            wq_log(@"enumerate: statfs failed (%s)", strerror(errno));
            return nil;
        }
    }
    fsid_t fsid = sfs.f_fsid;
    int64_t maxInode = wq_volume_max_inode(fsid);
    if (maxInode <= 0) {
        wq_log(@"enumerate: cannot determine inode bound");
        return nil;
    }
    wq_log(@"enumerate: scanning inodes 1..%lld for children of %@", (long long)maxInode, base);

    const char *prefix = base.fileSystemRepresentation;
    size_t prefixLen = strlen(prefix);
    NSMutableDictionary<NSString *, NSNumber *> *found = [NSMutableDictionary new];
    NSLock *lock = [NSLock new];
    int64_t total = maxInode;
    __block int64_t nextChunk = 0, done = 0;
    const int64_t chunk = 32768;
    int64_t chunks = (total + chunk - 1) / chunk;
    NSUInteger cores = NSProcessInfo.processInfo.activeProcessorCount;
    // Era cores/2 capado a 4, que en un A15 de 6 nucleos daba 3 trabajadores. El bucle es
    // fsgetpath puro sobre decenas de millones de inodos: va limitado por syscalls, no por
    // memoria ni por E/S, asi que repartirlo entre todos los nucleos escala casi lineal.
    size_t workers = (size_t)MAX((NSUInteger)1, MIN((NSUInteger)8, cores));

    dispatch_apply(workers, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t __unused w) {
        fsid_t id = fsid;
        char buf[1200];
        for (;;) {
            [lock lock];
            int64_t c = nextChunk++;
            [lock unlock];
            if (c >= chunks) return;
            int64_t first = 1 + c * chunk, last = MIN(first + chunk - 1, maxInode);
            NSMutableDictionary *local = nil;
            for (int64_t ino = first; ino <= last; ino++) {
                ssize_t n = fsgetpath(buf, sizeof(buf), &id, (uint64_t)ino);
                if (n <= 0) continue;
                if (strncmp(buf, prefix, prefixLen) == 0 && buf[prefixLen] == '/' &&
                    strchr(buf + prefixLen + 1, '/') == NULL) {
                    if (!local) local = [NSMutableDictionary new];
                    local[[NSString stringWithUTF8String:buf]] = @(ino);
                }
            }
            [lock lock];
            if (local) [found addEntriesFromDictionary:local];
            int64_t prevDone = done;
            done += last - first + 1;
            int64_t nowDone = done;
            NSUInteger nowFound = found.count;
            [lock unlock];
            // Solo se avisa al cruzar un punto porcentual. Antes salia un aviso por trozo,
            // y cada uno cruzaba al hilo principal: 2183 saltos para nada que se pueda ver.
            if (progress && (nowDone * 100 / total) != (prevDone * 100 / total)) {
                progress(nowDone, total, nowFound);
            }
        }
    });

    NSArray *sorted = [found.allKeys sortedArrayUsingSelector:@selector(compare:)];
    wq_log(@"enumerate: found %lu containers", (unsigned long)sorted.count);
    return sorted;
}

// MARK: - MobileGestalt Cache Index Resolution

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <string.h>

// Query descriptor layout in libMobileGestalt (64 bytes each):
//   +0x00: pointer to key hash C-string (with PAC bits, mask with 0x0000FFFFFFFFFFFF)
//   +0x3A: Int16 cache index
//   +0x3C: UInt32 query type (11 = boolean)
// Descriptors live in __AUTH_CONST,__const or __DATA_CONST,__const

static void *s_mg_handle = NULL;
static const struct mach_header_64 *s_mg_header = NULL;
static int s_slot_count = -1;

static void mg_ensure_loaded(void) {
    if (s_mg_handle) return;
    s_mg_handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY | RTLD_NOLOAD);
    if (!s_mg_handle) {
        s_mg_handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
    }
    if (!s_mg_handle) {
        NSLog(@"[mg_cache] FAILED to dlopen libMobileGestalt: %s", dlerror());
        return;
    }
    NSLog(@"[mg_cache] dlopen OK: %p", s_mg_handle);

    // Find the mach_header for libMobileGestalt
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "libMobileGestalt")) {
            s_mg_header = (const struct mach_header_64 *)_dyld_get_image_header(i);
            NSLog(@"[mg_cache] Found header at image %u: %s -> %p", i, name, s_mg_header);
            break;
        }
    }
    if (!s_mg_header) {
        NSLog(@"[mg_cache] WARNING: header not found among %u images", count);
    }
}

// Walk ALL load-command segments to find `needle` in any __cstring section.
// Applies dyld ASLR slide manually — more reliable than getsectiondata on
// dyld-shared-cache images where getsectiondata can silently return NULL.
static const char *mg_find_cstring(const char *needle) {
    if (!s_mg_header) return NULL;

    intptr_t slide = 0;
    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        if ((const struct mach_header_64 *)_dyld_get_image_header(i) == s_mg_header) {
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }

    size_t needleLen = strlen(needle);
    const uint8_t *lcp = (const uint8_t *)s_mg_header + sizeof(struct mach_header_64);
    for (uint32_t ci = 0; ci < s_mg_header->ncmds; ci++) {
        const struct load_command *lc = (const struct load_command *)lcp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *s64 = (const struct section_64 *)(seg + 1);
            for (uint32_t si = 0; si < seg->nsects; si++, s64++) {
                char sname[17] = {0};
                memcpy(sname, s64->sectname, 16);
                if (strcmp(sname, "__cstring") != 0) continue;
                uintptr_t addr = (uintptr_t)s64->addr + (uintptr_t)slide;
                size_t sz = (size_t)s64->size;
                if (sz < needleLen + 1) continue;
                const uint8_t *data = (const uint8_t *)addr;
                const uint8_t *end  = data + sz - needleLen;
                for (const uint8_t *p = data; p <= end; p++) {
                    if (memcmp(p, needle, needleLen) == 0 && p[needleLen] == '\0') {
                        NSLog(@"[mg_cache] found '%s' in [%s,__cstring] via lc-walk at %p",
                              needle, seg->segname, p);
                        return (const char *)p;
                    }
                }
            }
        }
        lcp += lc->cmdsize;
    }

    // Fallback: getsectiondata (may work when lc-walk fails)
    unsigned long fbSz = 0;
    const uint8_t *fbSect = getsectiondata(s_mg_header, "__TEXT", "__cstring", &fbSz);
    if (fbSect && fbSz >= needleLen + 1) {
        const uint8_t *end = fbSect + fbSz - needleLen;
        for (const uint8_t *p = fbSect; p <= end; p++) {
            if (memcmp(p, needle, needleLen) == 0 && p[needleLen] == '\0') {
                NSLog(@"[mg_cache] found '%s' via getsectiondata fallback at %p", needle, p);
                return (const char *)p;
            }
        }
    }
    NSLog(@"[mg_cache] string '%s' NOT found in any __cstring", needle);
    return NULL;
}

// Scan descriptor section for a pointer matching `target`.
// Tries multiple strides (48, 56, 64, 72) and multiple index-field offsets
// (0x24 Int32, 0x26 Int16, 0x38 Int16, 0x3A Int16) to handle different iOS versions.
static int mg_scan_section_for_ptr(const uint8_t *sect, size_t size, uintptr_t target) {
    if (!sect || size < 16) return -1;
    static const int strides[]    = { 48, 56, 64, 72, 80, 0 };
    static const int int16Offs[]  = { 0x26, 0x38, 0x3A, 0x24, 0x2A, 0x28, 0x20, 0 };
    static const int int32Offs[]  = { 0x24, 0x20, 0x28, 0x2C, 0x30, 0 };

    // ANTES ESTO DEVOLVIA EL PRIMER ENTERO MENOR QUE 4096, probando 5 strides por 12
    // desplazamientos, SIN COMPROBAR NADA. El que llama escribe 8 bytes en idx*8 de CacheData y
    // marca esa ranura como valida, asi que un indice equivocado corrompe una entrada cualquiera
    // de la cache de MobileGestalt, que lee SpringBoard al levantar la interfaz. Y pasaba en
    // CADA aplicacion, fuera cual fuera el tweak.
    //
    // Ahora se recogen TODOS los candidatos y solo se devuelve uno si TODOS coinciden. Si dos
    // combinaciones de stride y desplazamiento discrepan, no hay forma de saber cual es la
    // buena, asi que se devuelve -1 y el que llama NO toca CacheData. Un indice menos es una
    // funcion que no va; un indice equivocado es un movil que no arranca.
    // __block: el bloque de abajo las modifica, y en Objective-C una variable capturada por un
    // bloque es de solo lectura salvo que se marque asi.
    __block int candidato = -1;
    __block int distintos = 0;
    __block int vistos = 0;

    void (^anota)(int, int, size_t, const char *, int) =
        ^(int v, int stride, size_t ei, const char *tipo, int off) {
        vistos++;
        if (candidato < 0) {
            candidato = v;
        } else if (candidato != v) {
            distintos++;
        }
        NSLog(@"[mg_cache] candidato: stride=%d entry=%zu %s@0x%X=%d",
              stride, ei, tipo, off, v);
    };

    for (int si = 0; strides[si]; si++) {
        int stride = strides[si];
        if ((size_t)stride > size) continue;
        size_t n = size / (size_t)stride;
        for (size_t ei = 0; ei < n; ei++) {
            const uint8_t *entry = sect + ei * (size_t)stride;
            uintptr_t rawPtr;
            memcpy(&rawPtr, entry, 8);
            if ((rawPtr & 0x0000FFFFFFFFFFFF) != target) continue;

            for (int ii = 0; int16Offs[ii]; ii++) {
                int off = int16Offs[ii];
                if (off + 2 > stride) continue;
                int16_t v; memcpy(&v, entry + off, 2);
                if (v >= 0 && v < 4096) anota((int)v, stride, ei, "Int16", off);
            }
            for (int ii = 0; int32Offs[ii]; ii++) {
                int off = int32Offs[ii];
                if (off + 4 > stride) continue;
                int32_t v; memcpy(&v, entry + off, 4);
                if (v >= 0 && v < 4096) anota((int)v, stride, ei, "Int32", off);
            }
        }
    }

    if (vistos == 0) {
        NSLog(@"[mg_cache] ningun candidato");
        return -1;
    }
    if (distintos > 0) {
        NSLog(@"[mg_cache] RECHAZADO: %d candidatos y no coinciden (%d discrepancias). "
              @"No se toca CacheData.", vistos, distintos);
        return -1;
    }
    NSLog(@"[mg_cache] indice %d, unanime entre %d candidatos", candidato, vistos);
    return candidato;
}

static int mg_scan_descriptors(const char *sectName, const char *targetStr) {
    if (!s_mg_header) return -1;
    uintptr_t target = (uintptr_t)targetStr;

    intptr_t slide = 0;
    uint32_t imgCount = _dyld_image_count();
    for (uint32_t i = 0; i < imgCount; i++) {
        if ((const struct mach_header_64 *)_dyld_get_image_header(i) == s_mg_header) {
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }

    // Try all segments via load-command walk
    const uint8_t *lcp = (const uint8_t *)s_mg_header + sizeof(struct mach_header_64);
    for (uint32_t ci = 0; ci < s_mg_header->ncmds; ci++) {
        const struct load_command *lc = (const struct load_command *)lcp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *s64 = (const struct section_64 *)(seg + 1);
            for (uint32_t si = 0; si < seg->nsects; si++, s64++) {
                char sname[17] = {0};
                memcpy(sname, s64->sectname, 16);
                if (strcmp(sname, sectName) != 0) continue;
                uintptr_t addr = (uintptr_t)s64->addr + (uintptr_t)slide;
                int result = mg_scan_section_for_ptr((const uint8_t *)addr,
                                                      (size_t)s64->size, target);
                if (result >= 0) return result;
            }
        }
        lcp += lc->cmdsize;
    }

    // Fallback: getsectiondata
    const char *segs[] = { "__AUTH_CONST", "__DATA_CONST", "__AUTH_CONST", "__DATA_CONST", NULL };
    const char *secs[] = { "__const",      "__const",      "__data",       "__data",       NULL };
    for (int i = 0; segs[i]; i++) {
        unsigned long sz = 0;
        const uint8_t *fb = getsectiondata(s_mg_header, segs[i], secs[i], &sz);
        if (!fb) continue;
        int result = mg_scan_section_for_ptr(fb, sz, target);
        if (result >= 0) return result;
    }
    return -1;
}

// Compute slot count: find the maximum index across all descriptor entries.
static int mg_compute_slot_count(const char *sectName) {
    if (!s_mg_header) return -1;
    // Use getsectiondata as a quick check
    unsigned long size = 0;
    const uint8_t *sect = getsectiondata(s_mg_header, "__AUTH_CONST", sectName, &size);
    if (!sect) sect = getsectiondata(s_mg_header, "__DATA_CONST", sectName, &size);
    if (!sect || size < 48) return -1;

    // With stride=64, int16 at 0x3A — scan for max plausible index
    int maxIdx = -1;
    for (int stride = 48; stride <= 64; stride += 8) {
        size_t n = size / (size_t)stride;
        int localMax = -1;
        for (size_t i = 0; i < n; i++) {
            int16_t idx;
            memcpy(&idx, sect + i * (size_t)stride + 0x26, 2);
            if (idx > localMax && idx < 4096) localMax = idx;
        }
        if (localMax > maxIdx) maxIdx = localMax;
    }
    return maxIdx >= 0 ? maxIdx + 1 : -1;
}

int mg_cache_index(const char *keyHash) {
    mg_ensure_loaded();
    if (!s_mg_header) {
        NSLog(@"[mg_cache] cache_index(%s): no header", keyHash);
        return -1;
    }

    const char *strAddr = mg_find_cstring(keyHash);
    if (!strAddr) {
        NSLog(@"[mg_cache] cache_index(%s): string not found in __cstring", keyHash);
        return -1;
    }
    NSLog(@"[mg_cache] cache_index(%s): string at %p", keyHash, strAddr);

    int idx = mg_scan_descriptors("__const", strAddr);
    NSLog(@"[mg_cache] cache_index(%s): descriptor scan -> %d", keyHash, idx);
    return idx;
}

int mg_slot_count(void) {
    mg_ensure_loaded();
    if (!s_mg_header) return -1;
    if (s_slot_count >= 0) return s_slot_count;
    s_slot_count = mg_compute_slot_count("__const");
    return s_slot_count;
}

NSString * _Nonnull mg_diag(void) {
    mg_ensure_loaded();
    NSMutableString *s = [NSMutableString new];

    [s appendFormat:@"handle=%p header=%p\n", s_mg_handle, s_mg_header];

    if (!s_mg_header) {
        [s appendString:@"FAILED: no mach header\n"];
        if (!s_mg_handle) [s appendFormat:@"dlopen error: %s\n", dlerror()];
        return s;
    }

    // getsectiondata probe (may be NULL for dyld shared cache images)
    unsigned long cstrSz = 0, authSz = 0, dcSz = 0;
    const uint8_t *cstrP  = getsectiondata(s_mg_header, "__TEXT",       "__cstring", &cstrSz);
    const uint8_t *authP  = getsectiondata(s_mg_header, "__AUTH_CONST", "__const",   &authSz);
    const uint8_t *dcP    = getsectiondata(s_mg_header, "__DATA_CONST", "__const",   &dcSz);
    [s appendFormat:@"getsectdata: cstr=%p(%lu) auth=%p(%lu) dc=%p(%lu)\n",
        cstrP, cstrSz, authP, authSz, dcP, dcSz];

    // Load-command walk: list all segments/sections
    intptr_t slide = 0;
    uint32_t imgCnt = _dyld_image_count();
    for (uint32_t i = 0; i < imgCnt; i++) {
        if ((const struct mach_header_64 *)_dyld_get_image_header(i) == s_mg_header) {
            slide = _dyld_get_image_vmaddr_slide(i);
            break;
        }
    }
    [s appendFormat:@"slide=0x%lx ncmds=%u\n", (unsigned long)slide, s_mg_header->ncmds];
    const uint8_t *lcp = (const uint8_t *)s_mg_header + sizeof(struct mach_header_64);
    for (uint32_t ci = 0; ci < s_mg_header->ncmds; ci++) {
        const struct load_command *lc = (const struct load_command *)lcp;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            const struct section_64 *s64 = (const struct section_64 *)(seg + 1);
            for (uint32_t si = 0; si < seg->nsects; si++, s64++) {
                char sname[17] = {0}; memcpy(sname, s64->sectname, 16);
                uintptr_t addr = (uintptr_t)s64->addr + (uintptr_t)slide;
                [s appendFormat:@"  [%s,%s] addr=%p sz=%llu\n",
                    seg->segname, sname, (void *)addr, s64->size];
            }
        }
        lcp += lc->cmdsize;
    }

    // Test keys
    struct { const char *key; const char *label; } tests[] = {
        { "2OOJf1VhaM7NxfRok3HbWQ",  "AOD"        },
        { "iyfxmLogGVIaH7aEgqwcIA",  "greenTea"   },
        { "4snMZS8LJkSctKypt2m+xA",  "notGreenTea"},
        { NULL, NULL }
    };
    for (int ti = 0; tests[ti].key; ti++) {
        const char *kp = mg_find_cstring(tests[ti].key);
        int idx = kp ? mg_scan_descriptors("__const", kp) : -99;
        [s appendFormat:@"%s: str=%p idx=%d\n", tests[ti].label, kp, idx];
    }
    [s appendFormat:@"slot_count=%d\n", mg_slot_count()];

    return s;
}
