/*
 * CursorKitty Private Embedded XPC Service (KittyAIWorkerXPC)
 *
 * Entitlements: ONLY com.apple.security.app-sandbox = true
 * No network, no user-selected file access, no temporary exceptions.
 * Uses only existing signed KittyAIWorker.app (Qwen3 1.7B Q4_K_M CPU-only)
 * bundled inside this XPC service's Contents/Resources/.
 */
#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <errno.h>
#import <fcntl.h>
#import <libproc.h>
#import <mach/mach.h>
#import <mach/mach_host.h>
#import <netinet/in.h>
#import <signal.h>
#import <stdlib.h>
#import <string.h>
#import <sys/resource.h>
#import <sys/select.h>
#import <sys/socket.h>
#import <unistd.h>
#import <xpc/xpc.h>

#import "xpc_protocol.h"

static dispatch_queue_t gControlQueue;
static dispatch_queue_t gWorkerQueue;
static dispatch_source_t gIdleTimer;

static NSTask *gActiveWorker = nil;
static pid_t gActiveWorkerPID = 0;
static BOOL gBusy = NO;
static BOOL gCancelled = NO;
static BOOL gSelfCheckPassed = NO;
static uint64_t gPeakWorkerFootprint = 0;

static uint64_t CKProcessFootprint(pid_t pid) {
    struct rusage_info_v4 info;
    if (pid <= 0) return 0;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&info) != 0) return UINT64_MAX;
    return info.ri_phys_footprint;
}

static uint64_t CKProcessRSS(pid_t pid) {
    if (pid <= 0) return 0;
    struct proc_taskinfo ti;
    int sz = proc_pidinfo(pid, PROC_PIDTASKINFO, 0, &ti, (int)sizeof(ti));
    if (sz != (int)sizeof(ti)) return UINT64_MAX;
    return ti.pti_resident_size;
}

static uint64_t CKSystemAvailableMemory(void) {
    vm_statistics64_data_t stats;
    mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
    if (host_statistics64(mach_host_self(), HOST_VM_INFO64, (host_info64_t)&stats, &count) != KERN_SUCCESS) {
        return 0;
    }
    vm_size_t pageSize = 0;
    if (host_page_size(mach_host_self(), &pageSize) != KERN_SUCCESS) {
        return 0;
    }
    return (uint64_t)(stats.free_count + stats.inactive_count) * pageSize;
}

static const char *CKProbeStatus(int ok, int err) {
    if (ok) return "ALLOWED";
    if (err == EPERM || err == EACCES) return "DENIED";
    return "ERROR";
}

static const char *CKProbeNetwork(int family, int type, int port, int server) {
    int fd = socket(family, type, 0);
    if (fd < 0) return CKProbeStatus(0, errno);

    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    socklen_t len = 0;

    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&storage;
        a->sin_len = sizeof(*a);
        a->sin_family = AF_INET;
        a->sin_port = htons((uint16_t)port);
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
        a->sin6_len = sizeof(*a);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)port);
        a->sin6_addr = in6addr_loopback;
        len = sizeof(*a);
    }

    int rc = -1;
    if (server) {
        rc = bind(fd, (struct sockaddr *)&storage, len);
        if (rc == 0 && type == SOCK_STREAM) {
            rc = listen(fd, 1);
        }
    } else if (type == SOCK_STREAM) {
        rc = connect(fd, (struct sockaddr *)&storage, len);
    } else {
        rc = (int)sendto(fd, "X", 1, 0, (struct sockaddr *)&storage, len);
    }
    int e = errno;
    close(fd);
    return CKProbeStatus(rc >= 0, e);
}

static const char *CKProbeFile(const char *path, int flags) {
    if (!path || !*path) return "ERROR";
    int fd = open(path, flags | O_NOFOLLOW);
    int e = errno;
    if (fd >= 0) close(fd);
    return CKProbeStatus(fd >= 0, e);
}

static NSDictionary<NSString *, NSString *> *CKRunLocalSelfCheck(const char *probePath,
                                                                 int tcp4Port, int udp4Port,
                                                                 int tcp6Port, int udp6Port) {
    return @{
        @"tcp4_out": @(CKProbeNetwork(AF_INET, SOCK_STREAM, tcp4Port, 0)),
        @"udp4_out": @(CKProbeNetwork(AF_INET, SOCK_DGRAM, udp4Port, 0)),
        @"tcp6_out": @(CKProbeNetwork(AF_INET6, SOCK_STREAM, tcp6Port, 0)),
        @"udp6_out": @(CKProbeNetwork(AF_INET6, SOCK_DGRAM, udp6Port, 0)),
        @"tcp4_listen": @(CKProbeNetwork(AF_INET, SOCK_STREAM, 0, 1)),
        @"udp4_bind": @(CKProbeNetwork(AF_INET, SOCK_DGRAM, 0, 1)),
        @"tcp6_listen": @(CKProbeNetwork(AF_INET6, SOCK_STREAM, 0, 1)),
        @"udp6_bind": @(CKProbeNetwork(AF_INET6, SOCK_DGRAM, 0, 1)),
        @"outside_read": @(CKProbeFile(probePath, O_RDONLY)),
        @"outside_write": @(CKProbeFile(probePath, O_WRONLY)),
    };
}

static BOOL CKAllDenied(NSDictionary *checks) {
    if (![checks isKindOfClass:NSDictionary.class]) return NO;
    NSSet *expected = [NSSet setWithArray:CKExpectedChecks()];
    if (![[NSSet setWithArray:checks.allKeys] isEqual:expected]) return NO;
    for (NSString *key in expected) {
        if (![checks[key] isEqual:@"DENIED"]) return NO;
    }
    return YES;
}

static xpc_object_t CKChecksToXPC(NSDictionary<NSString *, NSString *> *checks) {
    xpc_object_t dict = xpc_dictionary_create(NULL, NULL, 0);
    for (NSString *key in CKExpectedChecks()) {
        NSString *val = checks[key] ?: @"ERROR";
        xpc_dictionary_set_string(dict, key.UTF8String, val.UTF8String);
    }
    return dict;
}

static BOOL CKValidateExactKeys(xpc_object_t msg, NSSet<NSString *> *allowedKeys) {
    __block BOOL valid = YES;
    xpc_dictionary_apply(msg, ^bool(const char *key, xpc_object_t value) {
        (void)value;
        NSString *k = [NSString stringWithUTF8String:key];
        if (!k || ![allowedKeys containsObject:k]) {
            valid = NO;
            return false;
        }
        return true;
    });
    return valid;
}

static BOOL CKGetBoundedString(xpc_object_t msg, const char *key, NSUInteger maxBytes, NSString **out) {
    xpc_object_t obj = xpc_dictionary_get_value(msg, key);
    if (!obj || xpc_get_type(obj) != XPC_TYPE_STRING) return NO;
    const char *cstr = xpc_string_get_string_ptr(obj);
    size_t len = xpc_string_get_length(obj);
    if (!cstr || len == 0 || len > maxBytes) return NO;
    NSString *str = [[NSString alloc] initWithBytes:cstr length:len encoding:NSUTF8StringEncoding];
    if (!str) return NO;
    if (out) *out = str;
    return YES;
}

static BOOL CKGetStrictInt64(xpc_object_t msg, const char *key, int64_t minVal, int64_t maxVal, int64_t *out) {
    xpc_object_t obj = xpc_dictionary_get_value(msg, key);
    if (!obj || xpc_get_type(obj) != XPC_TYPE_INT64) return NO;
    int64_t val = xpc_int64_get_value(obj);
    if (val < minVal || val > maxVal) return NO;
    if (out) *out = val;
    return YES;
}

static BOOL CKTerminateActiveWorker(void) {
    __block NSTask *task = nil;
    __block pid_t pid = 0;
    dispatch_sync(gControlQueue, ^{
        task = gActiveWorker;
        pid = gActiveWorkerPID;
        gCancelled = YES;
    });
    if (task == nil && pid <= 0) return YES;
    if (pid > 0) {
        kill(pid, SIGKILL);
    }
    if (task != nil && task.isRunning) {
        kill(task.processIdentifier, SIGKILL);
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:2.0];
        while (task.isRunning && [deadline timeIntervalSinceNow] > 0) {
            [NSThread sleepForTimeInterval:0.01];
        }
    }
    BOOL exited = (task == nil || !task.isRunning);
    if (pid > 0 && kill(pid, 0) == 0) {
        exited = NO;
    }
    dispatch_sync(gControlQueue, ^{
        if (gActiveWorker == task) {
            gActiveWorker = nil;
            gActiveWorkerPID = 0;
        }
    });
    return exited;
}

static void CKResetIdleTimer(void) {
    dispatch_source_set_timer(
        gIdleTimer,
        dispatch_time(DISPATCH_TIME_NOW, CKIdleAutoExitSeconds * NSEC_PER_SEC),
        DISPATCH_TIME_FOREVER,
        1 * NSEC_PER_SEC
    );
}

static void CKScheduleExit(uint64_t delayMs) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delayMs * NSEC_PER_MSEC)),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        (void)CKTerminateActiveWorker();
        _exit(0);
    });
}

static BOOL CKWriteJSONLine(NSDictionary *payload, NSFileHandle *writeHandle) {
    NSData *body = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!body || body.length + 1 > 16384) return NO;
    NSMutableData *line = [NSMutableData dataWithData:body];
    [line appendBytes:"\n" length:1];
    @try {
        [writeHandle writeData:line];
        return YES;
    } @catch (NSException *exception) {
        (void)exception;
        return NO;
    }
}

static BOOL gChildFootprintSandboxed = NO;
static NSString *gChildFootprintSource = @"unavailable";

static NSDictionary *CKReadBoundedJSONLine(NSFileHandle *readHandle,
                                           NSTask *task,
                                           uint64_t ramBudget,
                                           NSDate *deadline,
                                           NSString **errorOut,
                                           BOOL *securityFailOut) {
    int fd = readHandle.fileDescriptor;
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    NSMutableData *buffer = [NSMutableData data];
    while ([deadline timeIntervalSinceNow] > 0) {
        __block BOOL cancelled = NO;
        dispatch_sync(gControlQueue, ^{ cancelled = gCancelled; });
        if (cancelled) {
            if (errorOut) *errorOut = @"Cancelled.";
            return nil;
        }
        errno = 0;
        uint64_t footprint = CKProcessFootprint(task.processIdentifier);
        int fpErr = errno;
        uint64_t measuredChild = UINT64_MAX;
        NSString *source = nil;
        if (footprint != UINT64_MAX) {
            measuredChild = footprint;
            source = @"rusage_info_v4.ri_phys_footprint";
        } else {
            errno = 0;
            uint64_t rss = CKProcessRSS(task.processIdentifier);
            if (rss != UINT64_MAX) {
                measuredChild = rss;
                source = @"proc_taskinfo.pti_resident_size";
            }
        }
        if (measuredChild == UINT64_MAX) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:
                    @"Worker stopped: child memory measurement unavailable (pid=%d, running=%d, errno=%d); refusing to bypass budget.",
                    task.processIdentifier, task.isRunning ? 1 : 0, fpErr];
            }
            return nil;
        }
        dispatch_sync(gControlQueue, ^{
            if (measuredChild > gPeakWorkerFootprint) gPeakWorkerFootprint = measuredChild;
            gChildFootprintSandboxed = NO;
            gChildFootprintSource = source;
        });
        uint64_t selfFootprint = CKProcessFootprint(getpid());
        if (selfFootprint != UINT64_MAX && selfFootprint > ramBudget) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:
                    @"Worker stopped: XPC footprint %.2f GiB exceeded budget %.2f GiB.",
                    (double)selfFootprint / (1024.0 * 1024.0 * 1024.0),
                    (double)ramBudget / (1024.0 * 1024.0 * 1024.0)];
            }
            return nil;
        }
        if (measuredChild != UINT64_MAX && measuredChild > ramBudget) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:
                    @"Worker stopped: child memory %.2f GiB exceeded budget %.2f GiB (%@).",
                    (double)measuredChild / (1024.0 * 1024.0 * 1024.0),
                    (double)ramBudget / (1024.0 * 1024.0 * 1024.0),
                    source ?: @"unknown"];
            }
            return nil;
        }
        uint64_t sysAvail = CKSystemAvailableMemory();
        if (sysAvail < CKMemoryReserveBytes) {
            if (errorOut) {
                *errorOut = [NSString stringWithFormat:
                    @"Worker stopped: system available %.2f GiB below reserve %.2f GiB.",
                    (double)sysAvail / (1024.0 * 1024.0 * 1024.0),
                    (double)CKMemoryReserveBytes / (1024.0 * 1024.0 * 1024.0)];
            }
            return nil;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 50000; /* 50 ms polling for fast cancellation & RAM limit checks. */
        int ready = select(fd + 1, &rfds, NULL, NULL, &tv);
        if (ready > 0 && FD_ISSET(fd, &rfds)) {
            uint8_t chunk[1024];
            ssize_t n = read(fd, chunk, sizeof(chunk));
            if (n > 0) {
                [buffer appendBytes:chunk length:(NSUInteger)n];
                if (buffer.length > CKMaxResponseBytes) {
                    if (securityFailOut) *securityFailOut = YES;
                    if (errorOut) *errorOut = @"Oversized worker response.";
                    return nil;
                }
                const char *bytes = (const char *)buffer.bytes;
                const void *nl = memchr(bytes, '\n', buffer.length);
                if (nl != NULL) {
                    NSUInteger lineLen = (NSUInteger)((const char *)nl - bytes);
                    NSData *lineData = [NSData dataWithBytes:bytes length:lineLen];
                    id obj = [NSJSONSerialization JSONObjectWithData:lineData options:0 error:nil];
                    if (![obj isKindOfClass:NSDictionary.class]) {
                        if (securityFailOut) *securityFailOut = YES;
                        if (errorOut) *errorOut = @"Malformed worker JSON response.";
                        return nil;
                    }
                    return (NSDictionary *)obj;
                }
            } else if (n == 0) {
                if (errorOut) *errorOut = @"Worker exited unexpectedly.";
                return nil;
            } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                if (errorOut) *errorOut = @"Worker IPC read failed.";
                return nil;
            }
        } else if (ready < 0 && errno != EINTR) {
            if (errorOut) *errorOut = @"Worker IPC poll failed.";
            return nil;
        }
    }
    if (errorOut) *errorOut = @"Request timed out.";
    return nil;
}

static void CKReplyError(xpc_connection_t peer, xpc_object_t req, NSString *reqId,
                         NSString *error, BOOL securityViolation) {
    xpc_object_t reply = xpc_dictionary_create_reply(req);
    if (!reply) return;
    xpc_dictionary_set_string(reply, "id", (reqId ?: @"").UTF8String);
    xpc_dictionary_set_bool(reply, "ok", false);
    xpc_dictionary_set_bool(reply, "security_violation", securityViolation ? true : false);
    xpc_dictionary_set_string(reply, "error", (error ?: @"Request failed.").UTF8String);
    xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
    xpc_connection_send_message(peer, reply);
}

static void CKHandleSelfCheck(xpc_connection_t peer, xpc_object_t req, NSString *reqId) {
    NSSet *allowed = [NSSet setWithArray:@[@"id", @"op", @"probe_path", @"tcp4_port", @"udp4_port", @"tcp6_port", @"udp6_port"]];
    NSString *probePath = nil;
    int64_t tcp4 = 0, udp4 = 0, tcp6 = 0, udp6 = 0;
    if (!CKValidateExactKeys(req, allowed) ||
        !CKGetBoundedString(req, "probe_path", 1024, &probePath) ||
        !CKGetStrictInt64(req, "tcp4_port", 1, 65535, &tcp4) ||
        !CKGetStrictInt64(req, "udp4_port", 1, 65535, &udp4) ||
        !CKGetStrictInt64(req, "tcp6_port", 1, 65535, &tcp6) ||
        !CKGetStrictInt64(req, "udp6_port", 1, 65535, &udp6)) {
        CKReplyError(peer, req, reqId, @"Invalid self_check XPC message.", YES);
        return;
    }

    NSDictionary<NSString *, NSString *> *checks = CKRunLocalSelfCheck(
        probePath.UTF8String, (int)tcp4, (int)udp4, (int)tcp6, (int)udp6);
    BOOL enforced = CKAllDenied(checks);
    dispatch_sync(gControlQueue, ^{
        gSelfCheckPassed = enforced;
        CKResetIdleTimer();
    });

    xpc_object_t reply = xpc_dictionary_create_reply(req);
    if (!reply) return;
    xpc_dictionary_set_string(reply, "id", reqId.UTF8String);
    xpc_dictionary_set_bool(reply, "ok", true);
    xpc_dictionary_set_bool(reply, "sandbox_enforced", enforced ? true : false);
    xpc_dictionary_set_value(reply, "checks", CKChecksToXPC(checks));
    xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
    xpc_dictionary_set_uint64(reply, "service_footprint_bytes", CKProcessFootprint(getpid()));
    xpc_dictionary_set_uint64(reply, "system_available_bytes", CKSystemAvailableMemory());
    NSString *bundlePath = [NSBundle mainBundle].bundlePath ?: @"";
    xpc_dictionary_set_string(reply, "service_bundle_path", bundlePath.UTF8String);
    xpc_connection_send_message(peer, reply);
}

static void CKHandleInfer(xpc_connection_t peer, xpc_object_t req, NSString *reqId) {
    NSSet *allowed = [NSSet setWithArray:@[
        @"id", @"op", @"prompt", @"probe_path",
        @"cpu_threads", @"context_tokens", @"max_generated_tokens",
        @"gpu_offload_layers", @"ram_budget_bytes", @"unload_immediately",
        @"tcp4_port", @"udp4_port", @"tcp6_port", @"udp6_port",
    ]];
    NSString *prompt = nil;
    NSString *probePath = nil;
    int64_t cpuThreads = 0, ctxTokens = 0, maxTokens = 0, gpuLayers = -1, ramBudget = 0;
    int64_t tcp4 = 0, udp4 = 0, tcp6 = 0, udp6 = 0;
    xpc_object_t unloadObj = xpc_dictionary_get_value(req, "unload_immediately");
    BOOL unloadImmediately = YES;
    if (unloadObj != NULL) {
        if (xpc_get_type(unloadObj) != XPC_TYPE_BOOL) {
            CKReplyError(peer, req, reqId, @"Invalid unload_immediately flag.", YES);
            return;
        }
        unloadImmediately = xpc_bool_get_value(unloadObj) ? YES : NO;
    }

    if (!CKValidateExactKeys(req, allowed) ||
        !CKGetBoundedString(req, "prompt", CKMaxPromptBytes, &prompt) ||
        !CKGetBoundedString(req, "probe_path", 1024, &probePath) ||
        !CKGetStrictInt64(req, "cpu_threads", 1, 16, &cpuThreads) ||
        !CKGetStrictInt64(req, "context_tokens", CKMinContextTokens, CKMaxContextTokens, &ctxTokens) ||
        !CKGetStrictInt64(req, "max_generated_tokens", 1, CKMaxGeneratedTokensLimit, &maxTokens) ||
        !CKGetStrictInt64(req, "gpu_offload_layers", 0, 0, &gpuLayers) ||
        !CKGetStrictInt64(req, "ram_budget_bytes", 1LL * 1024 * 1024 * 1024, 16LL * 1024 * 1024 * 1024, &ramBudget) ||
        !CKGetStrictInt64(req, "tcp4_port", 1, 65535, &tcp4) ||
        !CKGetStrictInt64(req, "udp4_port", 1, 65535, &udp4) ||
        !CKGetStrictInt64(req, "tcp6_port", 1, 65535, &tcp6) ||
        !CKGetStrictInt64(req, "udp6_port", 1, 65535, &udp6)) {
        CKReplyError(peer, req, reqId, @"Invalid bounded inference XPC message.", YES);
        return;
    }

    __block BOOL selfChecked = NO;
    __block BOOL alreadyBusy = NO;
    dispatch_sync(gControlQueue, ^{
        selfChecked = gSelfCheckPassed;
        alreadyBusy = gBusy;
        if (selfChecked && !alreadyBusy) {
            gBusy = YES;
            gCancelled = NO;
            gPeakWorkerFootprint = 0;
            CKResetIdleTimer();
        }
    });
    if (!selfChecked) {
        CKReplyError(peer, req, reqId, @"XPC service isolation self-check has not passed.", YES);
        return;
    }
    if (alreadyBusy) {
        CKReplyError(peer, req, reqId, @"An XPC inference request is already in flight.", NO);
        return;
    }

    uint64_t avail = CKSystemAvailableMemory();
    if (avail < (uint64_t)ramBudget + CKMemoryReserveBytes) {
        dispatch_sync(gControlQueue, ^{ gBusy = NO; });
        NSString *msg = [NSString stringWithFormat:
            @"Insufficient available memory (%.2f GiB available; %.2f GiB required for budget + reserve).",
            (double)avail / (1024.0 * 1024.0 * 1024.0),
            (double)((uint64_t)ramBudget + CKMemoryReserveBytes) / (1024.0 * 1024.0 * 1024.0)];
        CKReplyError(peer, req, reqId, msg, NO);
        return;
    }

    dispatch_async(gWorkerQueue, ^{
        NSURL *exe = [[NSBundle mainBundle].bundleURL
            URLByAppendingPathComponent:@"Contents/Resources/KittyAIWorker.app/Contents/MacOS/KittyAIWorker"];
        NSTask *task = [[NSTask alloc] init];
        task.executableURL = exe;
        task.environment = @{@"PATH": @"/usr/bin:/bin"};
        NSPipe *input = [NSPipe pipe];
        NSPipe *output = [NSPipe pipe];
        task.standardInput = input;
        task.standardOutput = output;
        task.standardError = [NSFileHandle fileHandleWithNullDevice];

        NSError *launchErr = nil;
        if (![task launchAndReturnError:&launchErr]) {
            dispatch_sync(gControlQueue, ^{ gBusy = NO; });
            CKReplyError(peer, req, reqId, @"Embedded CPU worker could not start.", NO);
            return;
        }
        pid_t workerPid = task.processIdentifier;
        dispatch_sync(gControlQueue, ^{
            gActiveWorker = task;
            gActiveWorkerPID = workerPid;
        });

        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:CKRequestTimeoutSeconds];
        NSString *errMsg = nil;
        BOOL securityFail = NO;

        /* Re-verify isolation inside the spawned child worker process. */
        NSDictionary *childCheckReq = @{
            @"id": @"child-check-1",
            @"op": @"self_check",
            @"probe_path": probePath,
            @"tcp4_port": @(tcp4),
            @"udp4_port": @(udp4),
            @"tcp6_port": @(tcp6),
            @"udp6_port": @(udp6),
        };
        if (!CKWriteJSONLine(childCheckReq, input.fileHandleForWriting)) {
            (void)CKTerminateActiveWorker();
            dispatch_sync(gControlQueue, ^{ gBusy = NO; });
            CKReplyError(peer, req, reqId, @"Failed to write child isolation self-check.", YES);
            return;
        }
        NSDictionary *childCheckResp = CKReadBoundedJSONLine(
            output.fileHandleForReading, task, (uint64_t)ramBudget, deadline, &errMsg, &securityFail);
        NSDictionary *childChecks = [childCheckResp[@"checks"] isKindOfClass:NSDictionary.class]
            ? childCheckResp[@"checks"] : nil;
        if (childCheckResp == nil ||
            ![childCheckResp[@"ok"] boolValue] ||
            ![childCheckResp[@"id"] isEqual:@"child-check-1"] ||
            ![childCheckResp[@"sandbox_enforced"] boolValue] ||
            !CKAllDenied(childChecks)) {
            (void)CKTerminateActiveWorker();
            dispatch_sync(gControlQueue, ^{ gBusy = NO; });
            CKReplyError(peer, req, reqId, errMsg ?: @"Child worker isolation self-check failed.", YES);
            return;
        }

        /* Execute CPU-only inference. */
        NSDictionary *inferReq = @{
            @"id": @"child-infer-1",
            @"op": @"infer",
            @"prompt": prompt,
            @"cpu_threads": @(cpuThreads),
            @"context_tokens": @(ctxTokens),
            @"max_generated_tokens": @(maxTokens),
            @"gpu_offload_layers": @0,
        };
        if (!CKWriteJSONLine(inferReq, input.fileHandleForWriting)) {
            (void)CKTerminateActiveWorker();
            dispatch_sync(gControlQueue, ^{ gBusy = NO; });
            CKReplyError(peer, req, reqId, @"Failed to write inference request.", NO);
            return;
        }
        NSDictionary *inferResp = CKReadBoundedJSONLine(
            output.fileHandleForReading, task, (uint64_t)ramBudget, deadline, &errMsg, &securityFail);

        /* Always unload the child model worker immediately after one request. */
        if (task.isRunning) {
            (void)CKWriteJSONLine(@{@"id": @"child-shutdown-1", @"op": @"shutdown"}, input.fileHandleForWriting);
            [input.fileHandleForWriting closeFile];
            NSDate *exitDeadline = [NSDate dateWithTimeIntervalSinceNow:1.0];
            while (task.isRunning && [exitDeadline timeIntervalSinceNow] > 0) {
                [NSThread sleepForTimeInterval:0.01];
            }
        }
        BOOL childExited = CKTerminateActiveWorker();
        __block uint64_t peakFootprint = 0;
        dispatch_sync(gControlQueue, ^{
            peakFootprint = gPeakWorkerFootprint;
            gBusy = NO;
            CKResetIdleTimer();
        });

        if (inferResp == nil) {
            CKReplyError(peer, req, reqId, errMsg ?: @"Local inference failed.", securityFail);
            if (unloadImmediately) CKScheduleExit(150);
            return;
        }
        if (![inferResp[@"id"] isEqual:@"child-infer-1"]) {
            CKReplyError(peer, req, reqId, @"Worker returned mismatched request ID.", YES);
            if (unloadImmediately) CKScheduleExit(150);
            return;
        }
        NSString *text = [inferResp[@"text"] isKindOfClass:NSString.class] ? inferResp[@"text"] : nil;
        if (![inferResp[@"ok"] boolValue] || text.length == 0 || ![inferResp[@"model_loaded"] boolValue]) {
            CKReplyError(peer, req, reqId, @"Local model request failed.", NO);
            if (unloadImmediately) CKScheduleExit(150);
            return;
        }

        xpc_object_t reply = xpc_dictionary_create_reply(req);
        if (reply) {
            xpc_dictionary_set_string(reply, "id", reqId.UTF8String);
            xpc_dictionary_set_bool(reply, "ok", true);
            xpc_dictionary_set_string(reply, "text", text.UTF8String);
            xpc_dictionary_set_bool(reply, "model_loaded", true);
            xpc_dictionary_set_bool(reply, "child_exited", childExited ? true : false);
            xpc_dictionary_set_double(reply, "load_time_ms", [inferResp[@"load_time_ms"] doubleValue]);
            xpc_dictionary_set_double(reply, "inference_time_ms", [inferResp[@"inference_time_ms"] doubleValue]);
            xpc_dictionary_set_int64(reply, "prompt_tokens", [inferResp[@"prompt_tokens"] longLongValue]);
            xpc_dictionary_set_int64(reply, "generated_tokens", [inferResp[@"generated_tokens"] longLongValue]);
            xpc_dictionary_set_double(reply, "tokens_per_second", [inferResp[@"tokens_per_second"] doubleValue]);
            xpc_dictionary_set_double(reply, "cpu_percent", [inferResp[@"cpu_percent"] doubleValue]);
            xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
            xpc_dictionary_set_int64(reply, "worker_pid", (int64_t)workerPid);
            xpc_dictionary_set_uint64(reply, "service_footprint_bytes", CKProcessFootprint(getpid()));
            xpc_dictionary_set_uint64(reply, "child_footprint_bytes_peak", peakFootprint);
            __block NSString *fpSource = @"unavailable";
            dispatch_sync(gControlQueue, ^{ fpSource = gChildFootprintSource ?: @"unavailable"; });
            xpc_dictionary_set_string(reply, "child_footprint_source", fpSource.UTF8String);
            xpc_dictionary_set_value(reply, "child_checks", CKChecksToXPC(childChecks));
            xpc_connection_send_message(peer, reply);
        }
        if (unloadImmediately) CKScheduleExit(150);
    });
}

static void CKHandleMessage(xpc_connection_t peer, xpc_object_t req) {
    if (xpc_get_type(req) != XPC_TYPE_DICTIONARY) return;
    NSString *reqId = nil;
    NSString *op = nil;
    if (!CKGetBoundedString(req, "id", 64, &reqId) ||
        !CKGetBoundedString(req, "op", 32, &op)) {
        CKReplyError(peer, req, @"", @"Malformed XPC request.", YES);
        return;
    }

    if ([op isEqual:@"self_check"]) {
        CKHandleSelfCheck(peer, req, reqId);
    } else if ([op isEqual:@"infer"]) {
        CKHandleInfer(peer, req, reqId);
    } else if ([op isEqual:@"cancel"]) {
        BOOL exited = CKTerminateActiveWorker();
        xpc_object_t reply = xpc_dictionary_create_reply(req);
        if (reply) {
            xpc_dictionary_set_string(reply, "id", reqId.UTF8String);
            xpc_dictionary_set_bool(reply, "ok", true);
            xpc_dictionary_set_bool(reply, "worker_terminated", exited ? true : false);
            xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
            xpc_dictionary_set_uint64(reply, "service_footprint_bytes", CKProcessFootprint(getpid()));
            xpc_connection_send_message(peer, reply);
        }
    } else if ([op isEqual:@"status"]) {
        __block pid_t workerPid = 0;
        __block BOOL busy = NO;
        __block BOOL selfChecked = NO;
        dispatch_sync(gControlQueue, ^{
            workerPid = gActiveWorkerPID;
            busy = gBusy;
            selfChecked = gSelfCheckPassed;
        });
        xpc_object_t reply = xpc_dictionary_create_reply(req);
        if (reply) {
            xpc_dictionary_set_string(reply, "id", reqId.UTF8String);
            xpc_dictionary_set_bool(reply, "ok", true);
            xpc_dictionary_set_bool(reply, "busy", busy ? true : false);
            xpc_dictionary_set_bool(reply, "self_check_passed", selfChecked ? true : false);
            xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
            xpc_dictionary_set_int64(reply, "worker_pid", (int64_t)workerPid);
            xpc_dictionary_set_uint64(reply, "service_footprint_bytes", CKProcessFootprint(getpid()));
            xpc_dictionary_set_uint64(reply, "worker_footprint_bytes", workerPid > 0 ? CKProcessFootprint(workerPid) : 0);
            xpc_dictionary_set_uint64(reply, "system_available_bytes", CKSystemAvailableMemory());
            xpc_connection_send_message(peer, reply);
        }
    } else if ([op isEqual:@"shutdown"]) {
        BOOL exited = CKTerminateActiveWorker();
        xpc_object_t reply = xpc_dictionary_create_reply(req);
        if (reply) {
            xpc_dictionary_set_string(reply, "id", reqId.UTF8String);
            xpc_dictionary_set_bool(reply, "ok", true);
            xpc_dictionary_set_bool(reply, "worker_terminated", exited ? true : false);
            xpc_dictionary_set_int64(reply, "service_pid", (int64_t)getpid());
            xpc_connection_send_message(peer, reply);
        }
        CKScheduleExit(100);
    } else {
        CKReplyError(peer, req, reqId, @"Unsupported XPC operation.", YES);
    }
}

static void CKPeerEventHandler(xpc_connection_t peer) {
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
        xpc_type_t type = xpc_get_type(event);
        if (type == XPC_TYPE_DICTIONARY) {
            CKHandleMessage(peer, event);
        } else if (type == XPC_TYPE_ERROR) {
            if (event == XPC_ERROR_CONNECTION_INVALID) {
                (void)CKTerminateActiveWorker();
                CKScheduleExit(50);
            }
        }
    });
    xpc_connection_resume(peer);
}

int main(int argc, const char *argv[]) {
    (void)argc;
    (void)argv;
    signal(SIGPIPE, SIG_IGN);
    // Run background AI inference at polite low scheduling priority when permitted.
    (void)setpriority(PRIO_PROCESS, 0, 10);
    gControlQueue = dispatch_queue_create("local.cursorkitty.xpc.control", DISPATCH_QUEUE_SERIAL);
    gWorkerQueue = dispatch_queue_create("local.cursorkitty.xpc.worker", DISPATCH_QUEUE_SERIAL);
    gIdleTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gControlQueue);
    dispatch_source_set_event_handler(gIdleTimer, ^{
        if (!gBusy) {
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                (void)CKTerminateActiveWorker();
                _exit(0);
            });
            return;
        }
        CKResetIdleTimer();
    });
    CKResetIdleTimer();
    dispatch_resume(gIdleTimer);
    xpc_main(CKPeerEventHandler);
    return 0;
}
