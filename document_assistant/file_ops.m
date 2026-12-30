#import "file_ops.h"
#import "folder_mapping.h"
#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
#import <sys/file.h>
#import <sys/stat.h>
#import <unistd.h>

@implementation CKPlannedOperation
@end

@implementation CKOperationResult
@end

@implementation CKImmutableApprovedOp
- (instancetype)initWithPlannedOperation:(CKPlannedOperation *)op {
    self = [super init];
    if (self) {
        _opID = [op.opID ?: @"" copy];
        _originalPath = [op.originalPath ?: @"" copy];
        _originalFilename = [op.originalFilename ?: @"" copy];
        _category = [op.category ?: @"" copy];
        _destinationDir = [op.destinationDir ?: @"" copy];
        _suggestedFilename = [op.suggestedFilename ?: @"" copy];
        _moveApproved = op.moveApproved;
        _renameApproved = op.renameApproved;
        _sourceSHA256 = [op.sourceSHA256 ?: @"" copy];
        _sourceSize = op.sourceSize;
        _sourceInode = op.sourceInode;
    }
    return self;
}
@end

BOOL CKIsConfidentlyLocalPath(NSString *path) {
    if (!path || path.length == 0 || CKIsCloudBackedPath(path)) return NO;
    NSString *low = path.lowercaseString;
    for (NSString *token in @[@"mobile documents", @"com~apple~clouddocs", @"icloud",
                              @"dropbox", @"onedrive", @"google drive", @"/volumes/net", @"/net/"]) {
        if ([low containsString:token]) return NO;
    }
    NSURL *url = [NSURL fileURLWithPath:path];
    NSNumber *isLocal = nil;
    if (![url getResourceValue:&isLocal forKey:NSURLVolumeIsLocalKey error:nil] || isLocal == nil) {
        return NO; // Cannot confidently establish local status -> reject.
    }
    return [isLocal boolValue];
}

NSString *CKSHA256OfFile(NSURL *fileURL) {
    if (!fileURL || !fileURL.isFileURL) return nil;
    int fd = open(fileURL.path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return nil;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return nil;
    }
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[8192];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    close(fd);
    if (n < 0) return nil;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static BOOL CKIsSafeFilenameOnly(NSString *name) {
    if (![name isKindOfClass:NSString.class] || name.length == 0 || name.length > 120) return NO;
    if ([name hasPrefix:@"."] || [name isEqual:@"."] || [name isEqual:@".."]) return NO;
    if ([name containsString:@"/"] || [name containsString:@"\\"] || [name containsString:@":"]) return NO;
    return [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location == NSNotFound;
}

static BOOL CKIsInsideWorkspace(NSString *path, NSURL *workspaceRoot, NSString **canonicalOut) {
    if (!path || path.length == 0 || !workspaceRoot) return NO;
    for (NSString *comp in path.pathComponents) {
        if ([comp isEqual:@".."]) return NO;
    }
    if (CKIsCloudBackedPath(path) || CKPathHasSymlinkComponent(path)) return NO;
    char rootBuf[PATH_MAX];
    char targetBuf[PATH_MAX];
    if (!realpath(workspaceRoot.path.fileSystemRepresentation, rootBuf)) return NO;
    if (!realpath(path.fileSystemRepresentation, targetBuf)) return NO;
    NSString *canonRoot = [NSString stringWithUTF8String:rootBuf];
    NSString *canonTarget = [NSString stringWithUTF8String:targetBuf];
    NSString *prefix = [canonRoot hasSuffix:@"/"] ? canonRoot : [canonRoot stringByAppendingString:@"/"];
    if (![canonTarget isEqual:canonRoot] && ![canonTarget hasPrefix:prefix]) return NO;
    if (canonicalOut) *canonicalOut = canonTarget;
    return YES;
}

NSURL *CKResetDisposableSyntheticWorkspace(NSURL *appSupportDir, NSURL *bundledTestDir, NSString **errorOut) {
    if (!appSupportDir || !bundledTestDir) {
        if (errorOut) *errorOut = @"Workspace paths are missing.";
        return nil;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    NSURL *workspace = [appSupportDir URLByAppendingPathComponent:@"SyntheticWorkspace" isDirectory:YES];
    if ([fm fileExistsAtPath:workspace.path]) {
        NSError *rmErr = nil;
        if (![fm removeItemAtURL:workspace error:&rmErr]) {
            if (errorOut) *errorOut = rmErr.localizedDescription ?: @"Could not reset disposable workspace.";
            return nil;
        }
    }
    NSURL *inbox = [workspace URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
    [fm createDirectoryAtURL:inbox withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
    for (NSString *folder in @[@"Study / Research", @"Finance", @"Personal", @"Travel", @"Career", @"Work", @"Other"]) {
        NSURL *dir = [workspace URLByAppendingPathComponent:folder isDirectory:YES];
        [fm createDirectoryAtURL:dir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
    }
    NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:bundledTestDir.path error:nil];
    for (NSString *name in names) {
        if ([name hasPrefix:@"."]) continue;
        NSURL *src = [bundledTestDir URLByAppendingPathComponent:name];
        NSURL *dst = [inbox URLByAppendingPathComponent:name];
        NSError *cpErr = nil;
        if (![fm copyItemAtURL:src toURL:dst error:&cpErr]) {
            if (errorOut) *errorOut = cpErr.localizedDescription ?: @"Could not copy synthetic fixture.";
            return nil;
        }
    }
    return workspace;
}

static int CKAcquireJournalLock(NSURL *journalURL) {
    if (!journalURL || !journalURL.isFileURL) return -1;
    NSURL *lockURL = [journalURL.URLByDeletingLastPathComponent
        URLByAppendingPathComponent:[journalURL.lastPathComponent stringByAppendingString:@".lock"]];
    int fd = open(lockURL.fileSystemRepresentation, O_CREAT | O_RDWR | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void CKReleaseJournalLock(int fd) {
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

NSString *CKSHA256OfData(NSData *data) {
    if (!data) return nil;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static BOOL CKIsValidSHA256Hex(NSString *value) {
    if (![value isKindOfClass:NSString.class] || value.length != 64) return NO;
    NSCharacterSet *hex = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"];
    return [[value stringByTrimmingCharactersInSet:hex] length] == 0;
}

static BOOL CKValidateJournalEntrySchema(id item, NSString **errorOut) {
    if (![item isKindOfClass:NSDictionary.class]) {
        if (errorOut) *errorOut = @"Operation journal is corrupted (non-dictionary entry).";
        return NO;
    }
    NSDictionary *d = (NSDictionary *)item;
    for (NSString *k in @[@"batch_id", @"op_id", @"original_path", @"destination_path", @"status"]) {
        id v = d[k];
        if (![v isKindOfClass:NSString.class] || [(NSString *)v length] == 0) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"Operation journal entry missing/invalid '%@'.", k];
            return NO;
        }
    }
    NSSet *allowedStatus = [NSSet setWithArray:@[@"in_progress", @"completed", @"failed", @"undone", @"undo_in_progress"]];
    if (![allowedStatus containsObject:d[@"status"]]) {
        if (errorOut) *errorOut = @"Operation journal entry has unknown status.";
        return NO;
    }
    id inodeVal = d[@"inode"];
    if (![inodeVal isKindOfClass:NSNumber.class] || [(NSNumber *)inodeVal unsignedLongLongValue] == 0) {
        if (errorOut) *errorOut = @"Operation journal entry has missing/invalid inode.";
        return NO;
    }
    // Note: allow placeholder "00" ONLY if status is already failed; otherwise require 64 hex chars.
    NSString *sha = d[@"sha256"];
    if (!CKIsValidSHA256Hex(sha)) {
        if (errorOut) *errorOut = @"Operation journal entry has invalid SHA-256 checksum.";
        return NO;
    }
    return YES;
}

NSArray<NSDictionary *> *CKLoadOperationJournalStrict(NSURL *journalURL,
                                                     BOOL *corruptedOut,
                                                     NSString **errorOut) {
    if (corruptedOut) *corruptedOut = NO;
    if (!journalURL || !journalURL.isFileURL) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Journal path is invalid.";
        return nil;
    }
    if (![[NSFileManager defaultManager] fileExistsAtPath:journalURL.path]) {
        return @[];
    }
    struct stat st;
    if (lstat(journalURL.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Journal is not a regular file (possible symlink or replacement).";
        return nil;
    }
    NSError *readErr = nil;
    NSData *data = [NSData dataWithContentsOfURL:journalURL options:0 error:&readErr];
    if (!data || readErr != nil) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = readErr.localizedDescription ?: @"Could not read operation journal.";
        return nil;
    }
    NSError *plistErr = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data
                                                       options:NSPropertyListImmutable
                                                        format:nil
                                                         error:&plistErr];
    if (![obj isKindOfClass:NSArray.class] || plistErr != nil) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Operation journal is corrupted (invalid plist array).";
        return nil;
    }
    for (id item in (NSArray *)obj) {
        if (!CKValidateJournalEntrySchema(item, errorOut)) {
            if (corruptedOut) *corruptedOut = YES;
            return nil;
        }
    }
    return (NSArray<NSDictionary *> *)obj;
}

NSArray<NSDictionary *> *CKLoadOperationJournal(NSURL *journalURL) {
    return CKLoadOperationJournalStrict(journalURL, nil, nil) ?: @[];
}

static NSString *CKSHA256OfFD(int fd, uint64_t maxBytes) {
    if (fd < 0) return nil;
    if (lseek(fd, 0, SEEK_SET) != 0) return nil;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[8192];
    uint64_t total = 0;
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        total += (uint64_t)n;
        if (total > maxBytes) return nil;
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    if (n < 0) return nil;
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static BOOL CKSaveOperationJournal(NSArray<NSDictionary *> *entries, NSURL *journalURL) {
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:entries
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (!data) return NO;
    if (![data writeToURL:journalURL options:NSDataWritingAtomic error:nil]) return NO;
    int fd = open(journalURL.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NO;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return NO;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return NO;
    }
    close(fd);
    NSString *parent = journalURL.path.stringByDeletingLastPathComponent;
    if (parent.length == 0) return NO;
    int dfd = open(parent.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dfd < 0) return NO;
    int dsync = fsync(dfd);
    close(dfd);
    return (dsync == 0);
}

static BOOL CKFileMatchesIdentityAndChecksum(NSString *path, uint64_t expectedInode, NSString *expectedSHA256) {
    if (!path || !expectedSHA256 || expectedSHA256.length == 0 || expectedInode == 0) return NO;
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) return NO;
    if ((uint64_t)st.st_ino != expectedInode) return NO;
    NSString *nowHash = CKSHA256OfFile([NSURL fileURLWithPath:path]);
    return nowHash != nil && [nowHash isEqual:expectedSHA256];
}

static BOOL CKHasUnresolvedInArray(NSArray<NSDictionary *> *journal) {
    for (NSDictionary *e in journal) {
        NSString *s = e[@"status"];
        if ([s isEqual:@"in_progress"] || [s isEqual:@"undo_in_progress"]) return YES;
    }
    return NO;
}

BOOL CKJournalHasUnresolvedTransactions(NSURL *journalURL) {
    BOOL corrupted = NO;
    NSArray<NSDictionary *> *loaded = CKLoadOperationJournalStrict(journalURL, &corrupted, nil);
    if (!loaded || corrupted) return YES;
    return CKHasUnresolvedInArray(loaded);
}

static BOOL CKOpenParentDirNoFollow(NSString *parentPath, NSURL *workspaceRoot, int *fdOut) {
    NSString *canonParent = nil;
    if (!CKIsInsideWorkspace(parentPath, workspaceRoot, &canonParent)) return NO;
    int fd = open(canonParent.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (fd < 0) return NO;
    if (fdOut) *fdOut = fd;
    return YES;
}

NSUInteger CKRecoverInterruptedJournalInWorkspace(NSURL *journalURL, NSURL *workspaceRoot) {
    if (!workspaceRoot || !workspaceRoot.isFileURL) return 0;
    int lockFd = CKAcquireJournalLock(journalURL);
    if (lockFd < 0) return 0;
    BOOL corrupted = NO;
    NSArray<NSDictionary *> *loaded = CKLoadOperationJournalStrict(journalURL, &corrupted, nil);
    if (!loaded || corrupted) {
        CKReleaseJournalLock(lockFd);
        return 0;
    }
    NSMutableArray<NSDictionary *> *entries = [loaded mutableCopy];
    NSUInteger recovered = 0;
    for (NSUInteger i = 0; i < entries.count; i++) {
        NSMutableDictionary *e = [entries[i] mutableCopy];
        NSString *status = e[@"status"];
        if ([status isEqual:@"in_progress"] || [status isEqual:@"undo_in_progress"]) {
            NSString *orig = e[@"original_path"];
            NSString *dst = e[@"destination_path"];
            uint64_t expectedInode = [e[@"inode"] unsignedLongLongValue];
            NSString *expectedHash = e[@"sha256"];
            NSString *origParent = orig.stringByDeletingLastPathComponent;
            NSString *dstParent = dst.stringByDeletingLastPathComponent;
            CKDestinationValidation *ov = CKValidateDestinationURL([NSURL fileURLWithPath:origParent isDirectory:YES], workspaceRoot);
            CKDestinationValidation *dv = CKValidateDestinationURL([NSURL fileURLWithPath:dstParent isDirectory:YES], workspaceRoot);
            if (!ov.valid || !dv.valid || CKPathHasSymlinkComponent(orig) || CKPathHasSymlinkComponent(dst)) {
                e[@"status"] = @"failed";
                e[@"recovery_note"] = @"Refused recovery: path outside approved workspace or contains symlink.";
                entries[i] = e;
                recovered++;
                continue;
            }
            struct stat origStat, dstStat;
            BOOL origExists = orig && lstat(orig.fileSystemRepresentation, &origStat) == 0;
            BOOL dstExists = dst && lstat(dst.fileSystemRepresentation, &dstStat) == 0;
            if (dstExists && !origExists) {
                if (CKFileMatchesIdentityAndChecksum(dst, expectedInode, expectedHash)) {
                    e[@"status"] = @"completed";
                    e[@"recovery_note"] = @"Verified destination inode and SHA-256 after interruption.";
                } else {
                    e[@"status"] = @"failed";
                    e[@"recovery_note"] = @"Destination exists but inode or SHA-256 mismatch; manual review required.";
                }
            } else if (origExists && !dstExists) {
                if (CKFileMatchesIdentityAndChecksum(orig, expectedInode, expectedHash)) {
                    e[@"status"] = [status isEqual:@"undo_in_progress"] ? @"undone" : @"failed";
                    e[@"recovery_note"] = [status isEqual:@"undo_in_progress"]
                        ? @"Verified restored original identity and checksum after interruption."
                        : @"Interrupted before move completed; original identity and checksum verified intact.";
                } else {
                    e[@"status"] = @"failed";
                    e[@"recovery_note"] = @"Original exists but inode or SHA-256 mismatch; manual review required.";
                }
            } else {
                e[@"status"] = @"failed";
                e[@"recovery_note"] = @"Ambiguous crash state; manual review required.";
            }
            entries[i] = e;
            recovered++;
        }
    }
    if (recovered > 0) {
        if (!CKSaveOperationJournal(entries, journalURL)) {
            CKReleaseJournalLock(lockFd);
            return 0;
        }
    }
    CKReleaseJournalLock(lockFd);
    return recovered;
}

NSUInteger CKRecoverInterruptedJournal(NSURL *journalURL) {
    (void)journalURL;
    return 0; // Recovery requires an explicit valid workspaceRoot.
}

static CKOperationResult *CKMakeResult(NSString *opID, BOOL ok, NSString *status, NSString *msg, NSString *finalPath) {
    CKOperationResult *r = [[CKOperationResult alloc] init];
    r.opID = opID ?: @"";
    r.success = ok;
    r.status = status;
    r.message = msg;
    r.finalPath = finalPath;
    return r;
}

NSArray<CKOperationResult *> *CKExecuteApprovedBatch(NSArray<CKPlannedOperation *> *plan,
                                                     NSURL *workspaceRoot,
                                                     NSURL *journalURL,
                                                     BOOL (^isCancelled)(void)) {
    // Snapshot into immutable, defensively copied records so post-approval mutation cannot affect execution.
    NSMutableArray<CKImmutableApprovedOp *> *immutablePlan = [NSMutableArray arrayWithCapacity:plan.count];
    for (CKPlannedOperation *rawOp in plan) {
        [immutablePlan addObject:[[CKImmutableApprovedOp alloc] initWithPlannedOperation:rawOp]];
    }
    NSMutableArray<CKOperationResult *> *results = [NSMutableArray array];
    int lockFd = CKAcquireJournalLock(journalURL);
    if (lockFd < 0) {
        for (CKImmutableApprovedOp *op in immutablePlan) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: operation journal lock unavailable (concurrent operation).", nil)];
        }
        return results;
    }
    BOOL corrupted = NO;
    NSString *journalErr = nil;
    NSArray<NSDictionary *> *loadedJournal = CKLoadOperationJournalStrict(journalURL, &corrupted, &journalErr);
    if (!loadedJournal || corrupted) {
        CKReleaseJournalLock(lockFd);
        NSString *msg = [NSString stringWithFormat:@"Refused (fail-closed): %@", journalErr ?: @"operation journal corrupted."];
        for (CKImmutableApprovedOp *op in immutablePlan) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", msg, nil)];
        }
        return results;
    }
    if (CKHasUnresolvedInArray(loadedJournal)) {
        CKReleaseJournalLock(lockFd);
        for (CKImmutableApprovedOp *op in immutablePlan) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: unresolved interrupted transaction in journal; review/recover first.", nil)];
        }
        return results;
    }
    NSMutableArray<NSDictionary *> *journal = [loadedJournal mutableCopy];
    NSString *batchID = [NSUUID UUID].UUIDString;

    for (CKImmutableApprovedOp *op in immutablePlan) {
        if (isCancelled && isCancelled()) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Batch cancelled before execution.", nil)];
            continue;
        }
        if (!op.moveApproved && !op.renameApproved) {
            [results addObject:CKMakeResult(op.opID, YES, @"skipped", @"Move and Rename rejected by user; file untouched.", op.originalPath)];
            continue;
        }
        if ([op.category isEqual:@"Needs security review"]) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: security-review documents cannot be moved or renamed.", op.originalPath)];
            continue;
        }
        if ([op.category isEqual:@"Needs review"] && op.moveApproved) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: review-required documents cannot be moved without an approved destination category.", op.originalPath)];
            continue;
        }

        // Revalidate source path strictly inside workspace and unchanged.
        NSString *canonSrc = nil;
        if (!CKIsInsideWorkspace(op.originalPath, workspaceRoot, &canonSrc)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source is outside approved workspace, symlink, or invalid.", nil)];
            continue;
        }
        struct stat srcStat;
        if (lstat(canonSrc.fileSystemRepresentation, &srcStat) != 0 || !S_ISREG(srcStat.st_mode) || srcStat.st_nlink != 1) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source is missing, symlink, hardlink, or not a regular file.", nil)];
            continue;
        }
        if ((uint64_t)srcStat.st_size != op.sourceSize || (uint64_t)srcStat.st_ino != op.sourceInode) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source file changed after preview (size/inode mismatch).", nil)];
            continue;
        }
        NSString *currentHash = CKSHA256OfFile([NSURL fileURLWithPath:canonSrc]);
        if (!currentHash || ![currentHash isEqual:op.sourceSHA256]) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source file content changed after preview (checksum mismatch).", nil)];
            continue;
        }

        // Rename-only keeps the existing source directory; Move (with or without Rename) uses op.destinationDir.
        NSString *effectiveDestDir = op.moveApproved ? op.destinationDir : canonSrc.stringByDeletingLastPathComponent;
        // Open source and destination parent directories via held descriptors (O_DIRECTORY | O_NOFOLLOW).
        CKDestinationValidation *destCheck = CKValidateDestinationURL([NSURL fileURLWithPath:effectiveDestDir isDirectory:YES], workspaceRoot);
        if (!destCheck.valid || !destCheck.canonicalPath) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", [NSString stringWithFormat:@"Refused destination: %@", destCheck.reason], nil)];
            continue;
        }
        int srcDirFd = -1, dstDirFd = -1;
        if (!CKOpenParentDirNoFollow(canonSrc.stringByDeletingLastPathComponent, workspaceRoot, &srcDirFd) ||
            !CKOpenParentDirNoFollow(destCheck.canonicalPath, workspaceRoot, &dstDirFd)) {
            if (srcDirFd >= 0) close(srcDirFd);
            if (dstDirFd >= 0) close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: parent directory descriptor verification failed.", nil)];
            continue;
        }
        // Reject cross-volume moves.
        struct stat srcDirStat, dstDirStat;
        if (fstat(srcDirFd, &srcDirStat) != 0 || fstat(dstDirFd, &dstDirStat) != 0 ||
            srcDirStat.st_dev != dstDirStat.st_dev) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: cross-volume move is disallowed.", nil)];
            continue;
        }
        NSString *srcBase = canonSrc.lastPathComponent;
        // Anchor source verification to srcDirFd using openat(O_NOFOLLOW | O_NONBLOCK).
        int srcFd = openat(srcDirFd, srcBase.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        if (srcFd < 0) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source could not be opened safely via descriptor.", nil)];
            continue;
        }
        struct stat fdStat;
        if (fstat(srcFd, &fdStat) != 0 || !S_ISREG(fdStat.st_mode) || fdStat.st_nlink != 1 ||
            fdStat.st_dev != srcDirStat.st_dev ||
            (uint64_t)fdStat.st_ino != op.sourceInode ||
            (uint64_t)fdStat.st_size != op.sourceSize) {
            close(srcFd);
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source identity mismatch on anchored descriptor.", nil)];
            continue;
        }
        NSString *fdHash = CKSHA256OfFD(srcFd, 2 * 1024 * 1024);
        close(srcFd);
        if (!fdHash || ![fdHash isEqual:op.sourceSHA256]) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source checksum mismatch on anchored descriptor.", nil)];
            continue;
        }
        NSString *targetName = op.renameApproved ? op.suggestedFilename : op.originalFilename;
        if (!CKIsSafeFilenameOnly(targetName)) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: unsafe target filename.", nil)];
            continue;
        }
        NSString *dstPath = [destCheck.canonicalPath stringByAppendingPathComponent:targetName];
        if (CKPathHasSymlinkComponent(dstPath)) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: destination path contains a symlink.", nil)];
            continue;
        }
        struct stat dstStat;
        if (fstatat(dstDirFd, targetName.fileSystemRepresentation, &dstStat, AT_SYMLINK_NOFOLLOW) == 0) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: destination file already exists (no-overwrite).", nil)];
            continue;
        }

        // Record in_progress BEFORE executing atomic renameatx_np for crash recovery.
        NSMutableDictionary *jEntry = [@{
            @"batch_id": batchID,
            @"op_id": op.opID ?: [NSUUID UUID].UUIDString,
            @"original_path": canonSrc,
            @"destination_path": dstPath,
            @"inode": @((uint64_t)fdStat.st_ino),
            @"sha256": fdHash,
            @"status": @"in_progress",
            @"timestamp": @([NSDate date].timeIntervalSince1970),
        } mutableCopy];
        NSUInteger jIndex = journal.count;
        [journal addObject:jEntry];
        if (!CKSaveOperationJournal(journal, journalURL)) {
            close(srcDirFd);
            close(dstDirFd);
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: could not write operation journal before move.", nil)];
            [journal removeObjectAtIndex:jIndex];
            break;
        }

        // Revalidate source identity immediately before renameatx_np (reduces race window;
        // does not eliminate every theoretical TOCTOU race under concurrent privileged mutation).
        struct stat preRenStat;
        if (fstatat(srcDirFd, srcBase.fileSystemRepresentation, &preRenStat, AT_SYMLINK_NOFOLLOW) != 0 ||
            !S_ISREG(preRenStat.st_mode) || preRenStat.st_nlink != 1 ||
            preRenStat.st_ino != fdStat.st_ino || preRenStat.st_dev != fdStat.st_dev ||
            preRenStat.st_size != fdStat.st_size) {
            close(srcDirFd);
            close(dstDirFd);
            jEntry[@"status"] = @"failed";
            jEntry[@"recovery_note"] = @"Source replaced immediately before rename.";
            journal[jIndex] = jEntry;
            if (!CKSaveOperationJournal(journal, journalURL)) {
                [results addObject:CKMakeResult(op.opID, NO, @"failed",
                                                @"Refused: source identity changed immediately before rename; journal update failed; stopping batch.",
                                                nil)];
                break;
            }
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source identity changed immediately before rename.", nil)];
            continue;
        }
        // Descriptor-relative atomic no-overwrite move (macOS renameatx_np RENAME_EXCL).
        int renameRc = renameatx_np(srcDirFd, srcBase.fileSystemRepresentation,
                                    dstDirFd, targetName.fileSystemRepresentation,
                                    RENAME_EXCL);
        int renameErr = errno;
        struct stat postStat;
        BOOL postOK = (renameRc == 0 &&
                       fstatat(dstDirFd, targetName.fileSystemRepresentation, &postStat, AT_SYMLINK_NOFOLLOW) == 0 &&
                       postStat.st_ino == fdStat.st_ino && postStat.st_dev == fdStat.st_dev);
        int syncSrc = (renameRc == 0) ? fsync(srcDirFd) : 0;
        int syncDst = (renameRc == 0) ? fsync(dstDirFd) : 0;
        close(srcDirFd);
        close(dstDirFd);
        if (renameRc != 0) {
            int e = renameErr;
            jEntry[@"status"] = @"failed";
            jEntry[@"errno"] = @(e);
            journal[jIndex] = jEntry;
            BOOL savedFail = CKSaveOperationJournal(journal, journalURL);
            NSString *msg = (e == EEXIST)
                ? @"Refused: destination collision detected atomically (RENAME_EXCL)."
                : [NSString stringWithFormat:@"Move failed (errno=%d).", e];
            if (!savedFail) {
                [results addObject:CKMakeResult(op.opID, NO, @"failed", [msg stringByAppendingString:@" Journal update failed; stopping batch."], nil)];
                break;
            }
            [results addObject:CKMakeResult(op.opID, NO, @"failed", msg, nil)];
            continue;
        }
        if (!postOK) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed",
                                            @"Post-rename identity verification mismatch; journal left unresolved; stopping batch.",
                                            dstPath)];
            break;
        }
        if (syncSrc != 0 || syncDst != 0) {
            // Preserve in_progress unresolved state when directory durability cannot be confirmed.
            [results addObject:CKMakeResult(op.opID, NO, @"failed",
                                            @"Directory fsync failed after rename; journal left unresolved; stopping batch.",
                                            dstPath)];
            break;
        }

        jEntry[@"status"] = @"completed";
        journal[jIndex] = jEntry;
        if (!CKSaveOperationJournal(journal, journalURL)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed",
                                            @"Move succeeded on disk but journal write failed; stopping batch for safety.",
                                            dstPath)];
            break;
        }
        [results addObject:CKMakeResult(op.opID, YES, @"completed", @"Moved atomically (no overwrite).", dstPath)];
    }
    CKReleaseJournalLock(lockFd);
    return results;
}

static CKOperationResult *CKUndoEntryWithJournal(NSMutableArray<NSDictionary *> *journal,
                                                   NSUInteger entryIndex,
                                                   NSURL *workspaceRoot,
                                                   NSURL *journalURL,
                                                   BOOL *stopBatchOut) {
    if (stopBatchOut) *stopBatchOut = NO;
    NSMutableDictionary *entry = [journal[entryIndex] mutableCopy];
    NSString *opID = entry[@"op_id"] ?: @"";
    NSString *orig = entry[@"original_path"];
    NSString *dst = entry[@"destination_path"];
    NSString *expectedHash = entry[@"sha256"];
    uint64_t expectedInode = [entry[@"inode"] unsignedLongLongValue];

    NSString *canonDst = nil;
    if (!CKIsInsideWorkspace(dst, workspaceRoot, &canonDst)) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: destination outside workspace or symlink.", nil);
    }
    struct stat dstStat;
    if (lstat(canonDst.fileSystemRepresentation, &dstStat) != 0 || !S_ISREG(dstStat.st_mode)) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: moved file no longer exists or is not regular.", nil);
    }
    if ((uint64_t)dstStat.st_ino != expectedInode) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: destination file identity (inode) changed.", nil);
    }
    NSString *nowHash = CKSHA256OfFile([NSURL fileURLWithPath:canonDst]);
    if (!nowHash || ![nowHash isEqual:expectedHash]) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: destination file content changed since move.", nil);
    }
    NSString *dstBase = canonDst.lastPathComponent;
    NSString *origBase = orig.lastPathComponent;
    NSString *origParent = orig.stringByDeletingLastPathComponent;
    int dstDirFd = -1, origDirFd = -1;
    if (!CKOpenParentDirNoFollow(canonDst.stringByDeletingLastPathComponent, workspaceRoot, &dstDirFd) ||
        !CKOpenParentDirNoFollow(origParent, workspaceRoot, &origDirFd)) {
        if (dstDirFd >= 0) close(dstDirFd);
        if (origDirFd >= 0) close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: parent directory descriptor verification failed.", nil);
    }
    struct stat dstDirStat, origDirStat;
    if (fstat(dstDirFd, &dstDirStat) != 0 || fstat(origDirFd, &origDirStat) != 0 ||
        dstDirStat.st_dev != origDirStat.st_dev) {
        close(dstDirFd);
        close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: cross-volume undo is disallowed.", nil);
    }
    int dstFd = openat(dstDirFd, dstBase.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (dstFd < 0) {
        close(dstDirFd);
        close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: moved file could not be opened safely via descriptor.", nil);
    }
    struct stat fdStat;
    if (fstat(dstFd, &fdStat) != 0 || !S_ISREG(fdStat.st_mode) || fdStat.st_nlink != 1 ||
        fdStat.st_dev != dstDirStat.st_dev || (uint64_t)fdStat.st_ino != expectedInode) {
        close(dstFd);
        close(dstDirFd);
        close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: destination file identity or link count changed.", nil);
    }
    NSString *fdHash = CKSHA256OfFD(dstFd, 2 * 1024 * 1024);
    close(dstFd);
    if (!fdHash || ![fdHash isEqual:expectedHash]) {
        close(dstDirFd);
        close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: destination file content changed since move.", nil);
    }
    struct stat origStat;
    if (fstatat(origDirFd, origBase.fileSystemRepresentation, &origStat, AT_SYMLINK_NOFOLLOW) == 0) {
        close(dstDirFd);
        close(origDirFd);
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: original path collision (file already exists).", nil);
    }
    // Persist undo_in_progress BEFORE executing descriptor-relative atomic renameatx_np.
    entry[@"status"] = @"undo_in_progress";
    journal[entryIndex] = entry;
    if (!CKSaveOperationJournal(journal, journalURL)) {
        close(dstDirFd);
        close(origDirFd);
        entry[@"status"] = @"completed";
        journal[entryIndex] = entry;
        if (stopBatchOut) *stopBatchOut = YES;
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: could not persist undo_in_progress to journal.", nil);
    }
    // Revalidate source identity immediately before undo renameatx_np.
    struct stat preUndoStat;
    if (fstatat(dstDirFd, dstBase.fileSystemRepresentation, &preUndoStat, AT_SYMLINK_NOFOLLOW) != 0 ||
        !S_ISREG(preUndoStat.st_mode) || preUndoStat.st_nlink != 1 ||
        preUndoStat.st_ino != fdStat.st_ino || preUndoStat.st_dev != fdStat.st_dev ||
        preUndoStat.st_size != fdStat.st_size) {
        close(dstDirFd);
        close(origDirFd);
        entry[@"status"] = @"completed";
        journal[entryIndex] = entry;
        if (!CKSaveOperationJournal(journal, journalURL)) {
            if (stopBatchOut) *stopBatchOut = YES;
            return CKMakeResult(opID, NO, @"failed",
                                @"Undo refused: source identity changed immediately before rename; journal update failed; stopping batch.",
                                nil);
        }
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: source identity changed immediately before rename.", nil);
    }
    int rc = renameatx_np(dstDirFd, dstBase.fileSystemRepresentation,
                          origDirFd, origBase.fileSystemRepresentation,
                          RENAME_EXCL);
    int re = errno;
    struct stat postStat;
    BOOL postOK = (rc == 0 &&
                   fstatat(origDirFd, origBase.fileSystemRepresentation, &postStat, AT_SYMLINK_NOFOLLOW) == 0 &&
                   postStat.st_ino == fdStat.st_ino && postStat.st_dev == fdStat.st_dev);
    int syncDst = (rc == 0) ? fsync(dstDirFd) : 0;
    int syncOrig = (rc == 0) ? fsync(origDirFd) : 0;
    close(dstDirFd);
    close(origDirFd);
    if (rc != 0) {
        entry[@"status"] = @"completed";
        journal[entryIndex] = entry;
        if (!CKSaveOperationJournal(journal, journalURL) && stopBatchOut) {
            *stopBatchOut = YES;
        }
        return CKMakeResult(opID, NO, @"failed", [NSString stringWithFormat:@"Undo failed (errno=%d).", re], nil);
    }
    if (!postOK) {
        if (stopBatchOut) *stopBatchOut = YES;
        return CKMakeResult(opID, NO, @"failed", @"Post-undo identity verification mismatch; journal left unresolved.", orig);
    }
    if (syncDst != 0 || syncOrig != 0) {
        if (stopBatchOut) *stopBatchOut = YES;
        return CKMakeResult(opID, NO, @"failed", @"Directory fsync failed after undo; journal left unresolved.", orig);
    }
    entry[@"status"] = @"undone";
    journal[entryIndex] = entry;
    if (!CKSaveOperationJournal(journal, journalURL)) {
        if (stopBatchOut) *stopBatchOut = YES;
        return CKMakeResult(opID, NO, @"failed", @"Undo succeeded on disk but journal write failed; stopping batch.", orig);
    }
    return CKMakeResult(opID, YES, @"undone", @"Undone atomically; original path restored.", orig);
}

CKOperationResult *CKUndoLastOperation(NSURL *workspaceRoot, NSURL *journalURL) {
    int lockFd = CKAcquireJournalLock(journalURL);
    if (lockFd < 0) {
        return CKMakeResult(@"", NO, @"failed", @"Undo refused: operation journal lock unavailable.", nil);
    }
    BOOL corrupted = NO;
    NSString *journalErr = nil;
    NSArray<NSDictionary *> *loaded = CKLoadOperationJournalStrict(journalURL, &corrupted, &journalErr);
    if (!loaded || corrupted) {
        CKReleaseJournalLock(lockFd);
        return CKMakeResult(@"", NO, @"failed",
                            [NSString stringWithFormat:@"Undo refused (fail-closed): %@", journalErr ?: @"journal corrupted."],
                            nil);
    }
    if (CKHasUnresolvedInArray(loaded)) {
        CKReleaseJournalLock(lockFd);
        return CKMakeResult(@"", NO, @"failed", @"Undo refused: unresolved interrupted transaction in journal; review/recover first.", nil);
    }
    NSMutableArray<NSDictionary *> *journal = [loaded mutableCopy];
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            CKOperationResult *res = CKUndoEntryWithJournal(journal, (NSUInteger)i, workspaceRoot, journalURL, nil);
            CKReleaseJournalLock(lockFd);
            return res;
        }
    }
    CKReleaseJournalLock(lockFd);
    return CKMakeResult(@"", NO, @"failed", @"No completed operation available to undo.", nil);
}

NSArray<CKOperationResult *> *CKUndoLastBatch(NSURL *workspaceRoot, NSURL *journalURL) {
    int lockFd = CKAcquireJournalLock(journalURL);
    if (lockFd < 0) {
        return @[CKMakeResult(@"", NO, @"failed", @"Undo batch refused: operation journal lock unavailable.", nil)];
    }
    BOOL corrupted = NO;
    NSString *journalErr = nil;
    NSArray<NSDictionary *> *loaded = CKLoadOperationJournalStrict(journalURL, &corrupted, &journalErr);
    if (!loaded || corrupted) {
        CKReleaseJournalLock(lockFd);
        return @[CKMakeResult(@"", NO, @"failed",
                              [NSString stringWithFormat:@"Undo batch refused (fail-closed): %@", journalErr ?: @"journal corrupted."],
                              nil)];
    }
    if (CKHasUnresolvedInArray(loaded)) {
        CKReleaseJournalLock(lockFd);
        return @[CKMakeResult(@"", NO, @"failed", @"Undo batch refused: unresolved interrupted transaction in journal; review/recover first.", nil)];
    }
    NSMutableArray<NSDictionary *> *journal = [loaded mutableCopy];
    NSString *targetBatch = nil;
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            targetBatch = journal[(NSUInteger)i][@"batch_id"];
            break;
        }
    }
    if (!targetBatch) {
        CKReleaseJournalLock(lockFd);
        return @[];
    }
    NSMutableArray<CKOperationResult *> *results = [NSMutableArray array];
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"batch_id"] isEqual:targetBatch] &&
            [journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            BOOL stopBatch = NO;
            CKOperationResult *res = CKUndoEntryWithJournal(journal, (NSUInteger)i, workspaceRoot, journalURL, &stopBatch);
            [results addObject:res];
            if (stopBatch) break;
        }
    }
    CKReleaseJournalLock(lockFd);
    return results;
}
