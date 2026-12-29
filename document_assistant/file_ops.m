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

static BOOL CKSaveOperationJournal(NSArray<NSDictionary *> *entries, NSURL *journalURL) {
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:entries
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (!data) return NO;
    if (![data writeToURL:journalURL options:NSDataWritingAtomic error:nil]) return NO;
    chmod(journalURL.fileSystemRepresentation, 0600);
    return YES;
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
    NSArray<CKPlannedOperation *> *immutablePlan = [plan copy];
    NSMutableArray<CKOperationResult *> *results = [NSMutableArray array];
    int lockFd = CKAcquireJournalLock(journalURL);
    if (lockFd < 0) {
        for (CKPlannedOperation *op in immutablePlan) {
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
        for (CKPlannedOperation *op in immutablePlan) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", msg, nil)];
        }
        return results;
    }
    if (CKHasUnresolvedInArray(loadedJournal)) {
        CKReleaseJournalLock(lockFd);
        for (CKPlannedOperation *op in immutablePlan) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: unresolved interrupted transaction in journal; review/recover first.", nil)];
        }
        return results;
    }
    NSMutableArray<NSDictionary *> *journal = [loadedJournal mutableCopy];
    NSString *batchID = [NSUUID UUID].UUIDString;

    for (CKPlannedOperation *op in immutablePlan) {
        if (isCancelled && isCancelled()) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Batch cancelled before execution.", nil)];
            continue;
        }
        if (!op.moveApproved) {
            [results addObject:CKMakeResult(op.opID, YES, @"skipped", @"Move rejected by user; file untouched.", op.originalPath)];
            continue;
        }
        if ([op.category isEqual:@"Needs review"] || [op.category isEqual:@"Needs security review"]) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: review-required documents cannot be moved automatically.", op.originalPath)];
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

        // Validate destination directory via descriptor (O_DIRECTORY | O_NOFOLLOW).
        CKDestinationValidation *destCheck = CKValidateDestinationURL([NSURL fileURLWithPath:op.destinationDir isDirectory:YES], workspaceRoot);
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
        close(srcDirFd);
        close(dstDirFd);
        NSString *targetName = op.renameApproved ? op.suggestedFilename : op.originalFilename;
        if (!CKIsSafeFilenameOnly(targetName)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: unsafe target filename.", nil)];
            continue;
        }
        NSString *dstPath = [destCheck.canonicalPath stringByAppendingPathComponent:targetName];
        if (CKPathHasSymlinkComponent(dstPath)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: destination path contains a symlink.", nil)];
            continue;
        }
        struct stat dstStat;
        if (lstat(dstPath.fileSystemRepresentation, &dstStat) == 0) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: destination file already exists (no-overwrite).", nil)];
            continue;
        }

        // Record in_progress BEFORE executing atomic move for crash recovery.
        NSMutableDictionary *jEntry = [@{
            @"batch_id": batchID,
            @"op_id": op.opID ?: [NSUUID UUID].UUIDString,
            @"original_path": canonSrc,
            @"destination_path": dstPath,
            @"inode": @((uint64_t)srcStat.st_ino),
            @"sha256": currentHash,
            @"status": @"in_progress",
            @"timestamp": @([NSDate date].timeIntervalSince1970),
        } mutableCopy];
        NSUInteger jIndex = journal.count;
        [journal addObject:jEntry];
        if (!CKSaveOperationJournal(journal, journalURL)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: could not write operation journal before move.", nil)];
            [journal removeObjectAtIndex:jIndex];
            continue;
        }

        // Atomic no-overwrite move (macOS RENAME_EXCL).
        if (renamex_np(canonSrc.fileSystemRepresentation, dstPath.fileSystemRepresentation, RENAME_EXCL) != 0) {
            int e = errno;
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
    NSString *origParent = orig.stringByDeletingLastPathComponent;
    CKDestinationValidation *parentCheck = CKValidateDestinationURL([NSURL fileURLWithPath:origParent isDirectory:YES], workspaceRoot);
    if (!parentCheck.valid || CKPathHasSymlinkComponent(orig)) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: original parent directory invalid or outside workspace.", nil);
    }
    struct stat origStat;
    if (lstat(orig.fileSystemRepresentation, &origStat) == 0) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: original path collision (file already exists).", nil);
    }
    // Persist undo_in_progress BEFORE executing the atomic rename.
    entry[@"status"] = @"undo_in_progress";
    journal[entryIndex] = entry;
    if (!CKSaveOperationJournal(journal, journalURL)) {
        entry[@"status"] = @"completed";
        journal[entryIndex] = entry;
        if (stopBatchOut) *stopBatchOut = YES;
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: could not persist undo_in_progress to journal.", nil);
    }
    if (renamex_np(canonDst.fileSystemRepresentation, orig.fileSystemRepresentation, RENAME_EXCL) != 0) {
        int e = errno;
        entry[@"status"] = @"completed";
        journal[entryIndex] = entry;
        if (!CKSaveOperationJournal(journal, journalURL) && stopBatchOut) {
            *stopBatchOut = YES;
        }
        return CKMakeResult(opID, NO, @"failed", [NSString stringWithFormat:@"Undo failed (errno=%d).", e], nil);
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
