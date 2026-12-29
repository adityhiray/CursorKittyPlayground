#import "file_ops.h"
#import "folder_mapping.h"
#import <CommonCrypto/CommonDigest.h>
#import <errno.h>
#import <fcntl.h>
#import <stdio.h>
#import <stdlib.h>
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

NSArray<NSDictionary *> *CKLoadOperationJournal(NSURL *journalURL) {
    NSData *data = [NSData dataWithContentsOfURL:journalURL];
    if (!data) return @[];
    id obj = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:nil error:nil];
    if (![obj isKindOfClass:NSArray.class]) return @[];
    return (NSArray<NSDictionary *> *)obj;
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

NSUInteger CKRecoverInterruptedJournal(NSURL *journalURL) {
    NSMutableArray<NSDictionary *> *entries = [CKLoadOperationJournal(journalURL) mutableCopy];
    NSUInteger recovered = 0;
    for (NSUInteger i = 0; i < entries.count; i++) {
        NSMutableDictionary *e = [entries[i] mutableCopy];
        if ([e[@"status"] isEqual:@"in_progress"]) {
            NSString *orig = e[@"original_path"];
            NSString *dst = e[@"destination_path"];
            BOOL origExists = orig && [[NSFileManager defaultManager] fileExistsAtPath:orig];
            BOOL dstExists = dst && [[NSFileManager defaultManager] fileExistsAtPath:dst];
            if (dstExists && !origExists) {
                e[@"status"] = @"completed";
            } else if (origExists && !dstExists) {
                e[@"status"] = @"failed";
                e[@"recovery_note"] = @"Interrupted before move completed; original preserved.";
            } else {
                e[@"status"] = @"failed";
                e[@"recovery_note"] = @"Ambiguous crash state; manual review required.";
            }
            entries[i] = e;
            recovered++;
        }
    }
    if (recovered > 0) {
        (void)CKSaveOperationJournal(entries, journalURL);
    }
    return recovered;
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
    NSMutableArray<CKOperationResult *> *results = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *journal = [CKLoadOperationJournal(journalURL) mutableCopy];
    NSString *batchID = [NSUUID UUID].UUIDString;

    for (CKPlannedOperation *op in plan) {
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
        if (lstat(canonSrc.fileSystemRepresentation, &srcStat) != 0 || !S_ISREG(srcStat.st_mode)) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", @"Refused: source is missing, symlink, or not a regular file.", nil)];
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

        // Validate destination directory and target filename strictly inside workspace.
        CKDestinationValidation *destCheck = CKValidateDestinationURL([NSURL fileURLWithPath:op.destinationDir isDirectory:YES], workspaceRoot);
        if (!destCheck.valid || !destCheck.canonicalPath) {
            [results addObject:CKMakeResult(op.opID, NO, @"failed", [NSString stringWithFormat:@"Refused destination: %@", destCheck.reason], nil)];
            continue;
        }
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
            (void)CKSaveOperationJournal(journal, journalURL);
            NSString *msg = (e == EEXIST)
                ? @"Refused: destination collision detected atomically (RENAME_EXCL)."
                : [NSString stringWithFormat:@"Move failed (errno=%d).", e];
            [results addObject:CKMakeResult(op.opID, NO, @"failed", msg, nil)];
            continue;
        }

        jEntry[@"status"] = @"completed";
        journal[jIndex] = jEntry;
        (void)CKSaveOperationJournal(journal, journalURL);
        [results addObject:CKMakeResult(op.opID, YES, @"completed", @"Moved atomically (no overwrite).", dstPath)];
    }
    return results;
}

static CKOperationResult *CKUndoEntry(NSMutableDictionary *entry, NSURL *workspaceRoot) {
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
    if (!parentCheck.valid) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: original parent directory invalid or outside workspace.", nil);
    }
    struct stat origStat;
    if (lstat(orig.fileSystemRepresentation, &origStat) == 0) {
        return CKMakeResult(opID, NO, @"failed", @"Undo refused: original path collision (file already exists).", nil);
    }
    if (renamex_np(canonDst.fileSystemRepresentation, orig.fileSystemRepresentation, RENAME_EXCL) != 0) {
        return CKMakeResult(opID, NO, @"failed", [NSString stringWithFormat:@"Undo failed (errno=%d).", errno], nil);
    }
    entry[@"status"] = @"undone";
    return CKMakeResult(opID, YES, @"undone", @"Undone atomically; original path restored.", orig);
}

CKOperationResult *CKUndoLastOperation(NSURL *workspaceRoot, NSURL *journalURL) {
    NSMutableArray<NSDictionary *> *journal = [CKLoadOperationJournal(journalURL) mutableCopy];
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            NSMutableDictionary *entry = [journal[(NSUInteger)i] mutableCopy];
            CKOperationResult *res = CKUndoEntry(entry, workspaceRoot);
            if (res.success) {
                journal[(NSUInteger)i] = entry;
                (void)CKSaveOperationJournal(journal, journalURL);
            }
            return res;
        }
    }
    return CKMakeResult(@"", NO, @"failed", @"No completed operation available to undo.", nil);
}

NSArray<CKOperationResult *> *CKUndoLastBatch(NSURL *workspaceRoot, NSURL *journalURL) {
    NSMutableArray<NSDictionary *> *journal = [CKLoadOperationJournal(journalURL) mutableCopy];
    NSString *targetBatch = nil;
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            targetBatch = journal[(NSUInteger)i][@"batch_id"];
            break;
        }
    }
    if (!targetBatch) return @[];
    NSMutableArray<CKOperationResult *> *results = [NSMutableArray array];
    for (NSInteger i = (NSInteger)journal.count - 1; i >= 0; i--) {
        if ([journal[(NSUInteger)i][@"batch_id"] isEqual:targetBatch] &&
            [journal[(NSUInteger)i][@"status"] isEqual:@"completed"]) {
            NSMutableDictionary *entry = [journal[(NSUInteger)i] mutableCopy];
            CKOperationResult *res = CKUndoEntry(entry, workspaceRoot);
            if (res.success) {
                journal[(NSUInteger)i] = entry;
            }
            [results addObject:res];
        }
    }
    (void)CKSaveOperationJournal(journal, journalURL);
    return results;
}
