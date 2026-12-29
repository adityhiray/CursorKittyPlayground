#import "folder_mapping.h"
#import <errno.h>
#import <stdlib.h>
#import <sys/stat.h>
#import <unistd.h>

@implementation CKDestinationValidation
@end

NSArray<NSString *> *CKAllCategories(void) {
    return @[@"Academic", @"Finance", @"Personal", @"Travel", @"Career", @"Work", @"Other", @"Needs review"];
}

BOOL CKIsCloudBackedPath(NSString *path) {
    NSString *lower = (path ?: @"").lowercaseString;
    NSArray<NSString *> *markers = @[
        @"/library/mobile documents",
        @"/library/cloudstorage",
        @"/icloud drive",
        @"/dropbox",
        @"/onedrive",
        @"/google drive",
        @"/box sync",
        @"/box/",
    ];
    for (NSString *m in markers) {
        if ([lower containsString:m]) return YES;
    }
    return NO;
}

BOOL CKPathHasSymlinkComponent(NSString *path) {
    if (path.length == 0) return NO;
    NSString *cur = [path hasPrefix:@"/"] ? @"/" : @"";
    NSArray<NSString *> *parts = [path pathComponents];
    for (NSString *part in parts) {
        if ([part isEqual:@"/"] || part.length == 0) continue;
        cur = [cur stringByAppendingPathComponent:part];
        struct stat st;
        if (lstat(cur.fileSystemRepresentation, &st) == 0) {
            if (S_ISLNK(st.st_mode)) return YES;
        }
    }
    return NO;
}

static CKDestinationValidation *CKFail(CKDestinationStatus status, NSString *reason) {
    CKDestinationValidation *v = [[CKDestinationValidation alloc] init];
    v.valid = NO;
    v.status = status;
    v.reason = reason;
    return v;
}

CKDestinationValidation *CKValidateDestinationURL(NSURL *url, NSURL * _Nullable approvedRoot) {
    if (approvedRoot == nil) {
        return CKFail(CKDestinationStatusOutsideRoot, @"An approved synthetic workspace root is required.");
    }
    if (!url || !url.isFileURL) {
        return CKFail(CKDestinationStatusMissing, @"Destination is not a valid local file URL.");
    }
    NSString *rawPath = url.path;
    if (rawPath.length == 0) {
        return CKFail(CKDestinationStatusMissing, @"Destination path is empty.");
    }
    for (NSString *comp in rawPath.pathComponents) {
        if ([comp isEqual:@".."]) {
            return CKFail(CKDestinationStatusTraversal, @"Path traversal ('..') is not allowed.");
        }
    }
    if (CKIsCloudBackedPath(rawPath)) {
        return CKFail(CKDestinationStatusCloudBacked, @"Cloud-backed destinations are disabled.");
    }
    if (CKPathHasSymlinkComponent(rawPath)) {
        return CKFail(CKDestinationStatusSymlink, @"Symlinks are not allowed in destination paths.");
    }
    struct stat st;
    if (lstat(rawPath.fileSystemRepresentation, &st) != 0) {
        if (errno == EACCES || errno == EPERM) {
            return CKFail(CKDestinationStatusNoPermission, @"Destination directory is inaccessible (permission denied).");
        }
        return CKFail(CKDestinationStatusMissing, @"Destination directory does not exist.");
    }
    if (S_ISLNK(st.st_mode)) {
        return CKFail(CKDestinationStatusSymlink, @"Destination cannot be a symbolic link.");
    }
    if (!S_ISDIR(st.st_mode)) {
        return CKFail(CKDestinationStatusNotDirectory, @"Destination is not a directory.");
    }
    char realBuf[PATH_MAX];
    if (!realpath(rawPath.fileSystemRepresentation, realBuf)) {
        return CKFail(CKDestinationStatusMissing, @"Could not resolve canonical destination path.");
    }
    NSString *canonical = [NSString stringWithUTF8String:realBuf];
    if (CKIsCloudBackedPath(canonical)) {
        return CKFail(CKDestinationStatusCloudBacked, @"Resolved destination is cloud-backed.");
    }
    if (access(canonical.fileSystemRepresentation, R_OK | X_OK) != 0) {
        return CKFail(CKDestinationStatusNoPermission, @"Destination directory lacks read/traverse permissions.");
    }
    char rootBuf[PATH_MAX];
    if (!realpath(approvedRoot.path.fileSystemRepresentation, rootBuf)) {
        return CKFail(CKDestinationStatusOutsideRoot, @"Approved synthetic root directory is unavailable.");
    }
    NSString *canonRoot = [NSString stringWithUTF8String:rootBuf];
    NSString *prefix = [canonRoot hasSuffix:@"/"] ? canonRoot : [canonRoot stringByAppendingString:@"/"];
    if (![canonical isEqual:canonRoot] && ![canonical hasPrefix:prefix]) {
        return CKFail(CKDestinationStatusOutsideRoot, @"Destination is outside the approved synthetic workspace root.");
    }

    CKDestinationValidation *ok = [[CKDestinationValidation alloc] init];
    ok.valid = YES;
    ok.status = CKDestinationStatusOK;
    ok.reason = @"OK";
    ok.canonicalPath = canonical;
    return ok;
}

NSData *CKCreateReadOnlySecurityBookmark(NSURL *url, NSString **errorOut) {
    NSError *err = nil;
    NSData *data = [url bookmarkDataWithOptions:(NSURLBookmarkCreationWithSecurityScope |
                                                 NSURLBookmarkCreationSecurityScopeAllowOnlyReadAccess)
                 includingResourceValuesForKeys:nil
                                  relativeToURL:nil
                                          error:&err];
    if (!data && errorOut) {
        *errorOut = err.localizedDescription ?: @"Could not create security-scoped bookmark.";
    }
    return data;
}

CKDestinationValidation *CKResolveSecurityBookmark(NSData *bookmarkData,
                                                   NSURL * _Nullable approvedRoot,
                                                   NSURL * _Nullable * _Nullable resolvedURLOut) {
    if (![bookmarkData isKindOfClass:NSData.class] || bookmarkData.length == 0) {
        return CKFail(CKDestinationStatusStaleBookmark, @"Bookmark data is empty or invalid.");
    }
    BOOL isStale = NO;
    NSError *err = nil;
    NSURL *url = [NSURL URLByResolvingBookmarkData:bookmarkData
                                           options:NSURLBookmarkResolutionWithSecurityScope
                                     relativeToURL:nil
                               bookmarkDataIsStale:&isStale
                                             error:&err];
    if (!url || err != nil) {
        return CKFail(CKDestinationStatusStaleBookmark, err.localizedDescription ?: @"Bookmark could not be resolved.");
    }
    if (isStale) {
        return CKFail(CKDestinationStatusStaleBookmark, @"Directory bookmark is stale; please re-select the folder.");
    }
    BOOL accessing = [url startAccessingSecurityScopedResource];
    CKDestinationValidation *check = CKValidateDestinationURL(url, approvedRoot);
    if (accessing) {
        [url stopAccessingSecurityScopedResource];
    }
    if (check.valid && resolvedURLOut) {
        *resolvedURLOut = url;
    }
    return check;
}

NSDictionary<NSString *, NSData *> *CKLoadFolderBookmarks(NSURL *storeURL) {
    NSData *data = [NSData dataWithContentsOfURL:storeURL];
    if (!data) return @{};
    id obj = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:nil error:nil];
    if (![obj isKindOfClass:NSDictionary.class]) return @{};
    NSSet *allowed = [NSSet setWithArray:CKAllCategories()];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    for (id k in (NSDictionary *)obj) {
        id v = ((NSDictionary *)obj)[k];
        if ([allowed containsObject:k] && [v isKindOfClass:NSData.class] && [(NSData *)v length] > 0) {
            out[k] = v;
        }
    }
    return out;
}

BOOL CKSaveFolderBookmarks(NSDictionary<NSString *, NSData *> *bookmarks, NSURL *storeURL) {
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:bookmarks
                                                              format:NSPropertyListXMLFormat_v1_0
                                                             options:0
                                                               error:nil];
    if (!data) return NO;
    if (![data writeToURL:storeURL options:NSDataWritingAtomic error:nil]) return NO;
    chmod(storeURL.fileSystemRepresentation, 0600);
    return YES;
}

NSUInteger CKMarkDestinationConflicts(NSMutableArray<NSMutableDictionary *> *entries,
                                      NSDictionary<NSString *, NSSet<NSString *> *> * _Nullable existingFilesByDest) {
    NSMutableDictionary<NSString *, NSMutableArray<NSMutableDictionary *> *> *buckets = [NSMutableDictionary dictionary];
    NSUInteger conflictCount = 0;
    for (NSMutableDictionary *entry in entries) {
        entry[@"conflict"] = @NO;
        NSString *cat = entry[@"category"] ?: @"";
        if ([cat isEqual:@"Needs review"] || [cat isEqual:@"Needs security review"]) continue;
        NSString *dest = entry[@"proposed_destination"] ?: @"";
        NSString *fname = entry[@"suggested_filename"] ?: @"";
        if (dest.length == 0 || fname.length == 0) continue;

        NSString *fnameLow = fname.lowercaseString;
        NSSet<NSString *> *existing = existingFilesByDest[dest];
        if (existing != nil && [existing containsObject:fnameLow]) {
            entry[@"conflict"] = @YES;
            entry[@"conflict_detail"] = @"A file with this name already exists in the destination directory.";
            conflictCount++;
        }

        NSString *key = [NSString stringWithFormat:@"%@\n%@", dest.lowercaseString, fnameLow];
        NSMutableArray *list = buckets[key];
        if (!list) {
            list = [NSMutableArray array];
            buckets[key] = list;
        }
        [list addObject:entry];
    }
    for (NSString *key in buckets) {
        NSArray<NSMutableDictionary *> *list = buckets[key];
        if (list.count > 1) {
            for (NSMutableDictionary *entry in list) {
                if (![entry[@"conflict"] boolValue]) conflictCount++;
                entry[@"conflict"] = @YES;
                entry[@"conflict_detail"] = [NSString stringWithFormat:@"Destination filename collision (%lu files share target).", (unsigned long)list.count];
            }
        }
    }
    return conflictCount;
}
