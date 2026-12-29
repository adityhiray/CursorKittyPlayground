#ifndef CURSORKITTY_FOLDER_MAPPING_H
#define CURSORKITTY_FOLDER_MAPPING_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CKDestinationStatus) {
    CKDestinationStatusOK = 0,
    CKDestinationStatusNeedsReview,
    CKDestinationStatusMissing,
    CKDestinationStatusSymlink,
    CKDestinationStatusTraversal,
    CKDestinationStatusOutsideRoot,
    CKDestinationStatusCloudBacked,
    CKDestinationStatusNoPermission,
    CKDestinationStatusStaleBookmark,
    CKDestinationStatusNotDirectory,
};

@interface CKDestinationValidation : NSObject
@property(nonatomic) BOOL valid;
@property(nonatomic) CKDestinationStatus status;
@property(nonatomic, copy) NSString *reason;
@property(nonatomic, copy, nullable) NSString *canonicalPath;
@end

NSArray<NSString *> *CKAllCategories(void);
BOOL CKIsCloudBackedPath(NSString *path);
BOOL CKPathHasSymlinkComponent(NSString *path);

// Requires a non-nil approvedRoot. Returns OutsideRoot if approvedRoot is nil.
CKDestinationValidation *CKValidateDestinationURL(NSURL *url, NSURL * _Nullable approvedRoot);

NSData * _Nullable CKCreateReadOnlySecurityBookmark(NSURL *url, NSString * _Nullable * _Nullable errorOut);
CKDestinationValidation *CKResolveSecurityBookmark(NSData *bookmarkData,
                                                   NSURL * _Nullable approvedRoot,
                                                   NSURL * _Nullable * _Nullable resolvedURLOut);

NSDictionary<NSString *, NSData *> *CKLoadFolderBookmarks(NSURL *storeURL);
BOOL CKSaveFolderBookmarks(NSDictionary<NSString *, NSData *> *bookmarks, NSURL *storeURL);

// Checks both within-batch case-insensitive collisions and existing files on disk
// inside each entry's resolved destination directory (via existingFilesByDest map
// of destination path -> NSSet of lowercase existing filenames).
NSUInteger CKMarkDestinationConflicts(NSMutableArray<NSMutableDictionary *> *entries,
                                      NSDictionary<NSString *, NSSet<NSString *> *> * _Nullable existingFilesByDest);

NS_ASSUME_NONNULL_END

#endif
