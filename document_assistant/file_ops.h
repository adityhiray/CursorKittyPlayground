#ifndef CURSORKITTY_FILE_OPS_H
#define CURSORKITTY_FILE_OPS_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CKPlannedOperation : NSObject
@property(nonatomic, copy) NSString *opID;
@property(nonatomic, copy) NSString *originalPath;
@property(nonatomic, copy) NSString *originalFilename;
@property(nonatomic, copy) NSString *category;
@property(nonatomic, copy) NSString *destinationDir;
@property(nonatomic, copy) NSString *suggestedFilename;
@property(nonatomic) BOOL moveApproved;
@property(nonatomic) BOOL renameApproved;
@property(nonatomic, copy) NSString *sourceSHA256;
@property(nonatomic) uint64_t sourceSize;
@property(nonatomic) uint64_t sourceInode;
@end

@interface CKOperationResult : NSObject
@property(nonatomic, copy) NSString *opID;
@property(nonatomic) BOOL success;
@property(nonatomic, copy) NSString *status; // completed, skipped, failed, undone
@property(nonatomic, copy) NSString *message;
@property(nonatomic, copy, nullable) NSString *finalPath;
@end

// Immutable, defensively copied snapshot of an approved operation record.
// Post-approval mutations to the original CKPlannedOperation cannot affect execution.
@interface CKImmutableApprovedOp : NSObject
@property(nonatomic, copy, readonly) NSString *opID;
@property(nonatomic, copy, readonly) NSString *originalPath;
@property(nonatomic, copy, readonly) NSString *originalFilename;
@property(nonatomic, copy, readonly) NSString *category;
@property(nonatomic, copy, readonly) NSString *destinationDir;
@property(nonatomic, copy, readonly) NSString *suggestedFilename;
@property(nonatomic, readonly) BOOL moveApproved;
@property(nonatomic, readonly) BOOL renameApproved;
@property(nonatomic, copy, readonly) NSString *sourceSHA256;
@property(nonatomic, readonly) uint64_t sourceSize;
@property(nonatomic, readonly) uint64_t sourceInode;
- (instancetype)initWithPlannedOperation:(CKPlannedOperation *)op;
@end

BOOL CKIsConfidentlyLocalPath(NSString *path);

NSString * _Nullable CKSHA256OfFile(NSURL *fileURL);
NSString * _Nullable CKSHA256OfData(NSData *data);
NSURL * _Nullable CKResetDisposableSyntheticWorkspace(NSURL *appSupportDir, NSURL *bundledTestDir, NSString * _Nullable * _Nullable errorOut);

// Executes ONLY explicitly approved operations strictly inside workspaceRoot.
// Uses atomic no-overwrite renamex_np(..., RENAME_EXCL). Never replaces existing files.
NSArray<CKOperationResult *> *CKExecuteApprovedBatch(NSArray<CKPlannedOperation *> *plan,
                                                     NSURL *workspaceRoot,
                                                     NSURL *journalURL,
                                                     BOOL (^ _Nullable isCancelled)(void));

NSArray<NSDictionary *> *CKLoadOperationJournal(NSURL *journalURL);
NSArray<NSDictionary *> * _Nullable CKLoadOperationJournalStrict(NSURL *journalURL,
                                                                 BOOL * _Nullable corruptedOut,
                                                                 NSString * _Nullable * _Nullable errorOut);
NSUInteger CKRecoverInterruptedJournal(NSURL *journalURL);
NSUInteger CKRecoverInterruptedJournalInWorkspace(NSURL *journalURL, NSURL *workspaceRoot);
BOOL CKJournalHasUnresolvedTransactions(NSURL *journalURL);
CKOperationResult *CKUndoLastOperation(NSURL *workspaceRoot, NSURL *journalURL);
NSArray<CKOperationResult *> *CKUndoLastBatch(NSURL *workspaceRoot, NSURL *journalURL);

NS_ASSUME_NONNULL_END

#endif
