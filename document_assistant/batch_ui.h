#ifndef CURSORKITTY_BATCH_UI_H
#define CURSORKITTY_BATCH_UI_H

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import "file_ops.h"
#import "user_rules.h"

NS_ASSUME_NONNULL_BEGIN

@interface CKBatchRow : NSObject
@property(nonatomic, copy) NSString *opID;
@property(nonatomic, copy) NSString *originalPath;
@property(nonatomic, copy) NSString *originalFilename;
@property(nonatomic, copy) NSString *sourceExtension;
@property(nonatomic, copy) NSString *category;
@property(nonatomic, copy) NSString *destinationFolderName;
@property(nonatomic, copy) NSString *suggestedFilename;
@property(nonatomic) BOOL renameSuggested;
@property(nonatomic) BOOL moveApproved;
@property(nonatomic) BOOL renameApproved;
@property(nonatomic) BOOL reviewBlocked;
@property(nonatomic) BOOL securityBlocked;
@property(nonatomic) BOOL conflict;
@property(nonatomic) BOOL llmUsed;
@property(nonatomic, copy) NSString *statusText;
@property(nonatomic, copy) NSString *explanation;
@property(nonatomic, copy) NSString *sourceSHA256;
@property(nonatomic) uint64_t sourceSize;
@property(nonatomic) uint64_t sourceInode;
@end

typedef BOOL (^CKBatchSecurityPreflightBlock)(NSString * _Nullable * _Nullable reasonOut);
typedef NSString * _Nullable (^CKBatchLLMInferBlock)(NSString *prompt,
                                                     NSInteger maxThreads,
                                                     int64_t maxContext,
                                                     uint64_t maxRamBytes,
                                                     NSString * _Nullable * _Nullable profileUsedOut,
                                                     NSString * _Nullable * _Nullable errorOut,
                                                     BOOL * _Nullable securityViolationOut);

@interface CKBatchOrganizerController : NSObject <NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate>
@property(nonatomic, strong, readonly) NSWindow *window;
@property(nonatomic, strong, readonly) NSMutableArray<CKBatchRow *> *rows;
@property(nonatomic, strong, readonly) NSTableView *tableView;
@property(nonatomic, strong, readonly) NSTextField *statusLabel;
@property(nonatomic, strong, readonly) NSProgressIndicator *progress;
@property(nonatomic, strong, readonly) NSPopUpButton *modePopup;
@property(nonatomic, strong, readonly) NSPopUpButton *threadsPopup;
@property(nonatomic, strong, readonly) NSPopUpButton *ramPopup;
@property(nonatomic, strong, readonly) NSPopUpButton *contextPopup;
@property(nonatomic, strong, nullable) NSURL *workspaceRoot;
@property(nonatomic, strong) NSURL *journalURL;
@property(nonatomic, strong) NSURL *appSupportDir;
@property(nonatomic, strong) NSURL *bundledTestDir;
@property(nonatomic, strong, nullable) NSURL *bundledAdversarialDir;
@property(nonatomic, copy, nullable) CKBatchSecurityPreflightBlock securityPreflight;
@property(nonatomic, copy, nullable) CKBatchLLMInferBlock llmInfer;
@property(nonatomic, copy, nullable) void (^onCancelInference)(void);
@property(nonatomic, copy, nullable) void (^onInferenceStarted)(void);
@property(nonatomic, copy, nullable) BOOL (^manifestVerifier)(NSString *filename, NSString *sha256);
@property(nonatomic, strong, nullable) NSArray<NSURL *> *selectedFiles;
@property(nonatomic, strong, nullable) NSURL *rulesURL;
@property(nonatomic, copy) NSArray<CKUserRule *> *userRules;
@property(nonatomic) BOOL promptToRememberCorrections;

- (instancetype)initWithAppSupportDir:(NSURL *)appSupportDir
                       bundledTestDir:(NSURL *)bundledTestDir
                bundledAdversarialDir:(NSURL * _Nullable)bundledAdversarialDir
                           journalURL:(NSURL *)journalURL;
- (void)showWindow;
- (BOOL)resetWorkspace:(NSString * _Nullable * _Nullable)errorOut;
- (void)analyzeSynchronouslyWithFiles:(NSArray<NSURL *> * _Nullable)files
                                 mode:(NSInteger)mode;
- (void)recomputeConflicts;
- (NSArray<CKOperationResult *> *)applyApprovedBatchWithoutAlert;
- (CKOperationResult *)undoLastOperation;
- (NSArray<CKOperationResult *> *)undoLastBatch;
- (NSString *)formattedHistory;
- (void)cancelCurrentWork;
- (void)resetCancelFlag;
@end

NS_ASSUME_NONNULL_END

#endif
