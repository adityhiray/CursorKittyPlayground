#ifndef CURSORKITTY_PREVIEW_UI_H
#define CURSORKITTY_PREVIEW_UI_H

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import "batch_ui.h"
#import "user_rules.h"

NS_ASSUME_NONNULL_BEGIN

// In-memory-only read-only preview row. Never persists document contents or results.
@interface CKPreviewRow : NSObject
@property(nonatomic, copy) NSString *originalFilename;
@property(nonatomic, copy) NSString *category;
@property(nonatomic, copy) NSString *suggestedFilename;
@property(nonatomic, copy) NSString *proposedFolder;
@property(nonatomic) BOOL llmUsed;
@property(nonatomic) BOOL securityBlocked;
@property(nonatomic, copy) NSString *reason;
@end

// Separate, explicitly opt-in, strictly READ-ONLY Preview Documents pilot window.
// Supports individually selected local TXT and CSV files only (no directories).
// Exposes NO Apply, Move, Rename, Delete, or Undo controls.
@interface CKReadOnlyPreviewController : NSObject <NSTableViewDataSource, NSTableViewDelegate, NSWindowDelegate>
@property(nonatomic, strong, readonly) NSWindow *window;
@property(nonatomic, strong, readonly) NSMutableArray<CKPreviewRow *> *rows;
@property(nonatomic, strong, readonly) NSTableView *tableView;
@property(nonatomic, strong, readonly) NSTextField *statusLabel;
@property(nonatomic, strong, readonly) NSButton *optInCheckbox;
@property(nonatomic, strong, readonly) NSButton *selectFilesButton;
@property(nonatomic, strong, readonly) NSButton *cancelButton;
@property(nonatomic, strong, readonly) NSButton *clearButton;
@property(nonatomic, strong, readonly) NSPopUpButton *modePopup;
@property(nonatomic, strong, readonly) NSPopUpButton *threadsPopup;
@property(nonatomic, strong, readonly) NSPopUpButton *ramPopup;
@property(nonatomic, strong, readonly) NSPopUpButton *contextPopup;
@property(nonatomic, strong, nullable) NSURL *rulesURL;
@property(nonatomic, copy) NSArray<CKUserRule *> *userRules;
@property(nonatomic, copy, nullable) CKBatchSecurityPreflightBlock securityPreflight;
@property(nonatomic, copy, nullable) CKBatchLLMInferBlock llmInfer;
@property(nonatomic, copy, nullable) void (^onCancelInference)(void);

- (void)showWindow;
- (void)previewURLsSynchronously:(NSArray<NSURL *> *)urls mode:(NSInteger)mode;
- (void)cancelCurrentWork;
- (void)clearPreview;
@end

NS_ASSUME_NONNULL_END

#endif
