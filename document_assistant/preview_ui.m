#import "preview_ui.h"
#import "adversarial_guard.h"
#import "doc_extractor.h"
#import "folder_mapping.h"
#import "hybrid_classifier.h"
#import "xpc_protocol.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

@implementation CKPreviewRow
@end

@interface CKReadOnlyPreviewController ()
@property(nonatomic, strong, readwrite) NSWindow *window;
@property(nonatomic, strong, readwrite) NSMutableArray<CKPreviewRow *> *rows;
@property(nonatomic, strong, readwrite) NSTableView *tableView;
@property(nonatomic, strong, readwrite) NSTextField *statusLabel;
@property(nonatomic, strong, readwrite) NSButton *optInCheckbox;
@property(nonatomic, strong, readwrite) NSButton *selectFilesButton;
@property(nonatomic, strong, readwrite) NSButton *cancelButton;
@property(nonatomic, strong, readwrite) NSButton *clearButton;
@property(nonatomic, strong, readwrite) NSPopUpButton *modePopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *threadsPopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *ramPopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *contextPopup;
@property(nonatomic, strong) NSTextField *detailLabel;
@property(nonatomic) BOOL busy;
@property(nonatomic) BOOL cancelled;
@end

@implementation CKReadOnlyPreviewController

- (instancetype)init {
    self = [super init];
    if (self) {
        _rows = [NSMutableArray array];
        _userRules = @[];
        [self buildWindow];
    }
    return self;
}

- (void)buildWindow {
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 960, 500)
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Preview Documents (Read-Only Pilot • TXT/CSV • In-Memory Only)";
    self.window.minSize = NSMakeSize(780, 380);
    self.window.delegate = self;
    NSView *c = self.window.contentView;

    // Pilot is disabled by default until explicitly opted in.
    self.optInCheckbox = [NSButton checkboxWithTitle:@"Enable Read-Only Preview Pilot (TXT/CSV only, no file changes)"
                                              target:self
                                              action:@selector(optInToggled:)];
    self.optInCheckbox.frame = NSMakeRect(16, 462, 460, 22);
    self.optInCheckbox.state = NSControlStateValueOff;
    self.optInCheckbox.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.optInCheckbox];

    self.selectFilesButton = [self makeButton:@"Select TXT/CSV…" frame:NSMakeRect(16, 428, 146, 28) action:@selector(selectFilesClicked:)];
    self.selectFilesButton.enabled = NO;
    [c addSubview:self.selectFilesButton];

    NSTextField *mLbl = [NSTextField labelWithString:@"Mode:"];
    mLbl.frame = NSMakeRect(172, 432, 42, 20);
    mLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:mLbl];
    self.modePopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(216, 428, 120, 26) pullsDown:NO];
    [self.modePopup addItemsWithTitles:@[@"Fast", @"Smart", @"Deep Analysis"]];
    [self.modePopup selectItemWithTitle:@"Smart"];
    self.modePopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.modePopup];

    NSTextField *tLbl = [NSTextField labelWithString:@"CPU:"];
    tLbl.frame = NSMakeRect(346, 432, 34, 20);
    tLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:tLbl];
    self.threadsPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(380, 428, 56, 26) pullsDown:NO];
    [self.threadsPopup addItemsWithTitles:@[@"1", @"2", @"4"]];
    [self.threadsPopup selectItemWithTitle:@"2"];
    self.threadsPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.threadsPopup];

    NSTextField *rLbl = [NSTextField labelWithString:@"RAM:"];
    rLbl.frame = NSMakeRect(444, 432, 36, 20);
    rLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:rLbl];
    self.ramPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(480, 428, 82, 26) pullsDown:NO];
    [self.ramPopup addItemsWithTitles:@[@"2.5 GiB", @"3 GiB", @"4 GiB"]];
    [self.ramPopup selectItemWithTitle:@"3 GiB"];
    self.ramPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.ramPopup];

    NSTextField *cLbl = [NSTextField labelWithString:@"Ctx:"];
    cLbl.frame = NSMakeRect(570, 432, 28, 20);
    cLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:cLbl];
    self.contextPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(598, 428, 70, 26) pullsDown:NO];
    [self.contextPopup addItemsWithTitles:@[@"1024", @"2048", @"4096"]];
    [self.contextPopup selectItemWithTitle:@"4096"];
    self.contextPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.contextPopup];

    self.cancelButton = [self makeButton:@"Cancel" frame:NSMakeRect(760, 428, 84, 28) action:@selector(cancelClicked:)];
    self.cancelButton.enabled = NO;
    self.cancelButton.autoresizingMask = NSViewMinXMargin | NSViewMinYMargin;
    [c addSubview:self.cancelButton];

    self.clearButton = [self makeButton:@"Clear Preview" frame:NSMakeRect(850, 428, 96, 28) action:@selector(clearClicked:)];
    self.clearButton.autoresizingMask = NSViewMinXMargin | NSViewMinYMargin;
    [c addSubview:self.clearButton];

    self.statusLabel = [NSTextField labelWithString:@"Read-only pilot disabled by default. Opt in above to preview individually selected local TXT/CSV files (no file writes)."];
    self.statusLabel.frame = NSMakeRect(16, 400, 928, 20);
    self.statusLabel.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [c addSubview:self.statusLabel];

    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(16, 48, 928, 344)];
    sv.hasVerticalScroller = YES;
    sv.hasHorizontalScroller = YES;
    sv.borderType = NSBezelBorder;
    sv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;

    self.detailLabel = [NSTextField labelWithString:@"Select a row to inspect its full classification or refusal reason."];
    self.detailLabel.frame = NSMakeRect(16, 16, 928, 24);
    self.detailLabel.lineBreakMode = NSLineBreakByWordWrapping;
    self.detailLabel.autoresizingMask = NSViewWidthSizable | NSViewMaxYMargin;
    [c addSubview:self.detailLabel];

    self.tableView = [[NSTableView alloc] initWithFrame:sv.bounds];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.rowHeight = 24;

    NSArray *cols = @[
        @[@"original", @"Original Filename", @160],
        @[@"category", @"Category", @120],
        @[@"suggested", @"Suggested Filename", @165],
        @[@"folder", @"Proposed Folder", @140],
        @[@"llm", @"LLM Used", @70],
        @[@"reason", @"Reason / Status", @265],
    ];
    for (NSArray *spec in cols) {
        NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:spec[0]];
        col.title = spec[1];
        col.width = [spec[2] doubleValue];
        [self.tableView addTableColumn:col];
    }
    sv.documentView = self.tableView;
    [c addSubview:sv];
    // Explicitly NO Apply, Move, Rename, Delete, or Undo controls exist in this window.
}

- (NSButton *)makeButton:(NSString *)title frame:(NSRect)frame action:(SEL)action {
    NSButton *b = [[NSButton alloc] initWithFrame:frame];
    b.title = title;
    b.target = self;
    b.action = action;
    b.bezelStyle = NSBezelStyleRounded;
    b.autoresizingMask = NSViewMinYMargin;
    return b;
}

- (void)showWindow {
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)optInToggled:(id)sender {
    (void)sender;
    BOOL enabled = (self.optInCheckbox.state == NSControlStateValueOn);
    self.selectFilesButton.enabled = enabled && !self.busy;
    if (!enabled) {
        [self clearPreview];
        self.statusLabel.stringValue = @"Read-only preview pilot disabled; in-memory preview cleared.";
    } else {
        self.statusLabel.stringValue = @"Opt-in enabled. Select individual local TXT or CSV files. Zero files will be modified or logged.";
    }
}

- (NSInteger)selectedCPUThreads {
    NSInteger v = self.threadsPopup.titleOfSelectedItem.integerValue;
    return (v == 1 || v == 2 || v == 4) ? v : 2;
}

- (uint64_t)selectedRamBudgetBytes {
    NSString *t = self.ramPopup.titleOfSelectedItem;
    if ([t isEqual:@"2.5 GiB"]) return 2560ULL * 1024 * 1024;
    if ([t isEqual:@"4 GiB"]) return 4ULL * 1024 * 1024 * 1024;
    return CKDefaultRamBudgetBytes;
}

- (int64_t)selectedMaxContext {
    NSInteger v = self.contextPopup.titleOfSelectedItem.integerValue;
    return (v == 1024 || v == 2048 || v == 4096) ? (int64_t)v : 4096;
}

- (CKAnalysisMode)selectedMode {
    NSString *t = self.modePopup.titleOfSelectedItem;
    if ([t isEqual:@"Fast"]) return CKAnalysisModeFast;
    if ([t isEqual:@"Deep Analysis"]) return CKAnalysisModeDeep;
    return CKAnalysisModeSmart;
}

- (void)selectFilesClicked:(id)sender {
    (void)sender;
    if (self.optInCheckbox.state != NSControlStateValueOn || self.busy) return;
    NSOpenPanel *p = [NSOpenPanel openPanel];
    p.title = @"Select local TXT or CSV files for read-only preview";
    p.canChooseFiles = YES;
    p.canChooseDirectories = NO; // No recursive directory access.
    p.allowsMultipleSelection = YES;
    p.allowedContentTypes = @[UTTypePlainText, UTTypeCommaSeparatedText];
    if ([p runModal] != NSModalResponseOK || p.URLs.count == 0) return;

    @synchronized (self) {
        self.cancelled = NO;
        self.busy = YES;
    }
    self.selectFilesButton.enabled = NO;
    self.cancelButton.enabled = YES;
    self.statusLabel.stringValue = @"Running security preflight and read-only preview…";
    NSArray<NSURL *> *urls = [p.URLs copy];
    CKAnalysisMode mode = [self selectedMode];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self previewURLsSynchronously:urls mode:mode];
        dispatch_async(dispatch_get_main_queue(), ^{
            @synchronized (self) { self.busy = NO; }
            self.selectFilesButton.enabled = (self.optInCheckbox.state == NSControlStateValueOn);
            self.cancelButton.enabled = NO;
            [self.tableView reloadData];
        });
    });
}

- (void)cancelCurrentWork {
    @synchronized (self) { self.cancelled = YES; }
    if (self.onCancelInference) self.onCancelInference();
}

- (void)cancelClicked:(id)sender {
    (void)sender;
    [self cancelCurrentWork];
    self.statusLabel.stringValue = @"Cancelling preview and unloading any active AI worker…";
}

- (void)clearPreview {
    [self.rows removeAllObjects];
    [self.tableView reloadData];
    self.statusLabel.stringValue = @"In-memory preview cleared.";
}

- (void)clearClicked:(id)sender {
    (void)sender;
    [self clearPreview];
}

- (CKPreviewRow *)blockedRow:(NSString *)filename reason:(NSString *)reason {
    CKPreviewRow *r = [[CKPreviewRow alloc] init];
    r.originalFilename = filename ?: @"(unknown)";
    r.category = @"Needs security review";
    r.suggestedFilename = filename ?: @"(unknown)";
    r.proposedFolder = @"Needs security review";
    r.llmUsed = NO;
    r.securityBlocked = YES;
    r.reason = reason ?: @"Refused by security policy.";
    return r;
}

- (void)previewURLsSynchronously:(NSArray<NSURL *> *)urls mode:(NSInteger)modeInt {
    CKAnalysisMode mode = (CKAnalysisMode)modeInt;
    NSString *secReason = nil;
    if (self.securityPreflight && !self.securityPreflight(&secReason)) {
        [self.rows removeAllObjects];
        dispatch_async(dispatch_get_main_queue(), ^{
            self.statusLabel.stringValue = [NSString stringWithFormat:@"Aborted (security preflight): %@", secReason ?: @"failed"];
            [self.tableView reloadData];
        });
        return;
    }

    NSArray<CKUserRule *> *activeRules = self.userRules ?: @[];
    if (self.rulesURL) {
        BOOL rulesCorrupt = NO;
        NSString *rulesErr = nil;
        NSArray<CKUserRule *> *loaded = CKLoadUserRulesStrict(self.rulesURL, &rulesCorrupt, &rulesErr);
        if (!loaded || rulesCorrupt) {
            [self.rows removeAllObjects];
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.stringValue = [NSString stringWithFormat:@"Aborted — rules corrupted (fail-closed): %@", rulesErr ?: @"unreadable"];
                [self.tableView reloadData];
            });
            return;
        }
        activeRules = loaded;
    }

    NSMutableArray<CKPreviewRow *> *outRows = [NSMutableArray array];
    NSSet *allowedExt = [NSSet setWithArray:@[@"txt", @"csv"]];

    for (NSURL *url in urls) {
        BOOL isCancelled = NO;
        @synchronized (self) { isCancelled = self.cancelled; }
        if (isCancelled) {
            [outRows removeAllObjects];
            self.rows = outRows;
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.stringValue = @"Preview cancelled; nothing persisted.";
                [self.tableView reloadData];
            });
            return;
        }
        NSString *name = url.lastPathComponent ?: @"";
        NSString *ext = (url.pathExtension ?: @"").lowercaseString;
        if (![allowedExt containsObject:ext]) {
            [outRows addObject:[self blockedRow:name reason:@"Refused: pilot accepts local TXT and CSV files only."]];
            continue;
        }
        if (CKIsCloudBackedPath(url.path) || CKPathHasSymlinkComponent(url.path)) {
            [outRows addObject:[self blockedRow:name reason:@"Refused: cloud-backed path or symlink rejected."]];
            continue;
        }

        // Acquire read-only security-scoped access strictly around single-fd intake.
        // Uses CKReadIndividuallyAuthorizedFileBuffer (does NOT open parent directory,
        // which App Sandbox denies for individually selected files).
        BOOL scoped = [url startAccessingSecurityScopedResource];
        NSString *intakeErr = nil;
        CKDocumentIntake *intake = nil;
        @try {
            intake = CKReadIndividuallyAuthorizedFileBuffer(url, CKMaxDocumentBytes, &intakeErr);
        } @finally {
            if (scoped) [url stopAccessingSecurityScopedResource];
        }
        if (!intake) {
            [outRows addObject:[self blockedRow:name reason:[NSString stringWithFormat:@"Refused at intake: %@", intakeErr ?: @"invalid file"]]];
            continue;
        }

        CKAdversarialReport *rawAdv = CKInspectAdversarialInput(name, ext, nil, intake.rawData);
        if (rawAdv.suspicious) {
            [outRows addObject:[self blockedRow:name reason:[NSString stringWithFormat:@"Raw inspection blocked: %@", [rawAdv summary]]]];
            continue;
        }
        NSString *extractErr = nil;
        NSString *text = CKExtractTextFromBuffer(intake.rawData, ext, CKMaxDocumentBytes, &extractErr);
        CKAdversarialReport *adv = CKInspectAdversarialInput(name, ext, text, intake.rawData);
        if (adv.suspicious || !text) {
            [outRows addObject:[self blockedRow:name reason:extractErr ?: [NSString stringWithFormat:@"Blocked: %@", [adv summary]]]];
            continue;
        }

        // Evaluate personalized rules deterministically BEFORE activating the LLM.
        CKRuleEvaluation *ruleEval = CKEvaluateUserRules(activeRules, name, ext, text, nil);
        if (ruleEval.matched) {
            CKPreviewRow *r = [[CKPreviewRow alloc] init];
            r.originalFilename = name;
            r.category = ruleEval.category ?: @"Needs review";
            r.proposedFolder = ruleEval.folder ?: @"Needs review";
            r.suggestedFilename = (ruleEval.conflict || ruleEval.alwaysReview || ruleEval.preserveName)
                ? name
                : CKFormatFilenameWithStyle(name, ext, ruleEval.filenameStyle, nil);
            r.llmUsed = NO;
            r.reason = ruleEval.explanation;
            [outRows addObject:r];
            continue;
        }

        CKSignalAnalysis *sig = CKAnalyzeSignals(name, text);
        BOOL wantsLLM = CKShouldInvokeLLM(sig, mode, NO);
        NSString *rawLLM = nil;
        NSString *profileUsed = nil;
        NSString *llmErr = nil;
        BOOL secViolation = NO;
        if (wantsLLM && self.llmInfer) {
            NSString *prompt = CKBuildHybridPrompt(name, text, sig);
            rawLLM = self.llmInfer(prompt, [self selectedCPUThreads], [self selectedMaxContext],
                                   [self selectedRamBudgetBytes], &profileUsed, &llmErr, &secViolation);
            if (secViolation) {
                [outRows removeAllObjects];
                self.rows = outRows;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.statusLabel.stringValue = [NSString stringWithFormat:@"Preview aborted (security lockout): %@", llmErr ?: @"violation"];
                    [self.tableView reloadData];
                });
                return;
            }
            @synchronized (self) { isCancelled = self.cancelled; }
            if (isCancelled) {
                [outRows removeAllObjects];
                self.rows = outRows;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.statusLabel.stringValue = @"Preview cancelled; nothing persisted.";
                    [self.tableView reloadData];
                });
                return;
            }
        }

        CKClassificationResult *res = CKCombineClassification(name, ext, text, sig, rawLLM);
        CKPreviewRow *row = [[CKPreviewRow alloc] init];
        row.originalFilename = name;
        row.category = res.category;
        row.suggestedFilename = res.suggestedFilename;
        row.proposedFolder = res.suggestedFolder;
        row.llmUsed = (rawLLM.length > 0);
        row.reason = [NSString stringWithFormat:@"%@: %@", res.decisionSource, llmErr ?: res.summary];
        [outRows addObject:row];
    }

    NSUInteger analyzedCount = 0;
    NSUInteger blockedCount = 0;
    NSString *firstBlockedReason = nil;
    for (CKPreviewRow *r in outRows) {
        if (r.securityBlocked) {
            blockedCount++;
            if (!firstBlockedReason) {
                firstBlockedReason = [NSString stringWithFormat:@"%@: %@", r.originalFilename, r.reason];
            }
        } else {
            analyzedCount++;
        }
    }
    self.rows = outRows;
    dispatch_async(dispatch_get_main_queue(), ^{
        if (blockedCount > 0 && analyzedCount == 0) {
            self.statusLabel.stringValue = [NSString stringWithFormat:@"0 analyzed, %lu blocked (in-memory only; zero files modified).", (unsigned long)blockedCount];
            self.detailLabel.stringValue = firstBlockedReason ?: @"All selected files were blocked.";
        } else if (blockedCount > 0) {
            self.statusLabel.stringValue = [NSString stringWithFormat:@"%lu analyzed, %lu blocked (in-memory only; zero files modified).",
                                            (unsigned long)analyzedCount, (unsigned long)blockedCount];
            self.detailLabel.stringValue = firstBlockedReason ?: @"Select a row to view full reason.";
        } else {
            self.statusLabel.stringValue = [NSString stringWithFormat:@"%lu analyzed, 0 blocked (in-memory only; zero files modified).",
                                            (unsigned long)analyzedCount];
            self.detailLabel.stringValue = @"All selected files passed security intake. Select a row to inspect full explanation.";
        }
        [self.tableView reloadData];
    });
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    (void)notification;
    NSInteger idx = self.tableView.selectedRow;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKPreviewRow *r = self.rows[(NSUInteger)idx];
    self.detailLabel.stringValue = [NSString stringWithFormat:@"%@ — %@", r.originalFilename, r.reason ?: @""];
}

#pragma mark - NSTableViewDataSource / Delegate

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView;
    return (NSInteger)self.rows.count;
}

- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row {
    (void)tableView;
    if (row < 0 || row >= (NSInteger)self.rows.count) return nil;
    CKPreviewRow *r = self.rows[(NSUInteger)row];
    NSString *ident = tableColumn.identifier;
    NSString *val = @"";
    if ([ident isEqual:@"original"]) val = r.originalFilename;
    else if ([ident isEqual:@"category"]) val = r.category;
    else if ([ident isEqual:@"suggested"]) val = r.suggestedFilename;
    else if ([ident isEqual:@"folder"]) val = r.proposedFolder;
    else if ([ident isEqual:@"llm"]) val = r.llmUsed ? @"Yes" : @"No";
    else if ([ident isEqual:@"reason"]) val = r.reason;
    NSTextField *lbl = [NSTextField labelWithString:val ?: @""];
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    lbl.toolTip = val;
    if (r.securityBlocked) lbl.textColor = NSColor.systemRedColor;
    return lbl;
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self cancelCurrentWork];
    [self clearPreview];
}

@end
