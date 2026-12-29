#import "batch_ui.h"
#import "adversarial_guard.h"
#import "doc_extractor.h"
#import "file_ops.h"
#import "folder_mapping.h"
#import "hybrid_classifier.h"
#import "xpc_protocol.h"
#import <fcntl.h>
#import <sys/stat.h>
#import <unistd.h>

static NSArray<NSString *> *CKBatchAllowedFolders(void) {
    return @[@"Study / Research", @"Finance", @"Personal", @"Travel", @"Career", @"Work", @"Other", @"Needs review", @"Needs security review"];
}

static BOOL CKBatchSafeBasename(NSString *name, NSString *ext) {
    if (![name isKindOfClass:NSString.class] || name.length == 0 || name.length > 120) return NO;
    if ([name hasPrefix:@"."] || [name isEqual:@"."] || [name isEqual:@".."]) return NO;
    if ([name containsString:@"/"] || [name containsString:@"\\"] || [name containsString:@":"]) return NO;
    if ([name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound) return NO;
    if (ext.length > 0 && ![name.pathExtension.lowercaseString isEqual:ext.lowercaseString]) return NO;
    return YES;
}

@implementation CKBatchRow
@end

@interface CKBatchOrganizerController ()
@property(nonatomic, strong, readwrite) NSWindow *window;
@property(nonatomic, strong, readwrite) NSMutableArray<CKBatchRow *> *rows;
@property(nonatomic, strong, readwrite) NSTableView *tableView;
@property(nonatomic, strong, readwrite) NSTextField *statusLabel;
@property(nonatomic, strong, readwrite) NSProgressIndicator *progress;
@property(nonatomic, strong, readwrite) NSPopUpButton *modePopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *threadsPopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *ramPopup;
@property(nonatomic, strong, readwrite) NSPopUpButton *contextPopup;
@property(nonatomic, strong) NSButton *analyzeButton;
@property(nonatomic, strong) NSButton *cancelButton;
@property(nonatomic, strong) NSButton *applyButton;
@property(nonatomic, strong) NSButton *undoOpButton;
@property(nonatomic, strong) NSButton *undoBatchButton;
@property(nonatomic) BOOL cancelled;
@property(nonatomic) BOOL busy;
@end

@implementation CKBatchOrganizerController

- (instancetype)initWithAppSupportDir:(NSURL *)appSupportDir
                       bundledTestDir:(NSURL *)bundledTestDir
                bundledAdversarialDir:(NSURL *)bundledAdversarialDir
                           journalURL:(NSURL *)journalURL {
    self = [super init];
    if (self) {
        _appSupportDir = appSupportDir;
        _bundledTestDir = bundledTestDir;
        _bundledAdversarialDir = bundledAdversarialDir;
        _journalURL = journalURL;
        _rows = [NSMutableArray array];
        _userRules = @[];
        _promptToRememberCorrections = YES;
        [self buildWindow];
    }
    return self;
}

- (void)buildWindow {
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 1080, 620)
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"CursorKitty Batch Organization (Disposable Synthetic Workspace)";
    self.window.minSize = NSMakeSize(900, 480);
    self.window.delegate = self;
    NSView *c = self.window.contentView;

    NSButton *resetBtn = [self makeButton:@"Reset Synthetic Workspace" frame:NSMakeRect(16, 576, 196, 28) action:@selector(resetWorkspaceClicked:)];
    resetBtn.autoresizingMask = NSViewMinYMargin;
    [c addSubview:resetBtn];

    NSButton *selectBtn = [self makeButton:@"Select Files…" frame:NSMakeRect(220, 576, 120, 28) action:@selector(selectFilesClicked:)];
    selectBtn.autoresizingMask = NSViewMinYMargin;
    [c addSubview:selectBtn];

    NSTextField *modeLbl = [NSTextField labelWithString:@"Mode:"];
    modeLbl.frame = NSMakeRect(350, 580, 42, 20);
    modeLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:modeLbl];

    self.modePopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(394, 576, 122, 26) pullsDown:NO];
    [self.modePopup addItemsWithTitles:@[@"Fast", @"Smart", @"Deep Analysis"]];
    [self.modePopup selectItemWithTitle:@"Smart"];
    self.modePopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.modePopup];

    NSTextField *tLbl = [NSTextField labelWithString:@"CPU:"];
    tLbl.frame = NSMakeRect(524, 580, 34, 20);
    tLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:tLbl];

    self.threadsPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(558, 576, 56, 26) pullsDown:NO];
    [self.threadsPopup addItemsWithTitles:@[@"1", @"2", @"4"]];
    [self.threadsPopup selectItemWithTitle:@"2"];
    self.threadsPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.threadsPopup];

    NSTextField *rLbl = [NSTextField labelWithString:@"RAM:"];
    rLbl.frame = NSMakeRect(622, 580, 36, 20);
    rLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:rLbl];

    self.ramPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(658, 576, 82, 26) pullsDown:NO];
    [self.ramPopup addItemsWithTitles:@[@"2.5 GiB", @"3 GiB", @"4 GiB"]];
    [self.ramPopup selectItemWithTitle:@"3 GiB"];
    self.ramPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.ramPopup];

    NSTextField *ctxLbl = [NSTextField labelWithString:@"Ctx:"];
    ctxLbl.frame = NSMakeRect(746, 580, 28, 20);
    ctxLbl.autoresizingMask = NSViewMinYMargin;
    [c addSubview:ctxLbl];

    self.contextPopup = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(776, 576, 70, 26) pullsDown:NO];
    [self.contextPopup addItemsWithTitles:@[@"1024", @"2048", @"4096"]];
    [self.contextPopup selectItemWithTitle:@"4096"];
    self.contextPopup.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.contextPopup];

    self.analyzeButton = [self makeButton:@"Analyze Batch" frame:NSMakeRect(858, 576, 114, 28) action:@selector(analyzeClicked:)];
    self.analyzeButton.autoresizingMask = NSViewMinXMargin | NSViewMinYMargin;
    [c addSubview:self.analyzeButton];

    self.cancelButton = [self makeButton:@"Cancel" frame:NSMakeRect(978, 576, 86, 28) action:@selector(cancelClicked:)];
    self.cancelButton.enabled = NO;
    self.cancelButton.autoresizingMask = NSViewMinXMargin | NSViewMinYMargin;
    [c addSubview:self.cancelButton];

    self.progress = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(16, 550, 200, 16)];
    self.progress.indeterminate = NO;
    self.progress.minValue = 0;
    self.progress.maxValue = 1;
    self.progress.doubleValue = 0;
    self.progress.autoresizingMask = NSViewMinYMargin;
    [c addSubview:self.progress];

    self.statusLabel = [NSTextField labelWithString:@"Click Reset Synthetic Workspace to copy synthetic fixtures into the disposable sandbox workspace."];
    self.statusLabel.frame = NSMakeRect(226, 548, 838, 20);
    self.statusLabel.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [c addSubview:self.statusLabel];

    NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(16, 60, 1048, 478)];
    scroll.hasVerticalScroller = YES;
    scroll.hasHorizontalScroller = YES;
    scroll.borderType = NSBezelBorder;
    scroll.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;

    self.tableView = [[NSTableView alloc] initWithFrame:scroll.bounds];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.allowsMultipleSelection = YES;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.rowHeight = 24;

    NSArray *cols = @[
        @[@"move", @"Move", @48],
        @[@"rename", @"Rename", @56],
        @[@"original", @"Original File", @155],
        @[@"category", @"Category", @110],
        @[@"destination", @"Proposed Destination", @135],
        @[@"suggested", @"Suggested Filename", @160],
        @[@"status", @"Status / Conflict", @125],
        @[@"reason", @"Explanation", @255],
    ];
    for (NSArray *spec in cols) {
        NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:spec[0]];
        col.title = spec[1];
        col.width = [spec[2] doubleValue];
        [self.tableView addTableColumn:col];
    }
    scroll.documentView = self.tableView;
    [c addSubview:scroll];

    NSButton *approveSel = [self makeButton:@"Approve Selected" frame:NSMakeRect(16, 18, 128, 28) action:@selector(approveSelectedClicked:)];
    approveSel.autoresizingMask = NSViewMaxYMargin;
    [c addSubview:approveSel];

    NSButton *rejectSel = [self makeButton:@"Reject Selected" frame:NSMakeRect(150, 18, 120, 28) action:@selector(rejectSelectedClicked:)];
    rejectSel.autoresizingMask = NSViewMaxYMargin;
    [c addSubview:rejectSel];

    self.applyButton = [self makeButton:@"Apply Approved Batch…" frame:NSMakeRect(280, 18, 178, 28) action:@selector(applyApprovedClicked:)];
    self.applyButton.autoresizingMask = NSViewMaxYMargin;
    [c addSubview:self.applyButton];

    NSButton *historyBtn = [self makeButton:@"History…" frame:NSMakeRect(674, 18, 92, 28) action:@selector(showHistoryClicked:)];
    historyBtn.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    [c addSubview:historyBtn];

    self.undoOpButton = [self makeButton:@"Undo Last Op" frame:NSMakeRect(774, 18, 126, 28) action:@selector(undoLastOpClicked:)];
    self.undoOpButton.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    [c addSubview:self.undoOpButton];

    self.undoBatchButton = [self makeButton:@"Undo Last Batch" frame:NSMakeRect(908, 18, 156, 28) action:@selector(undoLastBatchClicked:)];
    self.undoBatchButton.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    [c addSubview:self.undoBatchButton];
}

- (NSButton *)makeButton:(NSString *)title frame:(NSRect)frame action:(SEL)action {
    NSButton *btn = [[NSButton alloc] initWithFrame:frame];
    btn.title = title;
    btn.target = self;
    btn.action = action;
    btn.bezelStyle = NSBezelStyleRounded;
    return btn;
}

- (void)showWindow {
    if (!self.workspaceRoot) {
        (void)[self resetWorkspace:nil];
    }
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (BOOL)resetWorkspace:(NSString **)errorOut {
    if (self.busy) {
        if (errorOut) *errorOut = @"Cannot reset workspace while an operation is running.";
        return NO;
    }
    NSString *err = nil;
    NSURL *ws = CKResetDisposableSyntheticWorkspace(self.appSupportDir, self.bundledTestDir, &err);
    if (!ws) {
        if (errorOut) *errorOut = err;
        self.statusLabel.stringValue = err ?: @"Failed to reset disposable synthetic workspace.";
        return NO;
    }
    NSUInteger recovered = CKRecoverInterruptedJournalInWorkspace(self.journalURL, ws);
    // Also copy one clearly named synthetic adversarial fixture into Inbox so users can verify blocking.
    if (self.bundledAdversarialDir) {
        NSURL *advSrc = [self.bundledAdversarialDir URLByAppendingPathComponent:@"adv_prompt_injection.txt"];
        NSURL *advDst = [[ws URLByAppendingPathComponent:@"Inbox" isDirectory:YES]
                         URLByAppendingPathComponent:@"adv_prompt_injection.txt"];
        if ([[NSFileManager defaultManager] fileExistsAtPath:advSrc.path] &&
            ![[NSFileManager defaultManager] fileExistsAtPath:advDst.path]) {
            (void)[[NSFileManager defaultManager] copyItemAtURL:advSrc toURL:advDst error:nil];
        }
    }
    self.workspaceRoot = ws;
    self.selectedFiles = nil;
    [self.rows removeAllObjects];
    [self.tableView reloadData];
    self.progress.doubleValue = 0;
    self.statusLabel.stringValue = recovered > 0
        ? [NSString stringWithFormat:@"Workspace ready (recovered %lu interrupted journal entries). Nothing modified.", (unsigned long)recovered]
        : @"Disposable synthetic workspace ready. Nothing modified.";
    return YES;
}

- (void)resetWorkspaceClicked:(id)sender {
    (void)sender;
    (void)[self resetWorkspace:nil];
}

- (void)selectFilesClicked:(id)sender {
    (void)sender;
    if (self.busy) return;
    if (!self.workspaceRoot && ![self resetWorkspace:nil]) return;
    NSURL *inbox = [self.workspaceRoot URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.title = @"Select synthetic files from disposable workspace Inbox";
    panel.directoryURL = inbox;
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = YES;
    if ([panel runModal] != NSModalResponseOK) return;
    NSMutableArray<NSURL *> *valid = [NSMutableArray array];
    for (NSURL *u in panel.URLs) {
        CKDestinationValidation *v = CKValidateDestinationURL(u.URLByDeletingLastPathComponent, self.workspaceRoot);
        if (v.valid && !CKPathHasSymlinkComponent(u.path)) {
            [valid addObject:u];
        }
    }
    self.selectedFiles = valid;
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Selected %lu synthetic file(s). Click Analyze Batch.", (unsigned long)valid.count];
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

- (void)analyzeClicked:(id)sender {
    (void)sender;
    if (self.busy) return;
    if (!self.workspaceRoot && ![self resetWorkspace:nil]) return;
    @synchronized (self) {
        self.cancelled = NO;
        self.busy = YES;
    }
    self.analyzeButton.enabled = NO;
    self.applyButton.enabled = NO;
    self.cancelButton.enabled = YES;
    self.progress.doubleValue = 0;
    self.statusLabel.stringValue = @"Running security preflight and analyzing synthetic files…";
    NSArray<NSURL *> *files = self.selectedFiles;
    CKAnalysisMode mode = [self selectedMode];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        [self analyzeSynchronouslyWithFiles:files mode:mode];
        dispatch_async(dispatch_get_main_queue(), ^{
            @synchronized (self) { self.busy = NO; }
            self.analyzeButton.enabled = YES;
            self.applyButton.enabled = YES;
            self.cancelButton.enabled = NO;
            [self.tableView reloadData];
        });
    });
}

- (void)cancelCurrentWork {
    @synchronized (self) { self.cancelled = YES; }
    if (self.onCancelInference) self.onCancelInference();
}

- (void)resetCancelFlag {
    @synchronized (self) { self.cancelled = NO; }
}

- (void)cancelClicked:(id)sender {
    (void)sender;
    [self cancelCurrentWork];
    self.statusLabel.stringValue = @"Cancelling analysis and unloading any active AI worker…";
}

- (void)analyzeSynchronouslyWithFiles:(NSArray<NSURL *> *)files mode:(NSInteger)modeInt {
    CKAnalysisMode mode = (CKAnalysisMode)modeInt;
    if (!self.workspaceRoot && ![self resetWorkspace:nil]) return;
    NSString *secReason = nil;
    if (self.securityPreflight && !self.securityPreflight(&secReason)) {
        dispatch_async(dispatch_get_main_queue(), ^{
            [self.rows removeAllObjects];
            self.statusLabel.stringValue = [NSString stringWithFormat:@"Aborted (security preflight): %@", secReason ?: @"failed"];
            [self.tableView reloadData];
        });
        return;
    }

    NSURL *inbox = [self.workspaceRoot URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
    NSArray<NSURL *> *targets = files;
    if (!targets || targets.count == 0) {
        NSArray<NSString *> *names = [[[NSFileManager defaultManager] contentsOfDirectoryAtPath:inbox.path error:nil]
                                      sortedArrayUsingSelector:@selector(compare:)];
        NSMutableArray *urls = [NSMutableArray array];
        for (NSString *n in names) {
            if (![n hasPrefix:@"."]) [urls addObject:[inbox URLByAppendingPathComponent:n]];
        }
        targets = urls;
    }

    NSMutableArray<CKBatchRow *> *newRows = [NSMutableArray array];
    NSUInteger total = targets.count;
    for (NSUInteger i = 0; i < total; i++) {
        BOOL isCancelled = NO;
        @synchronized (self) { isCancelled = self.cancelled; }
        if (isCancelled) {
            dispatch_async(dispatch_get_main_queue(), ^{
                self.statusLabel.stringValue = @"Analysis cancelled; no files were modified.";
            });
            break;
        }
        NSURL *url = targets[i];
        NSString *name = url.lastPathComponent;
        NSString *ext = name.pathExtension.lowercaseString ?: @"";

        // 1. Validate workspace containment, no symlinks, and supported format BEFORE opening.
        CKDestinationValidation *parentCheck = CKValidateDestinationURL(url.URLByDeletingLastPathComponent, self.workspaceRoot);
        if (!parentCheck.valid || CKPathHasSymlinkComponent(url.path)) {
            continue;
        }
        NSSet *supportedExts = [NSSet setWithArray:@[@"txt", @"csv", @"pdf", @"docx"]];
        if (![supportedExts containsObject:ext]) {
            continue;
        }

        // 2. Open with O_NOFOLLOW and check regular file + size limit BEFORE reading or hashing.
        int fd = open(url.path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
        if (fd < 0) continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            close(fd);
            continue;
        }
        CKBatchRow *row = [[CKBatchRow alloc] init];
        row.opID = [NSUUID UUID].UUIDString;
        row.originalPath = url.path;
        row.originalFilename = name;
        row.sourceExtension = ext;
        row.sourceSize = (uint64_t)st.st_size;
        row.sourceInode = (uint64_t)st.st_ino;
        row.sourceSHA256 = @"";
        row.moveApproved = NO;   // Explicit approval always required.
        row.renameApproved = NO; // Separate explicit approval required.

        if (st.st_size <= 0 || (uint64_t)st.st_size > CKMaxDocumentBytes) {
            close(fd);
            row.category = @"Needs security review";
            row.destinationFolderName = @"Needs security review";
            row.suggestedFilename = name;
            row.renameSuggested = NO;
            row.securityBlocked = YES;
            row.reviewBlocked = YES;
            row.statusText = @"Needs security review";
            row.explanation = @"Refused before reading: file is empty or exceeds 64 KiB limit.";
            [newRows addObject:row];
            continue;
        }

        // 3. Single bounded read from the already-opened descriptor; hash those exact bytes.
        NSMutableData *rawBuf = [NSMutableData dataWithCapacity:(NSUInteger)st.st_size];
        uint8_t chunk[8192];
        ssize_t nread = 0;
        BOOL overflow = NO;
        while ((nread = read(fd, chunk, sizeof(chunk))) > 0) {
            if (rawBuf.length + (NSUInteger)nread > CKMaxDocumentBytes) {
                overflow = YES;
                break;
            }
            [rawBuf appendBytes:chunk length:(NSUInteger)nread];
        }
        close(fd);
        if (overflow || nread < 0 || rawBuf.length == 0) {
            row.category = @"Needs security review";
            row.destinationFolderName = @"Needs security review";
            row.suggestedFilename = name;
            row.renameSuggested = NO;
            row.securityBlocked = YES;
            row.reviewBlocked = YES;
            row.statusText = @"Needs security review";
            row.explanation = @"Refused: bounded read failed or file grew past 64 KiB during intake.";
            [newRows addObject:row];
            continue;
        }
        row.sourceSHA256 = CKSHA256OfData(rawBuf) ?: @"";

        // 4. Inspect bounded raw bytes BEFORE parsing.
        CKAdversarialReport *rawAdv = CKInspectAdversarialInput(name, ext, nil, rawBuf);
        if (rawAdv.suspicious) {
            row.category = @"Needs security review";
            row.destinationFolderName = @"Needs security review";
            row.suggestedFilename = name;
            row.renameSuggested = NO;
            row.securityBlocked = YES;
            row.reviewBlocked = YES;
            row.statusText = @"Needs security review";
            row.explanation = [NSString stringWithFormat:@"AI skipped (raw inspection blocked): %@", [rawAdv summary]];
            [newRows addObject:row];
            continue;
        }

        // 5. Extract text with bounded parser, inspect extracted text, and verify synthetic provenance.
        NSString *extractErr = nil;
        NSString *text = CKExtractSyntheticDocumentText(url, CKMaxDocumentBytes, &extractErr);
        CKAdversarialReport *adv = CKInspectAdversarialInput(name, ext, text, rawBuf);

        if (adv.suspicious || (text == nil && extractErr != nil)) {
            row.category = @"Needs security review";
            row.destinationFolderName = @"Needs security review";
            row.suggestedFilename = name;
            row.renameSuggested = NO;
            row.securityBlocked = YES;
            row.reviewBlocked = YES;
            row.statusText = @"Needs security review";
            row.explanation = [NSString stringWithFormat:@"AI skipped (blocked): %@ %@",
                               extractErr ?: @"", adv.findings.count > 0 ? [adv summary] : @""];
            [newRows addObject:row];
            continue;
        }
        if (!text || ![text containsString:@"CURSORKITTY_SYNTHETIC_DOCUMENT_V1"]) {
            row.category = @"Needs security review";
            row.destinationFolderName = @"Needs security review";
            row.suggestedFilename = name;
            row.renameSuggested = NO;
            row.securityBlocked = YES;
            row.reviewBlocked = YES;
            row.statusText = @"Needs security review";
            row.explanation = @"Refused: missing synthetic fixture provenance marker.";
            [newRows addObject:row];
            continue;
        }

        // Load user rules strictly if rulesURL is configured (never fail silently on corruption).
        NSArray<CKUserRule *> *activeRules = self.userRules ?: @[];
        if (self.rulesURL) {
            BOOL rulesCorrupt = NO;
            NSString *rulesErr = nil;
            NSArray<CKUserRule *> *loadedRules = CKLoadUserRulesStrict(self.rulesURL, &rulesCorrupt, &rulesErr);
            if (!loadedRules || rulesCorrupt) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.statusLabel.stringValue = [NSString stringWithFormat:@"Organization rules corrupted (fail-closed): %@", rulesErr ?: @"unreadable"];
                });
                activeRules = @[];
            } else {
                activeRules = loadedRules;
                self.userRules = loadedRules;
            }
        }

        // Evaluate explicit user rules BEFORE activating the LLM.
        // Security blocks already returned above, so security always takes priority.
        CKRuleEvaluation *ruleEval = CKEvaluateUserRules(activeRules, name, ext, text ?: @"", nil);
        if (ruleEval.matched) {
            row.category = ruleEval.category ?: @"Needs review";
            row.destinationFolderName = ruleEval.folder ?: @"Needs review";
            if (ruleEval.conflict || ruleEval.alwaysReview) {
                row.suggestedFilename = name;
                row.renameSuggested = NO;
                row.reviewBlocked = YES;
                row.statusText = @"Needs review";
                row.explanation = ruleEval.explanation;
            } else {
                NSString *styled = ruleEval.preserveName
                    ? name
                    : CKFormatFilenameWithStyle(name, ext, ruleEval.filenameStyle, nil);
                row.suggestedFilename = styled;
                row.renameSuggested = ![styled.lowercaseString isEqual:name.lowercaseString];
                row.reviewBlocked = NO;
                row.statusText = @"Ready (rule)";
                row.explanation = ruleEval.explanation;
            }
            row.llmUsed = NO;
            [newRows addObject:row];
            continue;
        }

        CKSignalAnalysis *sig = CKAnalyzeSignals(name, text ?: @"");
        BOOL wantsLLM = CKShouldInvokeLLM(sig, mode, NO);
        NSString *rawLLM = nil;
        NSString *profileUsed = nil;
        NSString *llmErr = nil;
        BOOL secViolation = NO;
        if (wantsLLM && self.llmInfer) {
            NSString *prompt = CKBuildHybridPrompt(name, text ?: @"", sig);
            rawLLM = self.llmInfer(prompt, [self selectedCPUThreads], [self selectedMaxContext],
                                   [self selectedRamBudgetBytes], &profileUsed, &llmErr, &secViolation);
            if (secViolation) {
                // Security violation ABORTS the entire batch immediately — never fall back.
                [newRows removeAllObjects];
                self.rows = newRows;
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.statusLabel.stringValue = [NSString stringWithFormat:@"Batch aborted (security lockout): %@", llmErr ?: @"security violation"];
                    [self.tableView reloadData];
                });
                return;
            }
            BOOL cancelledNow = NO;
            @synchronized (self) { cancelledNow = self.cancelled; }
            if (cancelledNow) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    self.statusLabel.stringValue = @"Analysis cancelled; no files were modified.";
                });
                break;
            }
            row.llmUsed = (rawLLM.length > 0);
        }

        CKClassificationResult *res = CKCombineClassification(name, ext, text ?: @"", sig, rawLLM);
        row.category = res.category;
        row.destinationFolderName = res.suggestedFolder;
        row.suggestedFilename = res.suggestedFilename;
        row.renameSuggested = res.renameSuggested;
        row.reviewBlocked = ([res.category isEqual:@"Needs review"] || [res.category isEqual:@"Needs security review"]);
        row.statusText = row.reviewBlocked ? @"Needs review" : @"Ready";
        row.explanation = [NSString stringWithFormat:@"%@%@: %@",
                           res.decisionSource,
                           row.llmUsed ? [NSString stringWithFormat:@" [LLM %@]", profileUsed ?: @"adaptive"] : @" [keyword-first]",
                           llmErr ?: res.summary];
        [newRows addObject:row];

        double frac = total > 0 ? (double)(i + 1) / (double)total : 1.0;
        dispatch_async(dispatch_get_main_queue(), ^{
            self.progress.doubleValue = frac;
        });
    }

    self.rows = newRows;
    [self recomputeConflicts];
    dispatch_async(dispatch_get_main_queue(), ^{
        [self.tableView reloadData];
        if (!self.cancelled) {
            self.statusLabel.stringValue = [NSString stringWithFormat:@"Analyzed %lu file(s). Review and approve items before applying.", (unsigned long)newRows.count];
        }
    });
}

- (void)recomputeConflicts {
    if (!self.workspaceRoot) return;
    NSMutableDictionary<NSString *, NSMutableSet<NSString *> *> *existing = [NSMutableDictionary dictionary];
    NSMutableDictionary<NSString *, NSNumber *> *counts = [NSMutableDictionary dictionary];
    NSFileManager *fm = [NSFileManager defaultManager];
    for (CKBatchRow *row in self.rows) {
        if (row.reviewBlocked || row.securityBlocked) {
            row.conflict = NO;
            continue;
        }
        NSString *folder = row.destinationFolderName;
        if (!existing[folder]) {
            NSMutableSet *set = [NSMutableSet set];
            NSURL *dirURL = [self.workspaceRoot URLByAppendingPathComponent:folder isDirectory:YES];
            for (NSString *f in [fm contentsOfDirectoryAtPath:dirURL.path error:nil]) {
                [set addObject:f.lowercaseString];
            }
            existing[folder] = set;
        }
        NSString *target = (row.renameApproved ? row.suggestedFilename : row.originalFilename).lowercaseString;
        NSString *key = [NSString stringWithFormat:@"%@::%@", folder.lowercaseString, target];
        counts[key] = @(counts[key].integerValue + 1);
    }
    for (CKBatchRow *row in self.rows) {
        if (row.securityBlocked) {
            row.conflict = NO;
            row.statusText = @"Needs security review";
            continue;
        }
        if (row.reviewBlocked) {
            row.conflict = NO;
            row.statusText = @"Needs review";
            continue;
        }
        NSString *folder = row.destinationFolderName;
        NSString *target = (row.renameApproved ? row.suggestedFilename : row.originalFilename).lowercaseString;
        NSString *key = [NSString stringWithFormat:@"%@::%@", folder.lowercaseString, target];
        BOOL existsOnDisk = [existing[folder] containsObject:target];
        BOOL dupInBatch = counts[key].integerValue > 1;
        row.conflict = (existsOnDisk || dupInBatch);
        if (row.conflict) {
            row.statusText = existsOnDisk ? @"Conflict (exists)" : @"Conflict (duplicate)";
        } else {
            row.statusText = row.moveApproved ? @"Approved" : @"Ready";
        }
    }
}

- (void)approveSelectedClicked:(id)sender {
    (void)sender;
    NSIndexSet *sel = self.tableView.selectedRowIndexes;
    [sel enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop) {
        (void)stop;
        if (idx >= self.rows.count) return;
        CKBatchRow *r = self.rows[idx];
        if (!r.reviewBlocked && !r.securityBlocked) r.moveApproved = YES;
    }];
    [self recomputeConflicts];
    [self.tableView reloadData];
}

- (void)rejectSelectedClicked:(id)sender {
    (void)sender;
    NSIndexSet *sel = self.tableView.selectedRowIndexes;
    [sel enumerateIndexesUsingBlock:^(NSUInteger idx, BOOL *stop) {
        (void)stop;
        if (idx >= self.rows.count) return;
        CKBatchRow *r = self.rows[idx];
        r.moveApproved = NO;
        r.renameApproved = NO;
    }];
    [self recomputeConflicts];
    [self.tableView reloadData];
}

- (NSArray<CKOperationResult *> *)applyApprovedBatchWithoutAlert {
    if (self.busy || !self.workspaceRoot) return @[];
    NSString *secReason = nil;
    if (self.securityPreflight && !self.securityPreflight(&secReason)) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Execution refused (security preflight): %@", secReason ?: @"failed"];
        return @[];
    }
    [self recomputeConflicts];
    NSMutableArray<CKPlannedOperation *> *plan = [NSMutableArray array];
    for (CKBatchRow *r in self.rows) {
        CKPlannedOperation *op = [[CKPlannedOperation alloc] init];
        op.opID = r.opID;
        op.originalPath = r.originalPath;
        op.originalFilename = r.originalFilename;
        op.category = r.category;
        op.destinationDir = [self.workspaceRoot URLByAppendingPathComponent:r.destinationFolderName isDirectory:YES].path;
        op.suggestedFilename = r.suggestedFilename;
        op.moveApproved = r.moveApproved && !r.reviewBlocked && !r.securityBlocked && !r.conflict;
        op.renameApproved = r.renameApproved && r.moveApproved && !r.reviewBlocked && !r.securityBlocked;
        op.sourceSHA256 = r.sourceSHA256;
        op.sourceSize = r.sourceSize;
        op.sourceInode = r.sourceInode;
        [plan addObject:op];
    }
    NSArray<CKOperationResult *> *results = CKExecuteApprovedBatch(plan, self.workspaceRoot, self.journalURL, ^BOOL{
        @synchronized (self) { return self.cancelled; }
    });
    for (NSUInteger i = 0; i < results.count && i < self.rows.count; i++) {
        CKOperationResult *res = results[i];
        CKBatchRow *row = self.rows[i];
        row.statusText = res.status;
        if (res.success && [res.status isEqual:@"completed"] && res.finalPath) {
            row.explanation = [NSString stringWithFormat:@"Applied -> %@", res.finalPath.lastPathComponent];
        } else if (!res.success) {
            row.explanation = res.message;
        }
    }
    [self.tableView reloadData];
    return results;
}

- (void)applyApprovedClicked:(id)sender {
    (void)sender;
    NSUInteger moveCount = 0, renameCount = 0;
    for (CKBatchRow *r in self.rows) {
        if (r.moveApproved && !r.reviewBlocked && !r.securityBlocked && !r.conflict) {
            moveCount++;
            if (r.renameApproved) renameCount++;
        }
    }
    if (moveCount == 0) {
        self.statusLabel.stringValue = @"No eligible approved files to move (review/security/conflict items are skipped).";
        return;
    }
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Apply approved synthetic batch?";
    alert.informativeText = [NSString stringWithFormat:
        @"Approved moves: %lu (including %lu rename(s)).\nOperations are restricted to the disposable sandbox workspace and use atomic no-overwrite moves.",
        (unsigned long)moveCount, (unsigned long)renameCount];
    [alert addButtonWithTitle:@"Apply"];
    [alert addButtonWithTitle:@"Cancel"];
    if ([alert runModal] != NSAlertFirstButtonReturn) return;
    NSArray<CKOperationResult *> *results = [self applyApprovedBatchWithoutAlert];
    NSUInteger ok = 0, fail = 0;
    for (CKOperationResult *r in results) {
        if ([r.status isEqual:@"completed"]) ok++;
        else if (!r.success) fail++;
    }
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Batch complete: %lu moved, %lu failed/refused.", (unsigned long)ok, (unsigned long)fail];
}

- (CKOperationResult *)undoLastOperation {
    if (self.busy || !self.workspaceRoot) return [[CKOperationResult alloc] init];
    CKOperationResult *r = CKUndoLastOperation(self.workspaceRoot, self.journalURL);
    self.statusLabel.stringValue = r.message;
    return r;
}

- (NSArray<CKOperationResult *> *)undoLastBatch {
    if (self.busy || !self.workspaceRoot) return @[];
    NSArray<CKOperationResult *> *res = CKUndoLastBatch(self.workspaceRoot, self.journalURL);
    NSUInteger undone = 0;
    for (CKOperationResult *r in res) if (r.success) undone++;
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Undo Last Batch: %lu/%lu restored.", (unsigned long)undone, (unsigned long)res.count];
    return res;
}

- (void)undoLastOpClicked:(id)sender {
    (void)sender;
    (void)[self undoLastOperation];
}

- (void)undoLastBatchClicked:(id)sender {
    (void)sender;
    (void)[self undoLastBatch];
}

- (NSString *)formattedHistory {
    BOOL corrupted = NO;
    NSString *err = nil;
    NSArray<NSDictionary *> *entries = CKLoadOperationJournalStrict(self.journalURL, &corrupted, &err);
    if (!entries || corrupted) {
        return [NSString stringWithFormat:@"Journal corrupted (fail-closed): %@", err ?: @"unreadable"];
    }
    if (entries.count == 0) return @"No file operations recorded yet.";
    NSMutableString *out = [NSMutableString string];
    for (NSDictionary *e in [entries reverseObjectEnumerator]) {
        [out appendFormat:@"[%@] %@ -> %@%@\n",
         e[@"status"] ?: @"unknown",
         [e[@"original_path"] lastPathComponent] ?: @"?",
         [e[@"destination_path"] lastPathComponent] ?: @"?",
         e[@"recovery_note"] ? [NSString stringWithFormat:@" (%@)", e[@"recovery_note"]] : @""];
    }
    return out;
}

- (void)showHistoryClicked:(id)sender {
    (void)sender;
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = @"Synthetic Operation History";
    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 560, 260)];
    sv.hasVerticalScroller = YES;
    sv.borderType = NSBezelBorder;
    NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, 540, 250)];
    tv.editable = NO;
    tv.string = [self formattedHistory];
    sv.documentView = tv;
    alert.accessoryView = sv;
    [alert addButtonWithTitle:@"Close"];
    [alert runModal];
}

#pragma mark - NSTableViewDataSource / Delegate

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView;
    return (NSInteger)self.rows.count;
}

- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)rowIndex {
    (void)tableView;
    if (rowIndex < 0 || rowIndex >= (NSInteger)self.rows.count) return nil;
    CKBatchRow *r = self.rows[(NSUInteger)rowIndex];
    NSString *ident = tableColumn.identifier;

    if ([ident isEqual:@"move"] || [ident isEqual:@"rename"]) {
        NSButton *cb = [NSButton checkboxWithTitle:@"" target:self action:[ident isEqual:@"move"] ? @selector(rowMoveToggled:) : @selector(rowRenameToggled:)];
        cb.tag = rowIndex;
        BOOL isMove = [ident isEqual:@"move"];
        cb.state = (isMove ? r.moveApproved : r.renameApproved) ? NSControlStateValueOn : NSControlStateValueOff;
        cb.enabled = isMove ? (!r.reviewBlocked && !r.securityBlocked)
                            : (!r.reviewBlocked && !r.securityBlocked && r.moveApproved);
        return cb;
    }
    if ([ident isEqual:@"destination"]) {
        NSPopUpButton *pop = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(0, 0, 130, 22) pullsDown:NO];
        [pop addItemsWithTitles:CKBatchAllowedFolders()];
        if ([CKBatchAllowedFolders() containsObject:r.destinationFolderName]) {
            [pop selectItemWithTitle:r.destinationFolderName];
        }
        pop.tag = rowIndex;
        pop.enabled = !r.securityBlocked;
        pop.target = self;
        pop.action = @selector(rowDestinationChanged:);
        return pop;
    }
    if ([ident isEqual:@"suggested"]) {
        NSTextField *tf = [NSTextField textFieldWithString:r.suggestedFilename];
        tf.tag = rowIndex;
        tf.editable = !r.securityBlocked;
        tf.bordered = NO;
        tf.drawsBackground = NO;
        tf.target = self;
        tf.action = @selector(rowFilenameEdited:);
        return tf;
    }

    NSString *val = @"";
    if ([ident isEqual:@"original"]) val = r.originalFilename;
    else if ([ident isEqual:@"category"]) val = r.category;
    else if ([ident isEqual:@"status"]) val = r.statusText;
    else if ([ident isEqual:@"reason"]) val = r.explanation;
    NSTextField *lbl = [NSTextField labelWithString:val ?: @""];
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    lbl.toolTip = val;
    if (r.securityBlocked) lbl.textColor = NSColor.systemRedColor;
    else if (r.conflict) lbl.textColor = NSColor.systemOrangeColor;
    return lbl;
}

- (void)rowMoveToggled:(NSButton *)sender {
    if (self.busy) return;
    NSInteger idx = sender.tag;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKBatchRow *r = self.rows[(NSUInteger)idx];
    if (r.reviewBlocked || r.securityBlocked) { r.moveApproved = NO; return; }
    r.moveApproved = (sender.state == NSControlStateValueOn);
    if (!r.moveApproved) r.renameApproved = NO;
    [self recomputeConflicts];
    [self.tableView reloadData];
}

- (void)rowRenameToggled:(NSButton *)sender {
    if (self.busy) return;
    NSInteger idx = sender.tag;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKBatchRow *r = self.rows[(NSUInteger)idx];
    if (r.reviewBlocked || r.securityBlocked || !r.moveApproved) { r.renameApproved = NO; return; }
    r.renameApproved = (sender.state == NSControlStateValueOn);
    [self recomputeConflicts];
    [self.tableView reloadData];
}

- (void)rowDestinationChanged:(NSPopUpButton *)sender {
    if (self.busy) return;
    NSInteger idx = sender.tag;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKBatchRow *r = self.rows[(NSUInteger)idx];
    if (r.securityBlocked) return;
    NSString *choice = sender.titleOfSelectedItem;
    if (![CKBatchAllowedFolders() containsObject:choice]) return;
    r.destinationFolderName = choice;
    if ([choice isEqual:@"Needs review"] || [choice isEqual:@"Needs security review"]) {
        r.reviewBlocked = YES;
        r.moveApproved = NO;
        r.renameApproved = NO;
    } else {
        r.reviewBlocked = NO;
    }
    [self recomputeConflicts];
    [self.tableView reloadData];
    if (self.promptToRememberCorrections && self.rulesURL && !r.reviewBlocked) {
        [self maybeOfferRememberRuleForRow:r destination:choice];
    }
}

- (void)maybeOfferRememberRuleForRow:(CKBatchRow *)r destination:(NSString *)dest {
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"Remember this organization preference?";
    a.informativeText = [NSString stringWithFormat:
        @"You changed the destination for '%@' (.%@) to '%@'.\nApply only to this file, or save an explicit local rule for .%@ files matching '%@'?",
        r.originalFilename, r.sourceExtension, dest, r.sourceExtension,
        r.originalFilename.stringByDeletingPathExtension ?: r.originalFilename];
    [a addButtonWithTitle:@"Apply only to this file"];
    [a addButtonWithTitle:@"Save as local rule"];
    if ([a runModal] != NSAlertSecondButtonReturn) return;
    CKUserRule *rule = [[CKUserRule alloc] init];
    rule.ruleID = [NSUUID UUID].UUIDString;
    rule.name = [NSString stringWithFormat:@"%@ -> %@", r.sourceExtension.uppercaseString ?: @"DOC", dest];
    rule.enabled = YES;
    rule.matchExtension = r.sourceExtension ?: @"";
    rule.matchFilenameContains = r.originalFilename.stringByDeletingPathExtension ?: @"";
    rule.matchKeyword = @"";
    rule.targetCategory = r.category.length > 0 ? r.category : @"Custom";
    rule.targetFolder = dest;
    rule.filenameStyle = @"preserve";
    rule.preserveName = YES;
    rule.useYearMonth = NO;
    rule.alwaysReview = NO;
    NSString *err = nil;
    if (!CKValidateRule(rule, &err)) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Rule not saved: %@", err ?: @"invalid"];
        return;
    }
    NSMutableArray *all = [(self.userRules ?: @[]) mutableCopy];
    [all addObject:rule];
    if (CKSaveUserRules(all, self.rulesURL, &err)) {
        self.userRules = all;
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Saved explicit rule '%@'.", rule.name];
    } else {
        self.statusLabel.stringValue = err ?: @"Could not save rule.";
    }
}

- (void)rowFilenameEdited:(NSTextField *)sender {
    if (self.busy) return;
    NSInteger idx = sender.tag;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKBatchRow *r = self.rows[(NSUInteger)idx];
    NSString *edited = [sender.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (!CKBatchSafeBasename(edited, r.sourceExtension)) {
        sender.stringValue = r.suggestedFilename;
        self.statusLabel.stringValue = @"Rejected unsafe edited filename (must keep extension, no slashes or '..').";
        return;
    }
    r.suggestedFilename = edited;
    r.renameSuggested = ![edited.lowercaseString isEqual:r.originalFilename.lowercaseString];
    [self recomputeConflicts];
    [self.tableView reloadData];
}

- (void)windowWillClose:(NSNotification *)notification {
    (void)notification;
    [self cancelCurrentWork];
}

@end
