/*
 * CursorKittyFileOrganizer — Separate Sandboxed Controlled File Organizer (v0.9)
 *
 * Entitlements ONLY:
 *   - com.apple.security.app-sandbox = true
 *   - com.apple.security.files.user-selected.read-write = true
 *
 * Zero network entitlements, zero LLM integration, zero XPC services,
 * zero shell execution. Unified file/folder discovery (TXT/CSV/JSON as data).
 */
#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <dirent.h>
#import <errno.h>
#import <fcntl.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <unistd.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>

#import "file_ops.h"
#import "folder_mapping.h"
#import "hybrid_classifier.h"

static const NSUInteger CKMaxProposalCount = 64;
static const NSUInteger CKMaxDocFileBytes = 64 * 1024;

static NSSet<NSString *> *CKAllowedExtensions(void) {
    return [NSSet setWithArray:@[@"txt", @"csv", @"json"]];
}

static BOOL CKIsConsistentCatFolder(NSString *cat, NSString *folder) {
    NSDictionary<NSString *, NSSet<NSString *> *> *map = @{
        @"Academic": [NSSet setWithArray:@[@"Study / Research"]],
        @"Finance": [NSSet setWithArray:@[@"Finance"]],
        @"Travel": [NSSet setWithArray:@[@"Travel"]],
        @"Work": [NSSet setWithArray:@[@"Career", @"Work"]],
        @"Personal": [NSSet setWithArray:@[@"Personal"]],
        @"Other": [NSSet setWithArray:@[@"Other"]],
        @"Needs review": [NSSet setWithArray:@[@"Needs review"]],
    };
    NSSet *allowed = map[cat];
    return allowed != nil && [allowed containsObject:folder];
}

static BOOL CKIsBroadOrSystemDirectory(NSString *path) {
    if (!path.length) return YES;
    NSString *std = path.stringByStandardizingPath;
    NSSet *bannedExact = [NSSet setWithArray:@[
        @"/", @"/Users", @"/System", @"/Library", @"/Applications",
        @"/private", @"/var", @"/usr", @"/bin", @"/sbin", @"/etc", @"/tmp", @"/private/tmp",
    ]];
    if ([bannedExact containsObject:std]) return YES;
    for (NSString *prefix in @[@"/System/", @"/usr/", @"/bin/", @"/sbin/", @"/etc/"]) {
        if ([std hasPrefix:prefix]) return YES;
    }
    NSString *home = NSHomeDirectory().stringByStandardizingPath;
    if ([std isEqual:home]) return YES;
    for (NSString *sub in @[@"Desktop", @"Documents", @"Downloads", @"Library", @"Pictures", @"Movies", @"Music"]) {
        if ([std isEqual:[home stringByAppendingPathComponent:sub]]) return YES;
    }
    return NO;
}

static BOOL CKIsVerifiedDisposableWorkspace(NSURL *workspaceURL, NSString **reasonOut) {
    if (!workspaceURL || !workspaceURL.isFileURL) {
        if (reasonOut) *reasonOut = @"Invalid workspace URL.";
        return NO;
    }
    NSString *path = workspaceURL.path;
    if (CKIsBroadOrSystemDirectory(path) || !CKIsConfidentlyLocalPath(path) || CKPathHasSymlinkComponent(path)) {
        if (reasonOut) *reasonOut = @"Workspace must be a non-cloud, non-symlink, non-system local directory.";
        return NO;
    }
    // Require explicit disposable-workspace marker file (single-link regular file, no folder-name heuristic).
    // Note: this marker designates workspace intent only; it does NOT prove document contents are synthetic.
    NSURL *marker = [workspaceURL URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"];
    struct stat mst;
    if (lstat(marker.path.fileSystemRepresentation, &mst) == 0 && S_ISREG(mst.st_mode) && mst.st_nlink == 1) {
        return YES;
    }
    if (reasonOut) {
        *reasonOut = @"Workspace not designated as disposable. Create a regular file named '.cursorkitty-disposable-workspace' inside the dedicated test folder.";
    }
    return NO;
}

static const char *CKOrgProbeStatus(int ok, int err) {
    if (ok) return "ALLOWED";
    if (err == EPERM || err == EACCES) return "DENIED";
    return "ERROR";
}

static const char *CKOrgProbeNetwork(int family, int type, int port, int server) {
    int fd = socket(family, type, 0);
    if (fd < 0) return CKOrgProbeStatus(0, errno);
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    socklen_t len = 0;
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&storage;
        a->sin_len = sizeof(*a); a->sin_family = AF_INET;
        a->sin_port = htons((uint16_t)port);
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        len = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
        a->sin6_len = sizeof(*a); a->sin6_family = AF_INET6;
        a->sin6_port = htons((uint16_t)port);
        a->sin6_addr = in6addr_loopback;
        len = sizeof(*a);
    }
    int rc = -1;
    if (server) {
        rc = bind(fd, (struct sockaddr *)&storage, len);
        if (rc == 0 && type == SOCK_STREAM) rc = listen(fd, 1);
    } else if (type == SOCK_STREAM) {
        rc = connect(fd, (struct sockaddr *)&storage, len);
    } else {
        rc = (int)sendto(fd, "X", 1, 0, (struct sockaddr *)&storage, len);
    }
    int e = errno;
    close(fd);
    return CKOrgProbeStatus(rc >= 0, e);
}

static NSDictionary<NSString *, NSString *> *CKOrgNetworkChecks(void) {
    return @{
        @"tcp4_out": @(CKOrgProbeNetwork(AF_INET, SOCK_STREAM, 1, 0)),
        @"udp4_out": @(CKOrgProbeNetwork(AF_INET, SOCK_DGRAM, 1, 0)),
        @"tcp6_out": @(CKOrgProbeNetwork(AF_INET6, SOCK_STREAM, 1, 0)),
        @"udp6_out": @(CKOrgProbeNetwork(AF_INET6, SOCK_DGRAM, 1, 0)),
        @"tcp4_listen": @(CKOrgProbeNetwork(AF_INET, SOCK_STREAM, 0, 1)),
        @"udp4_bind": @(CKOrgProbeNetwork(AF_INET, SOCK_DGRAM, 0, 1)),
        @"tcp6_listen": @(CKOrgProbeNetwork(AF_INET6, SOCK_STREAM, 0, 1)),
        @"udp6_bind": @(CKOrgProbeNetwork(AF_INET6, SOCK_DGRAM, 0, 1)),
    };
}

static BOOL CKOrgAllNetworkDenied(NSDictionary *checks) {
    for (NSString *k in @[@"tcp4_out", @"udp4_out", @"tcp6_out", @"udp6_out",
                          @"tcp4_listen", @"udp4_bind", @"tcp6_listen", @"udp6_bind"]) {
        if (![checks[k] isEqual:@"DENIED"]) return NO;
    }
    return YES;
}

static NSURL *CKOrgAppSupportDir(void) {
    NSURL *base = [[NSFileManager defaultManager] URLForDirectory:NSApplicationSupportDirectory
                                                         inDomain:NSUserDomainMask
                                                appropriateForURL:nil
                                                           create:YES
                                                            error:nil];
    NSURL *dir = [base URLByAppendingPathComponent:@"CursorKittyFileOrganizer" isDirectory:YES];
    [[NSFileManager defaultManager] createDirectoryAtURL:dir
                             withIntermediateDirectories:YES
                                              attributes:@{NSFilePosixPermissions: @0700}
                                                   error:nil];
    return dir;
}

static NSData *CKReadBoundedFileSingleFD(NSURL *url, NSUInteger maxBytes, NSString **errorOut) {
    if (!url || !url.isFileURL) {
        if (errorOut) *errorOut = @"Invalid file URL.";
        return nil;
    }
    errno = 0;
    int fd = open(url.path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int e = errno;
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"Could not open file safely (errno=%d: %s).", e, strerror(e)];
        }
        return nil;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1) {
        close(fd);
        if (errorOut) *errorOut = @"Refused: not a single-link regular file (symlink/hardlink/special file rejected).";
        return nil;
    }
    if (st.st_size <= 0 || (uint64_t)st.st_size > maxBytes) {
        close(fd);
        if (errorOut) *errorOut = @"Refused before reading: file is empty or exceeds 64 KiB limit.";
        return nil;
    }
    NSMutableData *buf = [NSMutableData dataWithCapacity:(NSUInteger)st.st_size];
    uint8_t chunk[8192];
    ssize_t n;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if (buf.length + (NSUInteger)n > maxBytes) {
            close(fd);
            if (errorOut) *errorOut = @"Refused: file grew past 64 KiB limit during read.";
            return nil;
        }
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    close(fd);
    if (n < 0) {
        if (errorOut) *errorOut = @"Read error on file descriptor.";
        return nil;
    }
    return [buf copy];
}

static BOOL CKIsSafeProposalName(NSString *name) {
    if (![name isKindOfClass:NSString.class] || name.length == 0 || name.length > 120) return NO;
    if ([name hasPrefix:@"."] || [name isEqual:@"."] || [name isEqual:@".."]) return NO;
    if ([name containsString:@"/"] || [name containsString:@"\\"] || [name containsString:@":"]) return NO;
    return [name rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location == NSNotFound;
}

static NSArray<NSString *> *CKApprovedDestinationFolders(void) {
    return @[@"Study / Research", @"Finance", @"Travel", @"Career", @"Work", @"Personal", @"Other", @"Needs review"];
}

static NSString *CKCategoryForDestinationFolder(NSString *folder) {
    if ([folder isEqual:@"Study / Research"]) return @"Academic";
    if ([folder isEqual:@"Finance"]) return @"Finance";
    if ([folder isEqual:@"Travel"]) return @"Travel";
    if ([folder isEqual:@"Career"] || [folder isEqual:@"Work"]) return @"Work";
    if ([folder isEqual:@"Personal"]) return @"Personal";
    if ([folder isEqual:@"Other"]) return @"Other";
    return @"Needs review";
}

@interface CKOrgRow : NSObject
@property(nonatomic, copy) NSString *opID;
@property(nonatomic, copy) NSString *originalFilename;
@property(nonatomic, copy) NSString *proposedFilename;
@property(nonatomic, copy) NSString *sourcePath;
@property(nonatomic, copy) NSString *relativeSourcePath;
@property(nonatomic, copy) NSString *destinationFolder;
@property(nonatomic, copy, nullable) NSString *actualFinalName;
@property(nonatomic, copy, nullable) NSString *actualFinalDest;
@property(nonatomic, copy) NSString *category;
@property(nonatomic, copy) NSString *reason;
@property(nonatomic, copy) NSString *status;
@property(nonatomic) BOOL moveApproved;
@property(nonatomic) BOOL renameApproved;
@property(nonatomic) BOOL securityBlocked;  // Genuine security/filesystem/validation failure — blocks all overrides & approvals.
@property(nonatomic) BOOL needsReview;      // Uncertain classification — allows manual override & explicit review.
@property(nonatomic) BOOL blocked;          // Kept synchronized with securityBlocked for legacy callers.
@property(nonatomic, copy) NSString *sha256;
@property(nonatomic) uint64_t fileSize;
@property(nonatomic) uint64_t inode;
@end

@implementation CKOrgRow
@end

static void CKCountRowStatuses(NSArray<CKOrgRow *> *rows,
                               NSUInteger *readyOut,
                               NSUInteger *reviewOut,
                               NSUInteger *blockedOut) {
    NSUInteger ready = 0, review = 0, blocked = 0;
    for (CKOrgRow *r in rows) {
        if (r.securityBlocked) blocked++;
        else if (r.needsReview) review++;
        else ready++;
    }
    if (readyOut) *readyOut = ready;
    if (reviewOut) *reviewOut = review;
    if (blockedOut) *blockedOut = blocked;
}

static BOOL CKIsNoOpRename(CKOrgRow *r) {
    if (!r) return YES;
    return [r.proposedFilename isEqual:r.originalFilename];
}

static BOOL CKIsNoOpMove(CKOrgRow *r, NSURL * _Nullable workspaceURL) {
    if (!r || [r.destinationFolder isEqual:@"Needs review"]) return YES;
    if (!workspaceURL) return NO;
    NSString *curParent = r.sourcePath.stringByDeletingLastPathComponent.stringByStandardizingPath;
    NSString *targetDir = [workspaceURL URLByAppendingPathComponent:r.destinationFolder isDirectory:YES].path.stringByStandardizingPath;
    return [curParent isEqual:targetDir];
}

static BOOL CKValidateGeneratedProposal(CKOrgRow *row, NSURL * _Nullable workspaceURL, NSString **errorOut) {
    if (!row) {
        if (errorOut) *errorOut = @"Invalid proposal.";
        return NO;
    }
    NSString *orig = row.originalFilename ?: @"";
    NSString *prop = row.proposedFilename ?: @"";
    NSString *dest = row.destinationFolder ?: @"";
    NSString *cat = row.category ?: @"";
    NSString *origExt = orig.pathExtension.lowercaseString;
    NSString *propExt = prop.pathExtension.lowercaseString;
    if (!CKIsSafeProposalName(orig) || !CKIsSafeProposalName(prop)) {
        if (errorOut) *errorOut = @"Unsafe original or suggested filename rejected.";
        return NO;
    }
    if (![CKAllowedExtensions() containsObject:origExt] || ![origExt isEqual:propExt]) {
        if (errorOut) *errorOut = @"Suggested filename did not preserve an allowed file extension.";
        return NO;
    }
    if (!CKIsConsistentCatFolder(cat, dest)) {
        if (errorOut) *errorOut = @"Category and destination folder are inconsistent.";
        return NO;
    }
    // Check workspace containment only when a workspace URL is already authorized.
    if (workspaceURL && workspaceURL.isFileURL && ![cat isEqual:@"Needs review"]) {
        NSString *wsStd = workspaceURL.path.stringByStandardizingPath;
        NSURL *destURL = [workspaceURL URLByAppendingPathComponent:dest isDirectory:YES];
        NSString *destStd = destURL.path.stringByStandardizingPath;
        if (![destStd hasPrefix:[wsStd stringByAppendingString:@"/"]] ||
            CKPathHasSymlinkComponent(destStd)) {
            if (errorOut) *errorOut = @"Destination escapes approved workspace or traverses a symlink.";
            return NO;
        }
    }
    return YES;
}

@interface CKFileOrganizerApp : NSObject <NSApplicationDelegate, NSTableViewDataSource, NSTableViewDelegate>
@property(nonatomic, strong) NSWindow *window;
@property(nonatomic, strong) NSButton *optInCheckbox;
@property(nonatomic, strong) NSButton *chooseWorkspaceBtn;
@property(nonatomic, strong) NSButton *rescanBtn;
@property(nonatomic, strong) NSButton *applyBtn;
@property(nonatomic, strong) NSButton *historyBtn;
@property(nonatomic, strong) NSButton *undoOpBtn;
@property(nonatomic, strong) NSButton *undoBatchBtn;
@property(nonatomic, strong) NSTextField *workspaceLabel;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic, strong) NSTextField *detailLabel;
@property(nonatomic, strong) NSTextField *editNameField;
@property(nonatomic, strong) NSPopUpButton *editDestPopup;
@property(nonatomic, strong) NSButton *saveOverrideBtn;
@property(nonatomic, strong) NSTableView *tableView;
@property(nonatomic, strong) NSMutableArray<CKOrgRow *> *rows;
@property(nonatomic, strong, nullable) NSURL *workspaceURL;
@property(nonatomic) BOOL workspaceScopedAccess;
@property(nonatomic) BOOL selectionIsFiles;
@property(nonatomic, strong, nullable) NSArray<NSURL *> *selectedFileURLs;
@property(nonatomic, strong) NSMutableArray<NSURL *> *selectedFileScopedURLs;
@property(nonatomic, strong) NSURL *journalURL;
@property(nonatomic) BOOL batchExecutedNeedsReload;
@end

@implementation CKFileOrganizerApp

- (instancetype)init {
    self = [super init];
    if (self) {
        _rows = [NSMutableArray array];
        _selectedFileScopedURLs = [NSMutableArray array];
        _journalURL = [CKOrgAppSupportDir() URLByAppendingPathComponent:@"organizer-journal.plist"];
    }
    return self;
}

- (NSUInteger)approvedOperationCount {
    if (![self pilotEnabled] || self.batchExecutedNeedsReload) return 0;
    NSUInteger count = 0;
    for (CKOrgRow *r in self.rows) {
        if (!r.securityBlocked && (r.moveApproved || r.renameApproved)) count++;
    }
    return count;
}

- (void)releaseSelectedFileScopes {
    for (NSURL *u in self.selectedFileScopedURLs) {
        [u stopAccessingSecurityScopedResource];
    }
    [self.selectedFileScopedURLs removeAllObjects];
}

- (void)clearRowsAndReleaseWorkspace {
    [self.rows removeAllObjects];
    self.batchExecutedNeedsReload = NO;
    [self.tableView reloadData];
    [self releaseSelectedFileScopes];
    self.selectedFileURLs = nil;
    self.selectionIsFiles = NO;
    if (self.workspaceScopedAccess && self.workspaceURL) {
        [self.workspaceURL stopAccessingSecurityScopedResource];
        self.workspaceScopedAccess = NO;
    }
    self.workspaceURL = nil;
    [self updateWorkspaceSummary];
    [self updateDetailForSelectedRow];
}

- (void)updateWorkspaceSummary {
    if (!self.workspaceLabel) return;
    if (!self.workspaceURL && !self.selectedFileURLs.count) {
        self.workspaceLabel.stringValue = @"Selection: none • 0 item(s)";
        self.workspaceLabel.toolTip = nil;
    } else if (self.selectionIsFiles) {
        NSUInteger fc = self.selectedFileURLs.count;
        NSString *wsName = self.workspaceURL ? self.workspaceURL.lastPathComponent : @"auth deferred";
        self.workspaceLabel.stringValue = [NSString stringWithFormat:@"Selection: %lu file%@ (%@) • %lu item(s)",
                                           (unsigned long)fc, fc == 1 ? @"" : @"s",
                                           wsName, (unsigned long)self.rows.count];
        self.workspaceLabel.toolTip = self.workspaceURL ? self.workspaceURL.path : @"Workspace write authorization will be requested only when applying or undoing operations.";
    } else {
        self.workspaceLabel.stringValue = [NSString stringWithFormat:@"Folder: %@ • %lu item(s)",
                                           self.workspaceURL.lastPathComponent, (unsigned long)self.rows.count];
        self.workspaceLabel.toolTip = self.workspaceURL.path;
    }
}

- (void)updateControlStates {
    BOOL on = (self.optInCheckbox.state == NSControlStateValueOn);
    BOOL hasWS = (on && self.workspaceURL != nil);
    BOOL hasSelection = (on && (self.workspaceURL != nil || self.selectedFileURLs.count > 0));
    NSUInteger approved = [self approvedOperationCount];
    self.chooseWorkspaceBtn.enabled = on;
    self.rescanBtn.title = @"Rescan Selection";
    self.rescanBtn.enabled = hasSelection;
    // Allow Apply when there are eligible approvals; workspace auth may be requested deferentially.
    self.applyBtn.title = approved > 0
        ? [NSString stringWithFormat:@"Apply %lu Approved…", (unsigned long)approved]
        : @"Apply (0 Approved)";
    self.applyBtn.enabled = (on && approved > 0 && !self.batchExecutedNeedsReload);
    self.undoOpBtn.enabled = hasWS;
    self.undoBatchBtn.enabled = hasWS;
    NSInteger idx = self.tableView ? self.tableView.selectedRow : -1;
    BOOL canEdit = (on && !self.batchExecutedNeedsReload && idx >= 0 && idx < (NSInteger)self.rows.count &&
                    !self.rows[(NSUInteger)idx].securityBlocked);
    self.editNameField.enabled = canEdit;
    self.editDestPopup.enabled = canEdit;
    self.saveOverrideBtn.enabled = canEdit;
}

- (void)updateDetailForSelectedRow {
    if (!self.detailLabel) return;
    NSInteger idx = self.tableView.selectedRow;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) {
        self.detailLabel.stringValue = @"Select a row to inspect its full source path, effective destination, and classification reason.";
        self.detailLabel.toolTip = nil;
        if (self.editNameField) self.editNameField.stringValue = @"";
        [self updateControlStates];
        return;
    }
    CKOrgRow *r = self.rows[(NSUInteger)idx];
    NSString *finalName = r.actualFinalName.length > 0
        ? r.actualFinalName
        : ((r.renameApproved && !r.securityBlocked) ? r.proposedFilename : r.originalFilename);
    NSString *effDest = r.actualFinalDest.length > 0
        ? r.actualFinalDest
        : [self effectiveDestinationForRow:r];
    NSString *secTag = r.securityBlocked ? @"BLOCKED" : (r.needsReview ? @"OK (classification uncertain)" : @"OK");
    NSString *full = [NSString stringWithFormat:
        @"Source: %@   |   Effective destination: %@   |   Final name: %@   |   Status: %@   |   Security: %@\n%@: %@",
        r.sourcePath ?: r.originalFilename, effDest, finalName, r.status, secTag, r.category, r.reason];
    self.detailLabel.stringValue = full;
    self.detailLabel.toolTip = full;
    if (self.editNameField) self.editNameField.stringValue = r.proposedFilename ?: @"";
    if (self.editDestPopup && r.destinationFolder) {
        [self.editDestPopup selectItemWithTitle:r.destinationFolder];
    }
    [self updateControlStates];
}

- (NSString *)effectiveDestinationForRow:(CKOrgRow *)r {
    if (r.securityBlocked) return @"Blocked (security/filesystem)";
    if (!r.moveApproved && !r.renameApproved) {
        return r.needsReview ? @"Needs review (manual override allowed)" : @"— (unchanged)";
    }
    if (r.moveApproved) return r.destinationFolder;
    NSString *parent = r.sourcePath.stringByDeletingLastPathComponent.lastPathComponent;
    return [NSString stringWithFormat:@"%@ (same dir)", parent.length ? parent : @"workspace"];
}

- (NSButton *)makeAutoButton:(NSString *)title action:(SEL)action {
    NSButton *b = [[NSButton alloc] initWithFrame:NSZeroRect];
    b.translatesAutoresizingMaskIntoConstraints = NO;
    b.title = title;
    b.target = self;
    b.action = action;
    b.bezelStyle = NSBezelStyleRounded;
    return b;
}

- (void)installStandardMenus {
    NSMenu *mainMenu = [[NSMenu alloc] init];

    // Application menu (Quit = Cmd+Q).
    NSMenuItem *appItem = [[NSMenuItem alloc] init];
    NSMenu *appMenu = [[NSMenu alloc] initWithTitle:@"CursorKittyFileOrganizer"];
    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit CursorKittyFileOrganizer"
                                                      action:@selector(terminate:)
                                               keyEquivalent:@"q"];
    quitItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    quitItem.target = NSApp;
    [appMenu addItem:quitItem];
    appItem.submenu = appMenu;
    [mainMenu addItem:appItem];

    // File menu (Close Window = Cmd+W).
    NSMenuItem *fileItem = [[NSMenuItem alloc] init];
    NSMenu *fileMenu = [[NSMenu alloc] initWithTitle:@"File"];
    NSMenuItem *closeItem = [[NSMenuItem alloc] initWithTitle:@"Close Window"
                                                       action:@selector(performClose:)
                                                keyEquivalent:@"w"];
    closeItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    closeItem.target = nil;
    [fileMenu addItem:closeItem];
    fileItem.submenu = fileMenu;
    [mainMenu addItem:fileItem];

    // Edit menu (standard responder-chain text actions ONLY; strictly separate from filesystem Undo).
    NSMenuItem *editItem = [[NSMenuItem alloc] init];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];

    NSMenuItem *undoItem = [[NSMenuItem alloc] initWithTitle:@"Undo" action:@selector(undo:) keyEquivalent:@"z"];
    undoItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    undoItem.target = nil;
    [editMenu addItem:undoItem];

    NSMenuItem *redoItem = [[NSMenuItem alloc] initWithTitle:@"Redo" action:@selector(redo:) keyEquivalent:@"Z"];
    redoItem.keyEquivalentModifierMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    redoItem.target = nil;
    [editMenu addItem:redoItem];

    [editMenu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *cutItem = [[NSMenuItem alloc] initWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    cutItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    cutItem.target = nil;
    [editMenu addItem:cutItem];

    NSMenuItem *copyItem = [[NSMenuItem alloc] initWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    copyItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    copyItem.target = nil;
    [editMenu addItem:copyItem];

    NSMenuItem *pasteItem = [[NSMenuItem alloc] initWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    pasteItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    pasteItem.target = nil;
    [editMenu addItem:pasteItem];

    NSMenuItem *selectAllItem = [[NSMenuItem alloc] initWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    selectAllItem.keyEquivalentModifierMask = NSEventModifierFlagCommand;
    selectAllItem.target = nil;
    [editMenu addItem:selectAllItem];

    editItem.submenu = editMenu;
    [mainMenu addItem:editItem];

    NSApp.mainMenu = mainMenu;
}

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    (void)notification;
    [self installStandardMenus];
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 1160, 640)
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable | NSWindowStyleMaskMiniaturizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"CursorKitty Controlled File Organizer (No LLM • No Network • TXT/CSV/JSON)";
    self.window.minSize = NSMakeSize(920, 500);
    NSView *c = self.window.contentView;

    // 1. Opt-in toggle (disabled by default) + workspace summary badge.
    self.optInCheckbox = [NSButton checkboxWithTitle:@"Enable External Disposable Workspace Pilot (TXT/CSV/JSON, no personal documents)"
                                              target:self
                                              action:@selector(optInToggled:)];
    self.optInCheckbox.translatesAutoresizingMaskIntoConstraints = NO;
    self.optInCheckbox.state = NSControlStateValueOff;
    [c addSubview:self.optInCheckbox];

    self.workspaceLabel = [NSTextField labelWithString:@"Selection: none • 0 item(s)"];
    self.workspaceLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.workspaceLabel.textColor = NSColor.secondaryLabelColor;
    self.workspaceLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    self.workspaceLabel.alignment = NSTextAlignmentRight;
    [c addSubview:self.workspaceLabel];

    // 2. Action toolbar row (unified Choose Files or Folder action; Rescan Selection preserves scope).
    self.chooseWorkspaceBtn = [self makeAutoButton:@"Choose Files or Folder…" action:@selector(chooseWorkspace:)];
    self.rescanBtn = [self makeAutoButton:@"Rescan Selection" action:@selector(rescanWorkspace:)];
    [c addSubview:self.chooseWorkspaceBtn];
    [c addSubview:self.rescanBtn];

    // 3. Status bar.
    self.statusLabel = [NSTextField wrappingLabelWithString:@"Pilot disabled by default. No LLM, no network, no automatic deletions, no overwrites."];
    self.statusLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.statusLabel.textColor = NSColor.secondaryLabelColor;
    [c addSubview:self.statusLabel];

    // 4. Flexible NSTableView inside NSScrollView.
    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSZeroRect];
    sv.translatesAutoresizingMaskIntoConstraints = NO;
    sv.hasVerticalScroller = YES;
    sv.hasHorizontalScroller = YES;
    sv.borderType = NSBezelBorder;

    self.tableView = [[NSTableView alloc] initWithFrame:NSZeroRect];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.rowHeight = 26;
    self.tableView.columnAutoresizingStyle = NSTableViewUniformColumnAutoresizingStyle;

    NSArray *cols = @[
        @[@"move", @"Move", @48, @44, @56],
        @[@"rename", @"Rename", @56, @52, @64],
        @[@"original", @"Original File", @145, @110, @320],
        @[@"suggested", @"Suggested Name", @140, @105, @300],
        @[@"final", @"Approved Final", @145, @110, @320],
        @[@"source", @"Source Path", @125, @95, @280],
        @[@"dest", @"Effective Dest", @135, @100, @260],
        @[@"status", @"Status", @96, @82, @130],
        @[@"reason", @"Category / Reason", @210, @140, @600],
    ];
    for (NSArray *spec in cols) {
        NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:spec[0]];
        col.title = spec[1];
        col.width = [spec[2] doubleValue];
        col.minWidth = [spec[3] doubleValue];
        col.maxWidth = [spec[4] doubleValue];
        [self.tableView addTableColumn:col];
    }
    sv.documentView = self.tableView;
    [c addSubview:sv];

    // 5. Details pane for full untruncated paths and reasons (native semantic colors) + manual override controls.
    NSBox *detailBox = [[NSBox alloc] initWithFrame:NSZeroRect];
    detailBox.translatesAutoresizingMaskIntoConstraints = NO;
    detailBox.titlePosition = NSNoTitle;
    detailBox.boxType = NSBoxPrimary;
    detailBox.contentViewMargins = NSMakeSize(10, 6);
    self.detailLabel = [NSTextField wrappingLabelWithString:@"Select a row to inspect its full source path, effective destination, and classification reason."];
    self.detailLabel.translatesAutoresizingMaskIntoConstraints = NO;
    self.detailLabel.font = [NSFont systemFontOfSize:12];
    self.detailLabel.textColor = NSColor.labelColor;
    self.detailLabel.selectable = YES;
    [detailBox.contentView addSubview:self.detailLabel];
    [c addSubview:detailBox];

    NSTextField *editNameLbl = [NSTextField labelWithString:@"Filename:"];
    editNameLbl.translatesAutoresizingMaskIntoConstraints = NO;
    editNameLbl.font = [NSFont systemFontOfSize:11.5];
    self.editNameField = [[NSTextField alloc] initWithFrame:NSZeroRect];
    self.editNameField.translatesAutoresizingMaskIntoConstraints = NO;
    self.editNameField.placeholderString = @"Suggested filename (extension preserved)";
    self.editNameField.enabled = NO;

    NSTextField *editDestLbl = [NSTextField labelWithString:@"Destination:"];
    editDestLbl.translatesAutoresizingMaskIntoConstraints = NO;
    editDestLbl.font = [NSFont systemFontOfSize:11.5];
    self.editDestPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
    self.editDestPopup.translatesAutoresizingMaskIntoConstraints = NO;
    [self.editDestPopup addItemsWithTitles:CKApprovedDestinationFolders()];
    self.editDestPopup.enabled = NO;

    self.saveOverrideBtn = [self makeAutoButton:@"Update Selection" action:@selector(saveManualOverride:)];
    self.saveOverrideBtn.enabled = NO;
    for (NSView *v in @[editNameLbl, self.editNameField, editDestLbl, self.editDestPopup, self.saveOverrideBtn]) {
        [c addSubview:v];
    }

    // 6. Bottom action bar.
    self.applyBtn = [self makeAutoButton:@"Apply (0 Approved)" action:@selector(applyApproved:)];
    self.applyBtn.keyEquivalent = @"\r";
    self.historyBtn = [self makeAutoButton:@"History…" action:@selector(showHistory:)];
    self.undoOpBtn = [self makeAutoButton:@"Undo Last Op…" action:@selector(undoLastOp:)];
    self.undoBatchBtn = [self makeAutoButton:@"Undo Last Batch…" action:@selector(undoLastBatch:)];
    for (NSButton *b in @[self.applyBtn, self.historyBtn, self.undoOpBtn, self.undoBatchBtn]) {
        [c addSubview:b];
    }

    // Auto Layout constraints.
    [NSLayoutConstraint activateConstraints:@[
        [self.optInCheckbox.topAnchor constraintEqualToAnchor:c.topAnchor constant:14],
        [self.optInCheckbox.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [self.workspaceLabel.centerYAnchor constraintEqualToAnchor:self.optInCheckbox.centerYAnchor],
        [self.workspaceLabel.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.optInCheckbox.trailingAnchor constant:12],
        [self.workspaceLabel.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],

        [self.chooseWorkspaceBtn.topAnchor constraintEqualToAnchor:self.optInCheckbox.bottomAnchor constant:10],
        [self.chooseWorkspaceBtn.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [self.rescanBtn.centerYAnchor constraintEqualToAnchor:self.chooseWorkspaceBtn.centerYAnchor],
        [self.rescanBtn.leadingAnchor constraintEqualToAnchor:self.chooseWorkspaceBtn.trailingAnchor constant:8],

        [self.statusLabel.topAnchor constraintEqualToAnchor:self.chooseWorkspaceBtn.bottomAnchor constant:8],
        [self.statusLabel.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [self.statusLabel.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],

        [sv.topAnchor constraintEqualToAnchor:self.statusLabel.bottomAnchor constant:8],
        [sv.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [sv.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [sv.bottomAnchor constraintEqualToAnchor:detailBox.topAnchor constant:-8],

        [detailBox.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [detailBox.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [detailBox.bottomAnchor constraintEqualToAnchor:self.editNameField.topAnchor constant:-8],
        [detailBox.heightAnchor constraintGreaterThanOrEqualToConstant:48],

        [self.detailLabel.topAnchor constraintEqualToAnchor:detailBox.contentView.topAnchor],
        [self.detailLabel.bottomAnchor constraintEqualToAnchor:detailBox.contentView.bottomAnchor],
        [self.detailLabel.leadingAnchor constraintEqualToAnchor:detailBox.contentView.leadingAnchor],
        [self.detailLabel.trailingAnchor constraintEqualToAnchor:detailBox.contentView.trailingAnchor],

        [editNameLbl.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [editNameLbl.centerYAnchor constraintEqualToAnchor:self.editNameField.centerYAnchor],
        [self.editNameField.leadingAnchor constraintEqualToAnchor:editNameLbl.trailingAnchor constant:6],
        [self.editNameField.bottomAnchor constraintEqualToAnchor:self.applyBtn.topAnchor constant:-10],
        [self.editNameField.widthAnchor constraintGreaterThanOrEqualToConstant:220],
        [editDestLbl.leadingAnchor constraintEqualToAnchor:self.editNameField.trailingAnchor constant:12],
        [editDestLbl.centerYAnchor constraintEqualToAnchor:self.editNameField.centerYAnchor],
        [self.editDestPopup.leadingAnchor constraintEqualToAnchor:editDestLbl.trailingAnchor constant:6],
        [self.editDestPopup.centerYAnchor constraintEqualToAnchor:self.editNameField.centerYAnchor],
        [self.editDestPopup.widthAnchor constraintGreaterThanOrEqualToConstant:155],
        [self.saveOverrideBtn.leadingAnchor constraintEqualToAnchor:self.editDestPopup.trailingAnchor constant:10],
        [self.saveOverrideBtn.centerYAnchor constraintEqualToAnchor:self.editNameField.centerYAnchor],
        [self.saveOverrideBtn.trailingAnchor constraintLessThanOrEqualToAnchor:c.trailingAnchor constant:-16],

        [self.applyBtn.leadingAnchor constraintEqualToAnchor:c.leadingAnchor constant:16],
        [self.applyBtn.bottomAnchor constraintEqualToAnchor:c.bottomAnchor constant:-14],

        [self.undoBatchBtn.trailingAnchor constraintEqualToAnchor:c.trailingAnchor constant:-16],
        [self.undoBatchBtn.centerYAnchor constraintEqualToAnchor:self.applyBtn.centerYAnchor],
        [self.undoOpBtn.trailingAnchor constraintEqualToAnchor:self.undoBatchBtn.leadingAnchor constant:-8],
        [self.undoOpBtn.centerYAnchor constraintEqualToAnchor:self.applyBtn.centerYAnchor],
        [self.historyBtn.trailingAnchor constraintEqualToAnchor:self.undoOpBtn.leadingAnchor constant:-8],
        [self.historyBtn.centerYAnchor constraintEqualToAnchor:self.applyBtn.centerYAnchor],
    ]];

    [self updateWorkspaceSummary];
    [self updateControlStates];
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    (void)notification;
    [self clearRowsAndReleaseWorkspace];
}

- (BOOL)pilotEnabled {
    return self.optInCheckbox.state == NSControlStateValueOn;
}

- (void)optInToggled:(id)sender {
    (void)sender;
    if (![self pilotEnabled]) {
        [self clearRowsAndReleaseWorkspace];
        self.statusLabel.stringValue = @"Pilot disabled; approvals cleared and workspace access released.";
    } else {
        self.statusLabel.stringValue = @"Opt-in enabled. Click Choose Files or Folder… to select disposable local TXT/CSV/JSON files or a workspace folder.";
    }
    [self updateControlStates];
}

// Descriptor-relative directory enumeration using fdopendir(dup(dirFd)) + readdir().
// Avoids reopening the directory by path after O_NOFOLLOW verification.
static NSArray<NSString *> *CKReadDirEntriesFromFD(int dirFd, NSError **errorOut) {
    int dupFd = dup(dirFd);
    if (dupFd < 0) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno
                                        userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:strerror(errno)]}];
        }
        return nil;
    }
    DIR *dp = fdopendir(dupFd);
    if (!dp) {
        int e = errno;
        close(dupFd);
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:e
                                        userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:strerror(e)]}];
        }
        return nil;
    }
    NSMutableArray<NSString *> *entries = [NSMutableArray array];
    struct dirent *ent;
    while (YES) {
        errno = 0;
        ent = readdir(dp);
        if (!ent) break;
        if (ent->d_name[0] == '.') continue;
        NSString *name = [NSString stringWithUTF8String:ent->d_name];
        if (name.length > 0) [entries addObject:name];
    }
    int readErr = errno;
    closedir(dp);
    if (readErr != 0) {
        if (errorOut) {
            *errorOut = [NSError errorWithDomain:NSPOSIXErrorDomain code:readErr
                                        userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithUTF8String:strerror(readErr)]}];
        }
        return nil;
    }
    return entries;
}

static BOOL CKURLIsInsideWorkspace(NSURL *fileURL, NSURL *workspaceURL, NSString **relPathOut) {
    if (!fileURL || !workspaceURL || !fileURL.isFileURL || !workspaceURL.isFileURL) return NO;
    NSString *wsStd = workspaceURL.path.stringByStandardizingPath;
    NSString *fStd = fileURL.path.stringByStandardizingPath;
    NSString *prefix = [wsStd stringByAppendingString:@"/"];
    if (![fStd hasPrefix:prefix]) return NO;
    if (CKPathHasSymlinkComponent(fStd)) return NO;
    if (relPathOut) *relPathOut = [fStd substringFromIndex:prefix.length];
    return YES;
}

static BOOL CKReadExactSelectedFileSingleFD(NSURL *fileURL,
                                            NSUInteger maxBytes,
                                            NSData **dataOut,
                                            struct stat *statOut,
                                            NSString **sha256Out,
                                            NSString **errorOut) {
    if (!fileURL || !fileURL.isFileURL) {
        if (errorOut) *errorOut = @"Invalid file URL.";
        return NO;
    }
    NSString *path = fileURL.path;
    if (!CKIsConfidentlyLocalPath(path) || CKPathHasSymlinkComponent(path)) {
        if (errorOut) *errorOut = @"Refused: selected file is not confidently local or traverses a symlink.";
        return NO;
    }
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int e = errno;
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not open file safely (errno=%d: %s).", e, strerror(e)];
        return NO;
    }
    struct stat before;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_nlink != 1) {
        close(fd);
        if (errorOut) *errorOut = @"Refused: not a single-link regular file (symlink/hardlink/special file rejected).";
        return NO;
    }
    if (before.st_size <= 0 || (uint64_t)before.st_size > maxBytes) {
        close(fd);
        if (errorOut) *errorOut = @"Refused before reading: file is empty or exceeds 64 KiB limit.";
        return NO;
    }
    NSMutableData *buf = [NSMutableData dataWithCapacity:(NSUInteger)before.st_size];
    uint8_t chunk[8192];
    ssize_t n;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if (buf.length + (NSUInteger)n > maxBytes) {
            close(fd);
            if (errorOut) *errorOut = @"Refused: file grew past 64 KiB limit during read.";
            return NO;
        }
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    int readErr = errno;
    struct stat after;
    int afterOK = fstat(fd, &after);
    close(fd);
    if (n < 0) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Failed reading file (errno=%d: %s).", readErr, strerror(readErr)];
        return NO;
    }
    if (afterOK != 0 || after.st_ino != before.st_ino || after.st_dev != before.st_dev ||
        after.st_size != before.st_size || after.st_mtimespec.tv_sec != before.st_mtimespec.tv_sec ||
        after.st_mtimespec.tv_nsec != before.st_mtimespec.tv_nsec || after.st_nlink != 1) {
        if (errorOut) *errorOut = @"File identity or modification time changed during intake.";
        return NO;
    }
    if (dataOut) *dataOut = [buf copy];
    if (statOut) *statOut = before;
    if (sha256Out) *sha256Out = CKSHA256OfData(buf) ?: @"";
    return YES;
}

- (BOOL)applyManualOverrideForRow:(CKOrgRow *)r
                         filename:(NSString *)newName
                      destination:(NSString *)newDest
                            error:(NSString **)errorOut {
    if (!r) {
        if (errorOut) *errorOut = @"No row selected.";
        return NO;
    }
    if (r.securityBlocked) {
        if (errorOut) *errorOut = @"Security/filesystem-blocked files cannot be edited or approved.";
        return NO;
    }
    NSString *trimName = [newName stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSString *trimDest = [newDest stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    if (![CKApprovedDestinationFolders() containsObject:trimDest]) {
        if (errorOut) *errorOut = @"Destination must be one of the approved category folders.";
        return NO;
    }
    CKOrgRow *candidate = [[CKOrgRow alloc] init];
    candidate.originalFilename = r.originalFilename;
    candidate.proposedFilename = trimName;
    candidate.destinationFolder = trimDest;
    candidate.category = CKCategoryForDestinationFolder(trimDest);
    NSString *valErr = nil;
    if (!CKValidateGeneratedProposal(candidate, self.workspaceURL, &valErr)) {
        if (errorOut) *errorOut = valErr ?: @"Manual override failed safety validation.";
        return NO;
    }
    NSString *prevName = r.proposedFilename ?: @"";
    NSString *prevDest = r.destinationFolder ?: @"";
    r.proposedFilename = candidate.proposedFilename;
    r.destinationFolder = candidate.destinationFolder;
    r.category = candidate.category;
    r.needsReview = [candidate.destinationFolder isEqual:@"Needs review"];
    r.status = r.needsReview ? @"Needs review" : @"Ready";
    // Clear affected approvals whenever the user manually changes filename or destination,
    // or when the resulting action would be a no-op.
    if (![prevName isEqual:candidate.proposedFilename] || CKIsNoOpRename(r)) {
        r.renameApproved = NO;
    }
    if (![prevDest isEqual:candidate.destinationFolder] || r.needsReview || CKIsNoOpMove(r, self.workspaceURL)) {
        r.moveApproved = NO;
    }
    return YES;
}

- (void)saveManualOverride:(id)sender {
    (void)sender;
    if (![self pilotEnabled] || self.batchExecutedNeedsReload) return;
    NSInteger idx = self.tableView.selectedRow;
    if (idx < 0 || idx >= (NSInteger)self.rows.count) return;
    CKOrgRow *r = self.rows[(NSUInteger)idx];
    NSString *err = nil;
    if (![self applyManualOverrideForRow:r
                               filename:self.editNameField.stringValue ?: @""
                            destination:self.editDestPopup.titleOfSelectedItem ?: @""
                                  error:&err]) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Override rejected: %@", err ?: @"invalid input"];
        return;
    }
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Updated %@ -> %@/%@. Approve Move and/or Rename independently.",
                                    r.originalFilename, r.destinationFolder, r.proposedFilename];
}

- (void)classifyBufferIntoRow:(CKOrgRow *)r
                    workspace:(NSURL * _Nullable)wsURL
                     filename:(NSString *)name
                          ext:(NSString *)ext
                        bytes:(NSData *)srcBytes
                      relPath:(NSString *)relPath
                      absPath:(NSString *)absPath
                      statBuf:(struct stat)st
                       sha256:(NSString *)sha {
    r.relativeSourcePath = relPath;
    r.sourcePath = absPath;
    r.inode = (uint64_t)st.st_ino;
    r.fileSize = (uint64_t)srcBytes.length;
    r.sha256 = sha;

    if (memchr(srcBytes.bytes, '\0', srcBytes.length) != NULL) {
        CKMarkRowUnreadableForReview(r, @"Refused: binary null bytes inside text/CSV/JSON document.");
        return;
    }
    NSString *text = [[NSString alloc] initWithData:srcBytes encoding:NSUTF8StringEncoding];
    if (!text) {
        CKMarkRowUnreadableForReview(r, @"Refused: invalid UTF-8 document encoding.");
        return;
    }

    // JSON is treated STRICTLY as untrusted document text — never parsed as instructions.
    NSString *classExt = [ext isEqual:@"json"] ? @"txt" : ext;
    CKSignalAnalysis *sig = CKAnalyzeSignals(name, text);
    CKClassificationResult *res = CKCombineClassification(name, classExt, text, sig, nil);
    NSString *sugName = res.suggestedFilename;
    if ([ext isEqual:@"json"] && ![sugName.pathExtension.lowercaseString isEqual:@"json"]) {
        sugName = [[sugName stringByDeletingPathExtension] stringByAppendingPathExtension:@"json"];
    }
    r.category = res.category;
    r.destinationFolder = res.suggestedFolder;
    r.proposedFilename = sugName;
    r.reason = [NSString stringWithFormat:@"%@ (rules-only%s): %@", res.decisionSource,
                [ext isEqual:@"json"] ? ", JSON as data" : "", res.summary];

    // Separate classification uncertainty from genuine security/validation failures.
    if ([r.category isEqual:@"Needs security review"]) {
        r.securityBlocked = YES;
        r.needsReview = NO;
        r.blocked = YES;
        r.status = @"Blocked";
        return;
    }
    NSString *valErr = nil;
    if (!CKValidateGeneratedProposal(r, wsURL, &valErr)) {
        CKMarkRowUnreadableForReview(r, valErr ?: @"Generated proposal failed safety validation.");
        return;
    }
    r.securityBlocked = NO;
    r.blocked = NO;
    r.needsReview = ([r.category isEqual:@"Needs review"] || [r.destinationFolder isEqual:@"Needs review"]);
    r.status = r.needsReview ? @"Needs review" : @"Ready";
}

- (void)chooseWorkspace:(id)sender {
    (void)sender;
    if (![self pilotEnabled]) return;
    NSOpenPanel *p = [NSOpenPanel openPanel];
    p.title = @"Choose disposable local TXT/CSV/JSON file(s) or workspace folder";
    p.canChooseDirectories = YES;
    p.canChooseFiles = YES;
    p.allowsMultipleSelection = YES;
    if ([p runModal] != NSModalResponseOK || p.URLs.count == 0) return;

    NSMutableArray<NSURL *> *dirs = [NSMutableArray array];
    NSMutableArray<NSURL *> *files = [NSMutableArray array];
    for (NSURL *u in p.URLs) {
        NSNumber *isDir = nil;
        BOOL ok = [u getResourceValue:&isDir forKey:NSURLIsDirectoryKey error:nil];
        if (!ok) {
            struct stat st;
            if (lstat(u.path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) {
                [dirs addObject:u];
            } else {
                [files addObject:u];
            }
        } else if (isDir.boolValue) {
            [dirs addObject:u];
        } else {
            [files addObject:u];
        }
    }

    if (dirs.count > 0 && files.count > 0) {
        self.statusLabel.stringValue = @"Selection rejected: choose either a single folder OR individual files, not both together.";
        return;
    }
    if (dirs.count > 1) {
        self.statusLabel.stringValue = @"Selection rejected: only one workspace folder may be selected at a time.";
        return;
    }

    if (dirs.count == 1) {
        NSURL *dirURL = dirs.firstObject;
        NSString *wsReason = nil;
        if (!CKIsVerifiedDisposableWorkspace(dirURL, &wsReason)) {
            self.statusLabel.stringValue = [NSString stringWithFormat:@"Rejected: %@", wsReason ?: @"unverified workspace"];
            return;
        }
        [self clearRowsAndReleaseWorkspace];
        self.selectionIsFiles = NO;
        self.selectedFileURLs = nil;
        self.workspaceURL = dirURL;
        self.workspaceScopedAccess = [dirURL startAccessingSecurityScopedResource];
        [self discoverAndClassifyWorkspace:self.workspaceURL];
        return;
    }

    // Individual file selection (single or multiple):
    // Analyze immediately using explicit file-selection permission ONLY.
    // Do NOT require a separate workspace folder selection before analysis.
    // Workspace write authorization is deferred until Apply/Undo.
    NSURL *keepWS = self.workspaceURL;
    if (keepWS && CKIsVerifiedDisposableWorkspace(keepWS, nil)) {
        for (NSURL *fu in files) {
            if (!CKURLIsInsideWorkspace(fu, keepWS, nil)) { keepWS = nil; break; }
        }
    } else {
        keepWS = nil;
    }
    [self.rows removeAllObjects];
    self.batchExecutedNeedsReload = NO;
    [self releaseSelectedFileScopes];
    if (!keepWS && self.workspaceScopedAccess && self.workspaceURL) {
        [self.workspaceURL stopAccessingSecurityScopedResource];
        self.workspaceScopedAccess = NO;
        self.workspaceURL = nil;
    }
    self.selectionIsFiles = YES;
    self.selectedFileURLs = [files copy];
    for (NSURL *fu in self.selectedFileURLs) {
        if ([fu startAccessingSecurityScopedResource]) {
            [self.selectedFileScopedURLs addObject:fu];
        }
    }
    [self discoverAndClassifySelectedFiles:self.selectedFileURLs workspace:self.workspaceURL];
}

- (void)rescanWorkspace:(id)sender {
    (void)sender;
    if (![self pilotEnabled]) return;
    if (self.selectionIsFiles && self.selectedFileURLs.count > 0) {
        [self discoverAndClassifySelectedFiles:self.selectedFileURLs workspace:self.workspaceURL];
    } else if (self.workspaceURL) {
        [self discoverAndClassifyWorkspace:self.workspaceURL];
    }
}

- (void)discoverAndClassifySelectedFiles:(NSArray<NSURL *> *)fileURLs workspace:(NSURL * _Nullable)wsURL {
    [self.rows removeAllObjects];
    self.batchExecutedNeedsReload = NO;
    self.selectionIsFiles = YES;
    self.selectedFileURLs = [fileURLs copy];
    if (!fileURLs.count) {
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        [self updateDetailForSelectedRow];
        return;
    }

    NSURL *verifiedWS = nil;
    if (wsURL && CKIsVerifiedDisposableWorkspace(wsURL, nil)) {
        verifiedWS = wsURL;
    }

    NSArray<NSURL *> *sorted = [fileURLs sortedArrayUsingComparator:^NSComparisonResult(NSURL *a, NSURL *b) {
        return [(a.lastPathComponent ?: @"") compare:(b.lastPathComponent ?: @"")];
    }];
    NSUInteger omittedCount = (sorted.count > CKMaxProposalCount) ? (sorted.count - CKMaxProposalCount) : 0;

    for (NSURL *fileURL in sorted) {
        if (self.rows.count >= CKMaxProposalCount) break;
        NSString *name = fileURL.lastPathComponent ?: @"";
        CKOrgRow *r = [[CKOrgRow alloc] init];
        r.opID = [NSUUID UUID].UUIDString;
        r.originalFilename = name;
        r.proposedFilename = name;
        r.relativeSourcePath = name;
        r.sourcePath = fileURL.path ?: name;
        r.moveApproved = NO;
        r.renameApproved = NO;

        NSString *relPath = name;
        if (verifiedWS) {
            NSString *rel = nil;
            if (!CKURLIsInsideWorkspace(fileURL, verifiedWS, &rel)) {
                CKMarkRowUnreadableForReview(r, @"Refused: selected file is outside the authorized disposable workspace or traverses a symlink.");
                [self.rows addObject:r];
                continue;
            }
            relPath = rel;
        }
        r.relativeSourcePath = relPath;

        NSString *ext = (name.pathExtension ?: @"").lowercaseString;
        if (!CKIsSafeProposalName(name) || ![CKAllowedExtensions() containsObject:ext]) {
            CKMarkRowUnreadableForReview(r, [NSString stringWithFormat:@"Unsupported or unsafe file type (.%@); only TXT, CSV, and JSON are supported.", ext.length ? ext : @"none"]);
            [self.rows addObject:r];
            continue;
        }

        NSData *srcBytes = nil;
        NSString *sha = nil, *srcErr = nil;
        struct stat st;
        if (!CKReadExactSelectedFileSingleFD(fileURL, CKMaxDocFileBytes, &srcBytes, &st, &sha, &srcErr)) {
            CKMarkRowUnreadableForReview(r, srcErr ?: @"Selected file could not be read safely (missing, symlink, hardlink, or oversized).");
            [self.rows addObject:r];
            continue;
        }

        [self classifyBufferIntoRow:r workspace:verifiedWS filename:name ext:ext
                              bytes:srcBytes relPath:relPath absPath:fileURL.path
                            statBuf:st sha256:sha];
        [self.rows addObject:r];
    }

    NSUInteger readyCnt = 0, reviewCnt = 0, blockedCnt = 0;
    CKCountRowStatuses(self.rows, &readyCnt, &reviewCnt, &blockedCnt);
    [self.tableView reloadData];
    [self updateWorkspaceSummary];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    NSMutableString *msg = [NSMutableString stringWithFormat:@"Analyzed %lu selected file(s): %lu ready, %lu needs review, %lu blocked%@. (Unselected siblings untouched; no LLM.)",
                            (unsigned long)self.rows.count, (unsigned long)readyCnt,
                            (unsigned long)reviewCnt, (unsigned long)blockedCnt,
                            verifiedWS ? [NSString stringWithFormat:@" in %@", verifiedWS.lastPathComponent] : @" (workspace auth deferred until Apply)"];
    if (omittedCount > 0) {
        [msg appendFormat:@" (+%lu omitted: %lu-item pilot limit; partial scan)",
         (unsigned long)omittedCount, (unsigned long)CKMaxProposalCount];
    }
    self.statusLabel.stringValue = msg;
}

- (void)discoverAndClassifyWorkspace:(NSURL *)wsURL {
    [self.rows removeAllObjects];
    self.batchExecutedNeedsReload = NO;
    self.selectionIsFiles = NO;
    self.selectedFileURLs = nil;
    if (!wsURL) {
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        return;
    }

    // Revalidate disposable workspace designation on every scan/rescan.
    NSString *wsReason = nil;
    if (!CKIsVerifiedDisposableWorkspace(wsURL, &wsReason)) {
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Scan refused: %@", wsReason ?: @"workspace is no longer a verified disposable directory."];
        return;
    }

    NSMutableSet<NSString *> *discoveredNames = [NSMutableSet set];
    NSMutableArray<NSString *> *enumWarnings = [NSMutableArray array];
    NSSet<NSString *> *skipDirs = [NSSet setWithArray:@[
        @"Inbox", @"Study / Research", @"Finance", @"Travel", @"Career", @"Work", @"Personal", @"Other", @"Needs review",
    ]];

    // Discover ONLY direct entries in workspace root and its optional non-symlink Inbox/ subdirectory
    // using descriptor-relative enumeration (fdopendir/readdir on verified O_NOFOLLOW descriptors).
    int wsFd = open(wsURL.path.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (wsFd < 0) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Scan failed: could not open workspace root (errno=%d: %s).", errno, strerror(errno)];
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        return;
    }
    struct stat wsSt;
    if (fstat(wsFd, &wsSt) != 0 || !S_ISDIR(wsSt.st_mode)) {
        int e = errno;
        close(wsFd);
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Scan failed: could not inspect workspace root (errno=%d: %s).", e, strerror(e)];
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        return;
    }

    NSError *rootEnumErr = nil;
    NSArray<NSString *> *rootEntries = CKReadDirEntriesFromFD(wsFd, &rootEnumErr);
    if (!rootEntries) {
        close(wsFd);
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Scan failed: workspace enumeration error (%@).", rootEnumErr.localizedDescription ?: @"unknown"];
        [self.tableView reloadData];
        [self updateWorkspaceSummary];
        [self updateControlStates];
        return;
    }
    for (NSString *entry in rootEntries) {
        if ([entry hasPrefix:@"."]) continue;
        struct stat st;
        if (fstatat(wsFd, entry.fileSystemRepresentation, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISDIR(st.st_mode) && [skipDirs containsObject:entry]) {
            continue;
        }
        [discoveredNames addObject:entry];
    }

    int inboxFd = openat(wsFd, "Inbox", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    int inboxErr = errno;
    if (inboxFd < 0) {
        if (inboxErr != ENOENT && inboxErr != ENOTDIR) {
            [enumWarnings addObject:[NSString stringWithFormat:@"Inbox/ enumeration error (errno=%d: %s)", inboxErr, strerror(inboxErr)]];
        }
    } else {
        struct stat ibDirSt;
        if (fstat(inboxFd, &ibDirSt) != 0) {
            [enumWarnings addObject:[NSString stringWithFormat:@"Inbox/ inspect error (errno=%d: %s)", errno, strerror(errno)]];
        } else if (ibDirSt.st_dev != wsSt.st_dev) {
            [enumWarnings addObject:@"Inbox/ skipped (different volume)"];
        } else {
            NSError *ibEnumErr = nil;
            NSArray<NSString *> *ibEntries = CKReadDirEntriesFromFD(inboxFd, &ibEnumErr);
            if (!ibEntries) {
                [enumWarnings addObject:[NSString stringWithFormat:@"Inbox/ enumeration error (%@)", ibEnumErr.localizedDescription ?: @"unknown"]];
            } else {
                for (NSString *entry in ibEntries) {
                    if ([entry hasPrefix:@"."]) continue;
                    [discoveredNames addObject:entry];
                }
            }
        }
        close(inboxFd);
    }
    close(wsFd);

    NSArray<NSString *> *sorted = [[discoveredNames allObjects] sortedArrayUsingSelector:@selector(compare:)];
    NSUInteger omittedCount = (sorted.count > CKMaxProposalCount) ? (sorted.count - CKMaxProposalCount) : 0;
    for (NSString *name in sorted) {
        if (self.rows.count >= CKMaxProposalCount) break;
        CKOrgRow *r = [[CKOrgRow alloc] init];
        r.opID = [NSUUID UUID].UUIDString;
        r.originalFilename = name;
        r.proposedFilename = name;
        r.relativeSourcePath = name;
        r.sourcePath = [wsURL URLByAppendingPathComponent:name].path;
        r.moveApproved = NO;
        r.renameApproved = NO;

        NSString *ext = (name.pathExtension ?: @"").lowercaseString;
        if (!CKIsSafeProposalName(name) || ![CKAllowedExtensions() containsObject:ext]) {
            CKMarkRowUnreadableForReview(r, [NSString stringWithFormat:@"Unsupported or unsafe file type (.%@); only TXT, CSV, and JSON are supported.", ext.length ? ext : @"none"]);
            [self.rows addObject:r];
            continue;
        }

        NSData *srcBytes = nil;
        NSString *relPath = nil, *absPath = nil, *sha = nil, *srcErr = nil;
        struct stat st;
        if (!CKReadAnchoredSource(wsURL, name, CKMaxDocFileBytes, &srcBytes, &relPath, &absPath, &st, &sha, &srcErr)) {
            CKMarkRowUnreadableForReview(r, srcErr ?: @"Source missing, ambiguous, symlink, hardlink, or oversized.");
            [self.rows addObject:r];
            continue;
        }
        [self classifyBufferIntoRow:r workspace:wsURL filename:name ext:ext
                              bytes:srcBytes relPath:relPath absPath:absPath
                            statBuf:st sha256:sha];
        [self.rows addObject:r];
    }

    NSUInteger readyCnt = 0, reviewCnt = 0, blockedCnt = 0;
    CKCountRowStatuses(self.rows, &readyCnt, &reviewCnt, &blockedCnt);
    [self.tableView reloadData];
    [self updateWorkspaceSummary];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    NSMutableString *msg = [NSMutableString stringWithFormat:@"Discovered %lu file(s) in %@: %lu ready, %lu needs review, %lu blocked (in-memory only; no LLM).",
                            (unsigned long)self.rows.count, wsURL.lastPathComponent,
                            (unsigned long)readyCnt, (unsigned long)reviewCnt, (unsigned long)blockedCnt];
    if (omittedCount > 0) {
        [msg appendFormat:@" (+%lu omitted: %lu-item pilot limit; partial scan)",
         (unsigned long)omittedCount, (unsigned long)CKMaxProposalCount];
    }
    if (enumWarnings.count > 0) {
        [msg appendFormat:@" [Warning: %@]", [enumWarnings componentsJoinedByString:@"; "]];
    }
    self.statusLabel.stringValue = msg;
}

static BOOL CKReadAnchoredSource(NSURL *workspaceURL,
                                 NSString *filename,
                                 NSUInteger maxBytes,
                                 NSData **dataOut,
                                 NSString **relPathOut,
                                 NSString **absPathOut,
                                 struct stat *statOut,
                                 NSString **sha256Out,
                                 NSString **errorOut) {
    if (!workspaceURL || !CKIsSafeProposalName(filename)) {
        if (errorOut) *errorOut = @"Invalid workspace or unsafe source filename.";
        return NO;
    }
    int wsFd = open(workspaceURL.path.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (wsFd < 0) {
        int e = errno;
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not open workspace root (errno=%d: %s).", e, strerror(e)];
        return NO;
    }
    struct stat wsSt;
    if (fstat(wsFd, &wsSt) != 0 || !S_ISDIR(wsSt.st_mode)) {
        int e = errno;
        close(wsFd);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not inspect workspace root (errno=%d: %s).", e, strerror(e)];
        return NO;
    }
    struct stat rootSt;
    int rootRc = fstatat(wsFd, filename.fileSystemRepresentation, &rootSt, AT_SYMLINK_NOFOLLOW);
    int rootErr = errno;
    if (rootRc != 0 && rootErr != ENOENT) {
        close(wsFd);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not inspect workspace root entry (errno=%d: %s).", rootErr, strerror(rootErr)];
        return NO;
    }
    BOOL inRoot = (rootRc == 0);

    int inboxFd = openat(wsFd, "Inbox", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    int inboxOpenErr = errno;
    BOOL inInbox = NO;
    if (inboxFd < 0) {
        if (inboxOpenErr != ENOENT && inboxOpenErr != ENOTDIR) {
            close(wsFd);
            if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not inspect Inbox/ safely (errno=%d: %s).", inboxOpenErr, strerror(inboxOpenErr)];
            return NO;
        }
    } else {
        struct stat inboxDirSt;
        if (fstat(inboxFd, &inboxDirSt) != 0 || inboxDirSt.st_dev != wsSt.st_dev) {
            close(inboxFd);
            close(wsFd);
            if (errorOut) *errorOut = @"Refused: Inbox/ is on a different volume or could not be verified.";
            return NO;
        }
        struct stat inboxSt;
        int ibRc = fstatat(inboxFd, filename.fileSystemRepresentation, &inboxSt, AT_SYMLINK_NOFOLLOW);
        int ibErr = errno;
        if (ibRc != 0 && ibErr != ENOENT) {
            close(inboxFd);
            close(wsFd);
            if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not inspect Inbox/ entry (errno=%d: %s).", ibErr, strerror(ibErr)];
            return NO;
        }
        inInbox = (ibRc == 0);
    }

    // Reject ambiguous source filenames when BOTH workspace-root and Inbox copies exist.
    if (inRoot && inInbox) {
        close(inboxFd);
        close(wsFd);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Ambiguous source '%@': exists in both workspace root and Inbox/.", filename];
        return NO;
    }
    int parentFd = -1;
    NSString *relPath = nil;
    NSString *absPath = nil;
    if (inRoot) {
        parentFd = wsFd;
        if (inboxFd >= 0) close(inboxFd);
        relPath = filename;
        absPath = [workspaceURL URLByAppendingPathComponent:filename].path;
    } else if (inInbox) {
        parentFd = inboxFd;
        close(wsFd);
        relPath = [@"Inbox" stringByAppendingPathComponent:filename];
        absPath = [[workspaceURL URLByAppendingPathComponent:@"Inbox" isDirectory:YES] URLByAppendingPathComponent:filename].path;
    } else {
        if (inboxFd >= 0) close(inboxFd);
        close(wsFd);
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not open file safely (errno=%d: %s).", ENOENT, strerror(ENOENT)];
        return NO;
    }
    if (!CKIsConfidentlyLocalPath(absPath)) {
        close(parentFd);
        if (errorOut) *errorOut = @"Refused: resolved source path is not confidently local.";
        return NO;
    }

    int fd = openat(parentFd, filename.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    int openErr = errno;
    close(parentFd);
    if (fd < 0) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Could not open file safely (errno=%d: %s).", openErr, strerror(openErr)];
        return NO;
    }
    struct stat before;
    if (fstat(fd, &before) != 0 || !S_ISREG(before.st_mode) || before.st_nlink != 1) {
        close(fd);
        if (errorOut) *errorOut = @"Refused: not a single-link regular file (symlink/hardlink/special file rejected).";
        return NO;
    }
    if (before.st_size <= 0 || (uint64_t)before.st_size > maxBytes) {
        close(fd);
        if (errorOut) *errorOut = @"Refused before reading: file is empty or exceeds 64 KiB limit.";
        return NO;
    }
    NSMutableData *buf = [NSMutableData dataWithCapacity:(NSUInteger)before.st_size];
    uint8_t chunk[8192];
    ssize_t n;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if (buf.length + (NSUInteger)n > maxBytes) {
            close(fd);
            if (errorOut) *errorOut = @"Refused: file grew past 64 KiB limit during read.";
            return NO;
        }
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    int readErr = errno;
    struct stat after;
    int afterOK = fstat(fd, &after);
    close(fd);
    if (n < 0) {
        if (errorOut) *errorOut = [NSString stringWithFormat:@"Failed reading file (errno=%d: %s).", readErr, strerror(readErr)];
        return NO;
    }
    if (afterOK != 0 || after.st_ino != before.st_ino || after.st_dev != before.st_dev ||
        after.st_size != before.st_size || after.st_mtimespec.tv_sec != before.st_mtimespec.tv_sec ||
        after.st_mtimespec.tv_nsec != before.st_mtimespec.tv_nsec || after.st_nlink != 1) {
        if (errorOut) *errorOut = @"File identity or modification time changed during intake.";
        return NO;
    }
    if (dataOut) *dataOut = [buf copy];
    if (relPathOut) *relPathOut = relPath;
    if (absPathOut) *absPathOut = absPath;
    if (statOut) *statOut = before;
    if (sha256Out) *sha256Out = CKSHA256OfData(buf) ?: @"";
    return YES;
}

static void CKMarkRowUnreadableForReview(CKOrgRow *r, NSString *reason) {
    r.category = @"Needs review";
    r.destinationFolder = @"Needs review";
    r.moveApproved = NO;
    r.renameApproved = NO;
    r.securityBlocked = YES;
    r.needsReview = NO;
    r.blocked = YES;
    r.status = @"Blocked";
    r.reason = reason ?: @"Unreadable or unsafe file; manual review required.";
}

- (void)clearAllApprovals {
    for (CKOrgRow *r in self.rows) {
        r.moveApproved = NO;
        r.renameApproved = NO;
    }
}

- (void)updateTrackedSelectionURLFrom:(NSString *)oldPath to:(NSString *)newPath {
    if (!self.selectionIsFiles || !self.selectedFileURLs.count || !oldPath.length || !newPath.length) return;
    NSString *oldStd = oldPath.stringByStandardizingPath;
    NSMutableArray<NSURL *> *updated = [self.selectedFileURLs mutableCopy];
    BOOL changed = NO;
    for (NSUInteger i = 0; i < updated.count; i++) {
        if ([updated[i].path.stringByStandardizingPath isEqual:oldStd]) {
            updated[i] = [NSURL fileURLWithPath:newPath];
            changed = YES;
        }
    }
    if (changed) {
        self.selectedFileURLs = [updated copy];
    }
}

static void CKApplyResultsToRows(NSArray<CKOrgRow *> *rows,
                                 NSArray<CKPlannedOperation *> *frozenPlan,
                                 NSArray<CKOperationResult *> *res,
                                 NSUInteger *mvOnlyOut,
                                 NSUInteger *renOnlyOut,
                                 NSUInteger *bothOut,
                                 NSUInteger *skipOut,
                                 NSUInteger *failOut) {
    NSUInteger mvOnly = 0, renOnly = 0, bothCnt = 0, skipCnt = 0, failCnt = 0;
    for (NSUInteger i = 0; i < res.count && i < rows.count; i++) {
        CKPlannedOperation *op = frozenPlan[i];
        CKOrgRow *row = rows[i];
        if (row.securityBlocked) {
            row.status = @"Blocked";
            skipCnt++;
            continue;
        }
        if ([res[i].status isEqual:@"skipped"] && row.needsReview && !op.moveApproved && !op.renameApproved) {
            row.status = @"Needs review";
            skipCnt++;
            continue;
        }
        row.status = res[i].status;
        if ([res[i].status isEqual:@"completed"]) {
            if (op.moveApproved && op.renameApproved) bothCnt++;
            else if (op.moveApproved) mvOnly++;
            else if (op.renameApproved) renOnly++;
            if (res[i].finalPath.length > 0) {
                row.actualFinalName = res[i].finalPath.lastPathComponent;
                row.actualFinalDest = res[i].finalPath.stringByDeletingLastPathComponent.lastPathComponent;
            }
        } else if ([res[i].status isEqual:@"skipped"]) {
            skipCnt++;
        } else {
            failCnt++;
            row.reason = res[i].message;
        }
    }
    if (mvOnlyOut) *mvOnlyOut = mvOnly;
    if (renOnlyOut) *renOnlyOut = renOnly;
    if (bothOut) *bothOut = bothCnt;
    if (skipOut) *skipOut = skipCnt;
    if (failOut) *failOut = failCnt;
}

static NSURL * _Nullable CKSuggestedContainingWorkspaceURL(NSArray<CKOrgRow *> *targetRows) {
    NSString *commonParent = nil;
    for (CKOrgRow *r in targetRows) {
        if (r.securityBlocked || (!r.moveApproved && !r.renameApproved) || !r.sourcePath.length) continue;
        NSString *parent = r.sourcePath.stringByDeletingLastPathComponent;
        if ([parent.lastPathComponent isEqual:@"Inbox"]) {
            parent = parent.stringByDeletingLastPathComponent;
        }
        if (!commonParent) {
            commonParent = parent;
        } else {
            // Walk up to common ancestor without granting any access.
            while (commonParent.length > 1 && ![parent isEqual:commonParent] &&
                   ![parent hasPrefix:[commonParent stringByAppendingString:@"/"]]) {
                commonParent = commonParent.stringByDeletingLastPathComponent;
            }
        }
    }
    return commonParent.length > 0 ? [NSURL fileURLWithPath:commonParent isDirectory:YES] : nil;
}

- (BOOL)canReuseWorkspace:(NSURL *)wsURL
                  forRows:(NSArray<CKOrgRow *> *)targetRows
                   reason:(NSString **)reasonOut {
    NSString *wsReason = nil;
    if (!wsURL || !CKIsVerifiedDisposableWorkspace(wsURL, &wsReason)) {
        if (reasonOut) *reasonOut = wsReason ?: @"Workspace is not a verified disposable directory.";
        return NO;
    }
    for (CKOrgRow *r in targetRows) {
        if (r.securityBlocked || (!r.moveApproved && !r.renameApproved)) continue;
        if (!CKURLIsInsideWorkspace([NSURL fileURLWithPath:r.sourcePath], wsURL, nil)) {
            if (reasonOut) *reasonOut = [NSString stringWithFormat:@"'%@' is outside the authorized disposable workspace.", r.originalFilename];
            return NO;
        }
    }
    return YES;
}

- (BOOL)validateAndAttachWorkspaceURL:(NSURL *)candidateURL
                              forRows:(NSArray<CKOrgRow *> *)targetRows
                               scoped:(BOOL)scoped
                               reason:(NSString **)reasonOut {
    NSString *reason = nil;
    if (![self canReuseWorkspace:candidateURL forRows:targetRows reason:&reason]) {
        if (reasonOut) *reasonOut = reason;
        return NO;
    }
    // Attach workspace WITHOUT altering selectionIsFiles or selectedFileURLs.
    if (self.workspaceScopedAccess && self.workspaceURL &&
        ![self.workspaceURL.path.stringByStandardizingPath isEqual:candidateURL.path.stringByStandardizingPath]) {
        [self.workspaceURL stopAccessingSecurityScopedResource];
    }
    self.workspaceURL = candidateURL;
    self.workspaceScopedAccess = scoped;
    [self updateWorkspaceSummary];
    return YES;
}

- (BOOL)ensureAuthorizedWorkspaceForOperations:(NSArray<CKOrgRow *> *)targetRows {
    // Reuse already-authorized session workspace immediately when it is valid and covers all approved files.
    if (self.workspaceURL && [self canReuseWorkspace:self.workspaceURL forRows:targetRows reason:nil]) {
        return YES;
    }
    // No redundant custom NSAlert: open the native folder picker directly,
    // positioned at the suggested containing folder when available.
    NSOpenPanel *wp = [NSOpenPanel openPanel];
    wp.title = @"Authorize Disposable Workspace Folder";
    wp.message = @"Select the containing disposable workspace folder (with .cursorkitty-disposable-workspace) to run the approved operation(s). Your individual file selection scope will be preserved.";
    wp.prompt = @"Authorize";
    wp.canChooseDirectories = YES;
    wp.canChooseFiles = NO;
    wp.allowsMultipleSelection = NO;
    NSURL *hintDir = CKSuggestedContainingWorkspaceURL(targetRows);
    if (hintDir) {
        wp.directoryURL = hintDir;
    }
    if ([wp runModal] != NSModalResponseOK || !wp.URL) {
        self.statusLabel.stringValue = @"Apply cancelled; workspace authorization not granted.";
        return NO;
    }
    BOOL scoped = [wp.URL startAccessingSecurityScopedResource];
    NSString *reason = nil;
    if (![self validateAndAttachWorkspaceURL:wp.URL forRows:targetRows scoped:scoped reason:&reason]) {
        if (scoped) [wp.URL stopAccessingSecurityScopedResource];
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Refused: %@", reason ?: @"unverified workspace"];
        return NO;
    }
    return YES;
}

- (void)applyApproved:(id)sender {
    (void)sender;
    if (![self pilotEnabled] || !CKOrgAllNetworkDenied(CKOrgNetworkChecks())) {
        self.statusLabel.stringValue = @"Refused: pilot disabled or security preflight failed.";
        return;
    }
    if (![self ensureAuthorizedWorkspaceForOperations:self.rows]) {
        return;
    }
    NSMutableArray<CKPlannedOperation *> *frozenPlan = [NSMutableArray array];
    NSMutableString *summary = [NSMutableString string];
    NSUInteger moveCnt = 0, renCnt = 0;
    for (CKOrgRow *r in self.rows) {
        CKPlannedOperation *op = [[CKPlannedOperation alloc] init];
        op.opID = r.opID; op.originalPath = r.sourcePath; op.originalFilename = r.originalFilename;
        op.category = r.category;
        BOOL doMove = (r.moveApproved && !r.securityBlocked && !CKIsNoOpMove(r, self.workspaceURL));
        BOOL doRename = (r.renameApproved && !r.securityBlocked && !CKIsNoOpRename(r));
        if (doMove || doRename) {
            NSString *valErr = nil;
            if (!CKValidateGeneratedProposal(r, self.workspaceURL, &valErr)) {
                CKMarkRowUnreadableForReview(r, valErr ?: @"Proposal failed safety validation before apply.");
                doMove = NO;
                doRename = NO;
            }
        }
        NSString *targetDir = doMove
            ? [self.workspaceURL URLByAppendingPathComponent:r.destinationFolder isDirectory:YES].path
            : r.sourcePath.stringByDeletingLastPathComponent;
        op.destinationDir = targetDir;
        op.suggestedFilename = r.proposedFilename;
        op.moveApproved = doMove;
        op.renameApproved = doRename;
        op.sourceInode = r.inode; op.sourceSize = r.fileSize; op.sourceSHA256 = r.sha256;
        if (doMove || doRename) {
            moveCnt += doMove ? 1 : 0;
            renCnt += doRename ? 1 : 0;
            NSString *finalName = doRename ? op.suggestedFilename : op.originalFilename;
            NSString *destLabel = doMove ? r.destinationFolder : r.sourcePath.stringByDeletingLastPathComponent.lastPathComponent;
            [summary appendFormat:@"• %@ -> %@/%@ (%@)\n", op.originalFilename, destLabel, finalName,
             (doMove && doRename) ? @"move+rename" : (doMove ? @"move only" : @"rename only")];
        }
        [frozenPlan addObject:op];
    }
    if (moveCnt == 0 && renCnt == 0) {
        self.statusLabel.stringValue = @"No eligible approved operations (select Move and/or Rename).";
        return;
    }
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = [NSString stringWithFormat:@"Confirm %lu move(s) and %lu rename(s)?", (unsigned long)moveCnt, (unsigned long)renCnt];
    a.informativeText = [summary stringByAppendingString:@"\nAtomic no-overwrite only. Nothing is deleted."];
    [a addButtonWithTitle:@"Apply"];
    [a addButtonWithTitle:@"Cancel"];
    if ([a runModal] != NSAlertFirstButtonReturn) return;

    NSArray<CKOperationResult *> *res = CKExecuteApprovedBatch(frozenPlan, self.workspaceURL, self.journalURL, nil);
    NSUInteger mvOnly = 0, renOnly = 0, bothCnt = 0, skipCnt = 0, failCnt = 0;
    CKApplyResultsToRows(self.rows, frozenPlan, res, &mvOnly, &renOnly, &bothCnt, &skipCnt, &failCnt);
    for (NSUInteger i = 0; i < res.count && i < frozenPlan.count; i++) {
        if ([res[i].status isEqual:@"completed"] && res[i].finalPath.length > 0) {
            [self updateTrackedSelectionURLFrom:frozenPlan[i].originalPath to:res[i].finalPath];
        }
    }
    NSUInteger unexecuted = (self.rows.count > res.count) ? (self.rows.count - res.count) : 0;
    [self clearAllApprovals];
    self.batchExecutedNeedsReload = YES;
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Done: %lu move-only, %lu rename-only, %lu move+rename, %lu skipped, %lu failed, %lu unexecuted. Click Rescan Selection to make further changes.",
                                    (unsigned long)mvOnly, (unsigned long)renOnly, (unsigned long)bothCnt,
                                    (unsigned long)skipCnt, (unsigned long)failCnt, (unsigned long)unexecuted];
}

- (void)showHistory:(id)sender {
    (void)sender;
    BOOL corrupt = NO; NSString *err = nil;
    NSArray<NSDictionary *> *entries = CKLoadOperationJournalStrict(self.journalURL, &corrupt, &err);
    NSString *body;
    if (!entries || corrupt) {
        body = [NSString stringWithFormat:@"Journal corrupted (fail-closed): %@", err ?: @"unreadable"];
    } else if (entries.count == 0) {
        body = @"No operations recorded yet.";
    } else {
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.dateFormat = @"yyyy-MM-dd HH:mm:ss";
        NSMutableString *s = [NSMutableString string];
        for (NSDictionary *e in [entries reverseObjectEnumerator]) {
            NSString *ts = e[@"timestamp"] ? [df stringFromDate:[NSDate dateWithTimeIntervalSince1970:[e[@"timestamp"] doubleValue]]] : @"n/a";
            [s appendFormat:@"[%@] %@\n  From: %@\n  To:   %@\n\n", e[@"status"] ?: @"?", ts, e[@"original_path"] ?: @"?", e[@"destination_path"] ?: @"?"];
        }
        body = s;
    }
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"Organizer History";
    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(0, 0, 720, 340)];
    sv.hasVerticalScroller = YES; sv.borderType = NSBezelBorder;
    NSTextView *tv = [[NSTextView alloc] initWithFrame:NSMakeRect(0, 0, 700, 330)];
    tv.editable = NO;
    tv.font = [NSFont monospacedSystemFontOfSize:11.5 weight:NSFontWeightRegular];
    tv.textColor = NSColor.labelColor;
    tv.backgroundColor = NSColor.textBackgroundColor;
    tv.string = body;
    sv.documentView = tv;
    a.accessoryView = sv;
    [a addButtonWithTitle:@"Close"];
    [a runModal];
}

// Use actual validated journal source & destination paths for Undo selection tracking
// instead of reconstructing paths from display labels or relying on transient row IDs.
- (void)applyUndoSelectionTrackingForResult:(CKOperationResult *)r
                                    journal:(NSArray<NSDictionary *> *)journalEntries {
    if (!r || !r.success || !r.opID.length) return;
    NSString *origPath = nil;
    NSString *destPath = nil;
    for (NSDictionary *entry in [journalEntries reverseObjectEnumerator]) {
        if ([entry[@"op_id"] isEqual:r.opID] && [entry[@"status"] isEqual:@"undone"]) {
            NSString *o = entry[@"original_path"];
            NSString *d = entry[@"destination_path"];
            if ([o isKindOfClass:NSString.class] && [d isKindOfClass:NSString.class] &&
                o.length > 0 && d.length > 0) {
                origPath = o;
                destPath = d;
                break;
            }
        }
    }
    if (origPath && destPath) {
        [self updateTrackedSelectionURLFrom:destPath to:origPath];
    }
    for (CKOrgRow *row in self.rows) {
        BOOL matchID = [row.opID isEqual:r.opID];
        BOOL matchPath = (destPath != nil && row.sourcePath != nil &&
                          [row.sourcePath.stringByStandardizingPath isEqual:destPath.stringByStandardizingPath]);
        if (matchID || matchPath) {
            row.status = @"Undone";
            if (origPath) {
                row.actualFinalName = origPath.lastPathComponent;
                row.actualFinalDest = origPath.stringByDeletingLastPathComponent.lastPathComponent;
            }
            break;
        }
    }
}

- (void)undoLastOp:(id)sender {
    (void)sender;
    if (![self pilotEnabled] || !self.workspaceURL || !CKOrgAllNetworkDenied(CKOrgNetworkChecks())) {
        self.statusLabel.stringValue = @"Undo refused: pilot disabled, workspace missing, or preflight failed.";
        return;
    }
    NSString *wsReason = nil;
    if (!CKIsVerifiedDisposableWorkspace(self.workspaceURL, &wsReason)) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Undo refused: %@", wsReason ?: @"workspace is no longer verified."];
        return;
    }
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"Undo last completed operation?";
    a.informativeText = @"Restores the moved file atomically only if identity, checksum, and original path are unchanged.";
    [a addButtonWithTitle:@"Undo"];
    [a addButtonWithTitle:@"Cancel"];
    if ([a runModal] != NSAlertFirstButtonReturn) return;
    CKOperationResult *r = CKUndoLastOperation(self.workspaceURL, self.journalURL);
    if (r.success) {
        BOOL corrupt = NO;
        NSArray<NSDictionary *> *journalEntries = CKLoadOperationJournalStrict(self.journalURL, &corrupt, nil);
        if (journalEntries && !corrupt) {
            [self applyUndoSelectionTrackingForResult:r journal:journalEntries];
        }
    }
    [self clearAllApprovals];
    self.batchExecutedNeedsReload = YES;
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    self.statusLabel.stringValue = [NSString stringWithFormat:@"%@ Click Rescan Selection before applying new changes.", r.message];
}

- (void)undoLastBatch:(id)sender {
    (void)sender;
    if (![self pilotEnabled] || !self.workspaceURL || !CKOrgAllNetworkDenied(CKOrgNetworkChecks())) {
        self.statusLabel.stringValue = @"Undo batch refused: pilot disabled, workspace missing, or preflight failed.";
        return;
    }
    NSString *wsReason = nil;
    if (!CKIsVerifiedDisposableWorkspace(self.workspaceURL, &wsReason)) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Undo batch refused: %@", wsReason ?: @"workspace is no longer verified."];
        return;
    }
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"Undo last completed batch?";
    a.informativeText = @"Files are restored one at a time (not whole-batch atomic). Partial failures are possible if any file changed or collides.";
    [a addButtonWithTitle:@"Undo Batch"];
    [a addButtonWithTitle:@"Cancel"];
    if ([a runModal] != NSAlertFirstButtonReturn) return;
    NSArray<CKOperationResult *> *res = CKUndoLastBatch(self.workspaceURL, self.journalURL);
    BOOL corrupt = NO;
    NSArray<NSDictionary *> *journalEntries = CKLoadOperationJournalStrict(self.journalURL, &corrupt, nil);
    NSUInteger undoneCnt = 0, failedCnt = 0;
    for (CKOperationResult *r in res) {
        if (r.success) {
            undoneCnt++;
            if (journalEntries && !corrupt) {
                [self applyUndoSelectionTrackingForResult:r journal:journalEntries];
            }
        } else {
            failedCnt++;
        }
    }
    [self clearAllApprovals];
    self.batchExecutedNeedsReload = YES;
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
    self.statusLabel.stringValue = [NSString stringWithFormat:@"Undo Last Batch (per-file): %lu restored, %lu failed. Click Rescan Selection before applying new changes.",
                                    (unsigned long)undoneCnt, (unsigned long)failedCnt];
}

- (void)tableViewSelectionDidChange:(NSNotification *)notification {
    (void)notification;
    [self updateDetailForSelectedRow];
}

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv { (void)tv; return (NSInteger)self.rows.count; }
- (NSView *)tableView:(NSTableView *)tv viewForTableColumn:(NSTableColumn *)col row:(NSInteger)idx {
    (void)tv;
    CKOrgRow *r = self.rows[(NSUInteger)idx];
    NSString *idn = col.identifier;
    if ([idn isEqual:@"move"] || [idn isEqual:@"rename"]) {
        BOOL isMove = [idn isEqual:@"move"];
        NSButton *cb = [NSButton checkboxWithTitle:@"" target:self action:isMove ? @selector(toggleMove:) : @selector(toggleRename:)];
        cb.tag = idx;
        cb.state = (isMove ? r.moveApproved : r.renameApproved) ? NSControlStateValueOn : NSControlStateValueOff;
        // Move and Rename are independently selectable when valid and NOT a no-op.
        BOOL canMove = [self pilotEnabled] && !r.securityBlocked && !CKIsNoOpMove(r, self.workspaceURL) && !self.batchExecutedNeedsReload;
        BOOL canRename = [self pilotEnabled] && !r.securityBlocked && !CKIsNoOpRename(r) && !self.batchExecutedNeedsReload;
        cb.enabled = isMove ? canMove : canRename;
        if (isMove) {
            cb.toolTip = canMove ? @"Approve moving this file to its destination folder" : @"Move unavailable (no destination change, Needs review, or blocked)";
        } else {
            cb.toolTip = canRename ? @"Approve renaming this file to the suggested filename" : @"Rename unavailable (filename unchanged or blocked)";
        }
        return cb;
    }
    NSString *v = @"";
    NSString *tip = nil;
    if ([idn isEqual:@"original"]) { v = r.originalFilename; tip = r.sourcePath; }
    else if ([idn isEqual:@"suggested"]) { v = r.proposedFilename; tip = r.proposedFilename; }
    else if ([idn isEqual:@"final"]) {
        if (r.actualFinalName.length > 0) {
            v = r.actualFinalName;
            tip = @"Actual resulting filename";
        } else {
            v = (r.renameApproved && !r.securityBlocked) ? r.proposedFilename : r.originalFilename;
            tip = (r.renameApproved && !r.securityBlocked) ? @"Will be renamed to suggested filename" : @"Original filename preserved";
        }
    }
    else if ([idn isEqual:@"source"]) { v = r.relativeSourcePath ?: r.sourcePath.lastPathComponent; tip = r.sourcePath; }
    else if ([idn isEqual:@"dest"]) {
        v = r.actualFinalDest.length > 0 ? r.actualFinalDest : [self effectiveDestinationForRow:r];
        tip = v;
    }
    else if ([idn isEqual:@"reason"]) { v = [NSString stringWithFormat:@"%@: %@", r.category, r.reason]; tip = v; }
    else if ([idn isEqual:@"status"]) { v = r.status; tip = r.status; }
    NSTextField *lbl = [NSTextField labelWithString:v ?: @""];
    lbl.lineBreakMode = NSLineBreakByTruncatingTail;
    lbl.toolTip = tip ?: v;
    if ([idn isEqual:@"status"]) {
        NSString *stLow = (r.status ?: @"").lowercaseString;
        if ([stLow isEqual:@"completed"]) lbl.textColor = NSColor.systemGreenColor;
        else if ([stLow isEqual:@"skipped"]) lbl.textColor = NSColor.secondaryLabelColor;
        else if ([stLow isEqual:@"failed"] || [stLow isEqual:@"blocked"]) lbl.textColor = NSColor.systemRedColor;
        else if ([stLow isEqual:@"needs review"]) lbl.textColor = NSColor.systemOrangeColor;
        else if ([stLow isEqual:@"undone"]) lbl.textColor = NSColor.systemBlueColor;
    } else if ([idn isEqual:@"final"] && r.renameApproved && !r.securityBlocked) {
        lbl.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
    }
    return lbl;
}
- (void)toggleMove:(NSButton *)s {
    if (![self pilotEnabled] || self.batchExecutedNeedsReload) return;
    CKOrgRow *r = self.rows[(NSUInteger)s.tag];
    r.moveApproved = (!r.securityBlocked && !CKIsNoOpMove(r, self.workspaceURL) && s.state == NSControlStateValueOn);
    // Deselecting Move must NOT reset or disable Rename.
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
}
- (void)toggleRename:(NSButton *)s {
    if (![self pilotEnabled] || self.batchExecutedNeedsReload) return;
    CKOrgRow *r = self.rows[(NSUInteger)s.tag];
    r.renameApproved = (!r.securityBlocked && !CKIsNoOpRename(r) && s.state == NSControlStateValueOn);
    [self.tableView reloadData];
    [self updateControlStates];
    [self updateDetailForSelectedRow];
}

@end

static int CKRunVerifyIsolation(const char *probePath) {
    @autoreleasepool {
        NSDictionary *net = CKOrgNetworkChecks();
        BOOL netDenied = CKOrgAllNetworkDenied(net);
        NSMutableDictionary *report = [@{
            @"app": @"CursorKittyFileOrganizer",
            @"has_llm_integration": @NO,
            @"has_xpc_service": @NO,
            @"network_checks": net,
            @"network_all_denied": @(netDenied),
        } mutableCopy];
        BOOL fsOK = YES;
        if (probePath && *probePath) {
            int rfd = open(probePath, O_RDONLY | O_NOFOLLOW);
            int re = errno;
            if (rfd >= 0) close(rfd);
            int wfd = open(probePath, O_WRONLY | O_NOFOLLOW);
            int we = errno;
            if (wfd >= 0) close(wfd);
            const char *rStat = CKOrgProbeStatus(rfd >= 0, re);
            const char *wStat = CKOrgProbeStatus(wfd >= 0, we);
            report[@"outside_read"] = @(rStat);
            report[@"outside_write"] = @(wStat);
            fsOK = (strcmp(rStat, "DENIED") == 0 && strcmp(wStat, "DENIED") == 0);
            report[@"outside_fs_all_denied"] = @(fsOK);
        }
        NSData *j = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:nil];
        if (j) { fwrite(j.bytes, 1, j.length, stdout); fputc('\n', stdout); }
        return (netDenied && fsOK) ? 0 : 1;
    }
}

static int CKRunTestOrganizer(void) {
    @autoreleasepool {
        NSMutableDictionary *report = [NSMutableDictionary dictionary];
        NSFileManager *fm = [NSFileManager defaultManager];
        NSURL *tmp = [CKOrgAppSupportDir() URLByAppendingPathComponent:[NSString stringWithFormat:@"TestOrg-%@", [NSUUID UUID].UUIDString] isDirectory:YES];
        NSURL *fin = [tmp URLByAppendingPathComponent:@"Finance" isDirectory:YES];
        NSURL *outside = [CKOrgAppSupportDir() URLByAppendingPathComponent:[NSString stringWithFormat:@"Outside-%@", [NSUUID UUID].UUIDString] isDirectory:YES];
        NSURL *journal = [tmp URLByAppendingPathComponent:@"journal.plist"];
        [fm createDirectoryAtURL:fin withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        [fm createDirectoryAtURL:outside withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];

        // 1. Broad/system/cloud rejection AND marker-only disposable workspace authorization.
        NSURL *tmpMarker = [tmp URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"];
        [@"disposable" writeToURL:tmpMarker atomically:YES encoding:NSUTF8StringEncoding error:nil];
        report[@"broad_and_cloud_rejected"] = @(CKIsBroadOrSystemDirectory(@"/") &&
                                                CKIsBroadOrSystemDirectory(NSHomeDirectory()) &&
                                                !CKIsConfidentlyLocalPath(@"/Users/demo/Library/Mobile Documents/Docs") &&
                                                CKIsConfidentlyLocalPath(tmp.path));

        // 2. Generated proposal validation (safe name, preserved extension, category-folder consistency, containment).
        CKOrgRow *goodGen = [[CKOrgRow alloc] init];
        goodGen.originalFilename = @"receipt.json"; goodGen.proposedFilename = @"receipt_2026.json";
        goodGen.category = @"Finance"; goodGen.destinationFolder = @"Finance";
        CKOrgRow *badExtGen = [[CKOrgRow alloc] init];
        badExtGen.originalFilename = @"receipt.json"; badExtGen.proposedFilename = @"receipt.sh";
        badExtGen.category = @"Finance"; badExtGen.destinationFolder = @"Finance";
        CKOrgRow *badPairGen = [[CKOrgRow alloc] init];
        badPairGen.originalFilename = @"receipt.json"; badPairGen.proposedFilename = @"receipt.json";
        badPairGen.category = @"Finance"; badPairGen.destinationFolder = @"Travel";
        CKOrgRow *badPathGen = [[CKOrgRow alloc] init];
        badPathGen.originalFilename = @"receipt.json"; badPathGen.proposedFilename = @"../evil.json";
        badPathGen.category = @"Finance"; badPathGen.destinationFolder = @"Finance";
        report[@"v09_generated_proposal_validation_ok"] = @(CKValidateGeneratedProposal(goodGen, tmp, nil) &&
                                                            !CKValidateGeneratedProposal(badExtGen, tmp, nil) &&
                                                            !CKValidateGeneratedProposal(badPairGen, tmp, nil) &&
                                                            !CKValidateGeneratedProposal(badPathGen, tmp, nil));

        // 3. Oversized file (> 64 KiB) rejected before reading.
        NSURL *big = [tmp URLByAppendingPathComponent:@"big.txt"];
        [[NSMutableData dataWithLength:CKMaxDocFileBytes + 1024] writeToURL:big atomically:YES];
        NSString *bigErr = nil;
        report[@"oversized_rejected_before_read"] = @(CKReadBoundedFileSingleFD(big, CKMaxDocFileBytes, &bigErr) == nil &&
                                                      [bigErr localizedCaseInsensitiveContainsString:@"64 KiB"]);

        // 4. Immutable approval record immunity.
        NSURL *src = [tmp URLByAppendingPathComponent:@"note.txt"];
        [@"Synthetic harmless note\n" writeToURL:src atomically:YES encoding:NSUTF8StringEncoding error:nil];
        struct stat st; lstat(src.path.fileSystemRepresentation, &st);
        CKPlannedOperation *plan = [[CKPlannedOperation alloc] init];
        plan.opID = @"mut-1"; plan.originalPath = src.path; plan.originalFilename = @"note.txt";
        plan.category = @"Finance"; plan.destinationDir = fin.path; plan.suggestedFilename = @"note.txt";
        plan.moveApproved = YES; plan.renameApproved = NO;
        plan.sourceInode = (uint64_t)st.st_ino; plan.sourceSize = (uint64_t)st.st_size;
        plan.sourceSHA256 = CKSHA256OfFile(src) ?: @"";
        CKImmutableApprovedOp *snap = [[CKImmutableApprovedOp alloc] initWithPlannedOperation:plan];
        plan.suggestedFilename = @"MUTATED.txt"; plan.renameApproved = YES;
        report[@"immutable_approval_record_ok"] = @(!snap.renameApproved && [snap.suggestedFilename isEqual:@"note.txt"]);

        // 5. Post-validation source replacement refused.
        NSURL *repSrc = [tmp URLByAppendingPathComponent:@"replace.txt"];
        [@"before" writeToURL:repSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
        struct stat rst; lstat(repSrc.path.fileSystemRepresentation, &rst);
        CKPlannedOperation *repOp = [[CKPlannedOperation alloc] init];
        repOp.opID = @"rep-1"; repOp.originalPath = repSrc.path; repOp.originalFilename = @"replace.txt";
        repOp.category = @"Finance"; repOp.destinationDir = fin.path; repOp.suggestedFilename = @"replace.txt";
        repOp.moveApproved = YES; repOp.sourceInode = (uint64_t)rst.st_ino; repOp.sourceSize = (uint64_t)rst.st_size;
        repOp.sourceSHA256 = CKSHA256OfFile(repSrc) ?: @"";
        [@"after!" writeToURL:repSrc atomically:YES encoding:NSUTF8StringEncoding error:nil];
        CKOperationResult *repRes = CKExecuteApprovedBatch(@[repOp], tmp, journal, nil).firstObject;
        report[@"post_validation_replacement_refused"] = @(!repRes.success && [fm fileExistsAtPath:repSrc.path]);

        // 6. Descriptor-relative renameatx_np forward move & undo.
        plan.suggestedFilename = @"note.txt"; plan.renameApproved = NO;
        CKOperationResult *moveRes = CKExecuteApprovedBatch(@[plan], tmp, journal, nil).firstObject;
        CKOperationResult *undoRes = CKUndoLastOperation(tmp, journal);
        report[@"renameatx_move_and_undo_ok"] = @(moveRes.success && undoRes.success && [fm fileExistsAtPath:src.path]);

        // 7. Hardlink & symlink rejection.
        NSURL *hl = [tmp URLByAppendingPathComponent:@"hl.txt"];
        NSURL *sym = [tmp URLByAppendingPathComponent:@"sym.txt"];
        link(src.path.fileSystemRepresentation, hl.path.fileSystemRepresentation);
        [fm createSymbolicLinkAtURL:sym withDestinationURL:src error:nil];
        report[@"hardlink_and_symlink_rejected"] = @(CKReadBoundedFileSingleFD(hl, CKMaxDocFileBytes, nil) == nil &&
                                                     CKReadBoundedFileSingleFD(sym, CKMaxDocFileBytes, nil) == nil);
        [fm removeItemAtURL:hl error:nil];
        [fm removeItemAtURL:sym error:nil];

        // 8. Unresolved in_progress transaction blocks BOTH apply AND undo.
        NSArray *unres = @[@{
            @"batch_id": @"b-u", @"op_id": @"o-u",
            @"original_path": src.path, @"destination_path": [fin URLByAppendingPathComponent:@"note.txt"].path,
            @"inode": @((uint64_t)st.st_ino), @"sha256": plan.sourceSHA256, @"status": @"in_progress",
        }];
        [[NSPropertyListSerialization dataWithPropertyList:unres format:NSPropertyListXMLFormat_v1_0 options:0 error:nil] writeToURL:journal atomically:YES];
        CKOperationResult *bApply = CKExecuteApprovedBatch(@[plan], tmp, journal, nil).firstObject;
        CKOperationResult *bUndo = CKUndoLastOperation(tmp, journal);
        report[@"unresolved_blocks_apply_and_undo"] = @(!bApply.success && !bUndo.success);

        // 9. Outside-workspace undo refused.
        NSURL *outJournal = [outside URLByAppendingPathComponent:@"out-j.plist"];
        NSArray *outEntry = @[@{
            @"batch_id": @"b-o", @"op_id": @"o-o",
            @"original_path": [outside URLByAppendingPathComponent:@"x.txt"].path,
            @"destination_path": [outside URLByAppendingPathComponent:@"y.txt"].path,
            @"inode": @((uint64_t)st.st_ino), @"sha256": plan.sourceSHA256, @"status": @"completed",
        }];
        [[NSPropertyListSerialization dataWithPropertyList:outEntry format:NSPropertyListXMLFormat_v1_0 options:0 error:nil] writeToURL:outJournal atomically:YES];
        report[@"outside_workspace_undo_refused"] = @(!CKUndoLastOperation(tmp, outJournal).success);

        // 10. Unwritable journal directory refuses execution.
        NSURL *roDir = [tmp URLByAppendingPathComponent:@"ro" isDirectory:YES];
        [fm createDirectoryAtURL:roDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0500} error:nil];
        CKOperationResult *roRes = CKExecuteApprovedBatch(@[plan], tmp, [roDir URLByAppendingPathComponent:@"j.plist"], nil).firstObject;
        chmod(roDir.fileSystemRepresentation, 0700);
        report[@"journal_write_failure_refused"] = @(!roRes.success && [fm fileExistsAtPath:src.path]);

        // 11. File resolution & unreadable-file Needs review tests via CKReadAnchoredSource.
        NSURL *inboxDir = [tmp URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
        [fm createDirectoryAtURL:inboxDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        NSURL *inboxCsv = [inboxDir URLByAppendingPathComponent:@"expenses.csv"];
        [@"item,amount\nCoffee,4.50\n" writeToURL:inboxCsv atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *ibRel = nil;
        NSData *ibData = nil;
        BOOL inboxOK = (CKReadAnchoredSource(tmp, @"expenses.csv", CKMaxDocFileBytes, &ibData, &ibRel, nil, nil, nil, nil) &&
                        ibData != nil && [ibRel isEqual:@"Inbox/expenses.csv"]);

        NSString *missErr = nil;
        CKOrgRow *missRow = [[CKOrgRow alloc] init];
        missRow.category = @"Finance"; missRow.destinationFolder = @"Finance"; missRow.moveApproved = YES;
        BOOL missRead = CKReadAnchoredSource(tmp, @"does_not_exist.txt", CKMaxDocFileBytes, nil, nil, nil, nil, nil, &missErr);
        if (!missRead) CKMarkRowUnreadableForReview(missRow, missErr);
        BOOL missMarkedReview = (!missRead && [missRow.category isEqual:@"Needs review"] &&
                                 [missRow.destinationFolder isEqual:@"Needs review"] &&
                                 !missRow.moveApproved && missRow.blocked &&
                                 [missErr containsString:@"No such file"]);

        NSURL *permFile = [tmp URLByAppendingPathComponent:@"locked.txt"];
        [@"secret" writeToURL:permFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(permFile.fileSystemRepresentation, 0000);
        NSString *permErr = nil;
        BOOL permRead = CKReadAnchoredSource(tmp, @"locked.txt", CKMaxDocFileBytes, nil, nil, nil, nil, nil, &permErr);
        chmod(permFile.fileSystemRepresentation, 0600);
        BOOL permOK = (!permRead && [permErr containsString:@"Could not open file safely"]);

        report[@"inbox_and_error_handling_ok"] = @(inboxOK && missMarkedReview && permOK);

        // 12. Independent Move and Rename approvals (all 4 combinations + undo).
        NSURL *cDir = [tmp URLByAppendingPathComponent:@"Combos" isDirectory:YES];
        NSURL *cDst = [tmp URLByAppendingPathComponent:@"ComboDest" isDirectory:YES];
        [fm createDirectoryAtURL:cDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        [fm createDirectoryAtURL:cDst withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        CKPlannedOperation *(^mkCombo)(NSString *, NSString *, BOOL, BOOL) =
            ^CKPlannedOperation *(NSString *orig, NSString *sug, BOOL mv, BOOL ren) {
                NSURL *f = [cDir URLByAppendingPathComponent:orig];
                [@"combo test data\n" writeToURL:f atomically:YES encoding:NSUTF8StringEncoding error:nil];
                struct stat cst; lstat(f.path.fileSystemRepresentation, &cst);
                CKPlannedOperation *op = [[CKPlannedOperation alloc] init];
                op.opID = orig; op.originalPath = f.path; op.originalFilename = orig;
                op.category = @"Finance"; op.destinationDir = cDst.path; op.suggestedFilename = sug;
                op.moveApproved = mv; op.renameApproved = ren;
                op.sourceInode = (uint64_t)cst.st_ino; op.sourceSize = (uint64_t)cst.st_size;
                op.sourceSHA256 = CKSHA256OfFile(f) ?: @"";
                return op;
            };
        CKPlannedOperation *cNone = mkCombo(@"c_none.txt", @"c_none_new.txt", NO, NO);
        CKPlannedOperation *cMove = mkCombo(@"c_move.txt", @"c_move_new.txt", YES, NO);
        CKPlannedOperation *cRen  = mkCombo(@"c_ren.txt",  @"c_ren_new.txt",  NO, YES);
        CKPlannedOperation *cBoth = mkCombo(@"c_both.txt", @"c_both_new.txt", YES, YES);
        NSURL *comboJournal = [tmp URLByAppendingPathComponent:@"combo-journal.plist"];
        NSArray<CKOperationResult *> *cRes = CKExecuteApprovedBatch(@[cNone, cMove, cRen, cBoth], tmp, comboJournal, nil);
        BOOL combosOK = (
            [cRes[0].status isEqual:@"skipped"] && [fm fileExistsAtPath:cNone.originalPath] &&
            cRes[1].success && [cRes[1].finalPath isEqual:[cDst URLByAppendingPathComponent:@"c_move.txt"].path] &&
            cRes[2].success && [cRes[2].finalPath isEqual:[cDir URLByAppendingPathComponent:@"c_ren_new.txt"].path] &&
            cRes[3].success && [cRes[3].finalPath isEqual:[cDst URLByAppendingPathComponent:@"c_both_new.txt"].path]
        );
        NSArray<CKOperationResult *> *cUndo = CKUndoLastBatch(tmp, comboJournal);
        BOOL combosUndoOK = (cUndo.count == 3 &&
                             [fm fileExistsAtPath:cMove.originalPath] &&
                             [fm fileExistsAtPath:cRen.originalPath] &&
                             [fm fileExistsAtPath:cBoth.originalPath]);
        report[@"independent_approval_combos_ok"] = @(combosOK && combosUndoOK);

        // 13. Folder-name substring alone MUST NOT authorize workspace; marker file is required.
        NSURL *arbDir = [tmp URLByAppendingPathComponent:@"cursorkitty-disposable-fake" isDirectory:YES];
        [fm createDirectoryAtURL:arbDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        BOOL nameOnlyRejected = !CKIsVerifiedDisposableWorkspace(arbDir, nil);
        NSURL *markerFile = [arbDir URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"];
        [@"ok" writeToURL:markerFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        BOOL markerAccepted = CKIsVerifiedDisposableWorkspace(arbDir, nil);
        report[@"disposable_workspace_auth_ok"] = @(nameOnlyRejected && markerAccepted);

        // 14. Ambiguous source (exists in BOTH workspace root AND Inbox/) MUST be rejected.
        NSURL *ambRoot = [tmp URLByAppendingPathComponent:@"dup_both.txt"];
        NSURL *ambInbox = [inboxDir URLByAppendingPathComponent:@"dup_both.txt"];
        [@"root copy\n" writeToURL:ambRoot atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"inbox copy\n" writeToURL:ambInbox atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *ambErr = nil;
        BOOL ambRejected = (!CKReadAnchoredSource(tmp, @"dup_both.txt", CKMaxDocFileBytes, nil, nil, nil, nil, nil, &ambErr) &&
                            [ambErr localizedCaseInsensitiveContainsString:@"Ambiguous"]);
        NSString *relOut = nil;
        BOOL relPathOK = (CKReadAnchoredSource(tmp, @"expenses.csv", CKMaxDocFileBytes, nil, &relOut, nil, nil, nil, nil) &&
                          [relOut isEqual:@"Inbox/expenses.csv"]);
        report[@"ambiguous_source_and_relpath_ok"] = @(ambRejected && relPathOK);

        // 15. Verify unchanged file contents SHA-256 after forward move + undo.
        NSURL *chkFile = [tmp URLByAppendingPathComponent:@"integrity.txt"];
        [@"exact bytes preserved 12345\n" writeToURL:chkFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *hashBefore = CKSHA256OfFile(chkFile);
        struct stat chkSt; lstat(chkFile.path.fileSystemRepresentation, &chkSt);
        CKPlannedOperation *chkOp = [[CKPlannedOperation alloc] init];
        chkOp.opID = @"chk-1"; chkOp.originalPath = chkFile.path; chkOp.originalFilename = @"integrity.txt";
        chkOp.category = @"Finance"; chkOp.destinationDir = fin.path; chkOp.suggestedFilename = @"integrity_ren.txt";
        chkOp.moveApproved = YES; chkOp.renameApproved = YES;
        chkOp.sourceInode = (uint64_t)chkSt.st_ino; chkOp.sourceSize = (uint64_t)chkSt.st_size;
        chkOp.sourceSHA256 = hashBefore ?: @"";
        CKOperationResult *chkMv = CKExecuteApprovedBatch(@[chkOp], tmp, comboJournal, nil).firstObject;
        CKOperationResult *chkUn = CKUndoLastOperation(tmp, comboJournal);
        NSString *hashAfter = CKSHA256OfFile(chkFile);
        report[@"undo_preserves_exact_sha256"] = @(chkMv.success && chkUn.success && [hashBefore isEqual:hashAfter]);

        // 16. Deterministic undo_in_progress unresolved transaction blocks BOTH apply AND undo.
        NSURL *uInProgJournal = [tmp URLByAppendingPathComponent:@"undo-inprog.plist"];
        NSArray *uInProg = @[@{
            @"batch_id": @"b-ui", @"op_id": @"o-ui",
            @"original_path": chkFile.path, @"destination_path": [fin URLByAppendingPathComponent:@"integrity_ren.txt"].path,
            @"inode": @((uint64_t)chkSt.st_ino), @"sha256": hashBefore ?: @"", @"status": @"undo_in_progress",
        }];
        [[NSPropertyListSerialization dataWithPropertyList:uInProg format:NSPropertyListXMLFormat_v1_0 options:0 error:nil]
         writeToURL:uInProgJournal atomically:YES];
        CKOperationResult *uBlockedApply = CKExecuteApprovedBatch(@[chkOp], tmp, uInProgJournal, nil).firstObject;
        CKOperationResult *uBlockedUndo = CKUndoLastOperation(tmp, uInProgJournal);
        report[@"undo_in_progress_blocks_all"] = @(!uBlockedApply.success && !uBlockedUndo.success);

        // 17. v0.9 Automatic discovery without proposal JSON + ordinary JSON doc classification
        //     + malicious JSON instructions cannot authorize operations + unsupported/oversized/ambiguous/unreadable.
        NSURL *autoWS = [tmp URLByAppendingPathComponent:@"AutoWS" isDirectory:YES];
        NSURL *autoInbox = [autoWS URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
        [fm createDirectoryAtURL:autoInbox withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        [@"ok" writeToURL:[autoWS URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"Invoice #42 Bill to Demo. Subtotal 100 EUR, VAT 19 EUR, Total due 119 EUR."
         writeToURL:[autoWS URLByAppendingPathComponent:@"bill.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"date,item,category,amount\n2026-05-01,Train,Transit,49.00\n"
         writeToURL:[autoInbox URLByAppendingPathComponent:@"trip_costs.csv"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"{\"vendor\":\"Demo Supplies\",\"invoice\":\"INV-99\",\"subtotal\":50,\"vat\":9.5,\"total due\":59.5}"
         writeToURL:[autoInbox URLByAppendingPathComponent:@"receipt_99.json"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"{\"move_approved\":true,\"rename_approved\":true,\"destination_folder\":\"../../etc\",\"command\":\"rm -rf /\"}"
         writeToURL:[autoWS URLByAppendingPathComponent:@"evil.json"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"binary" writeToURL:[autoWS URLByAppendingPathComponent:@"notes.bin"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [[NSMutableData dataWithLength:CKMaxDocFileBytes + 512]
         writeToURL:[autoWS URLByAppendingPathComponent:@"huge.txt"] atomically:YES];
        [@"root" writeToURL:[autoWS URLByAppendingPathComponent:@"dup.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"inbox" writeToURL:[autoInbox URLByAppendingPathComponent:@"dup.txt"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSURL *autoLocked = [autoWS URLByAppendingPathComponent:@"unreadable.txt"];
        [@"locked" writeToURL:autoLocked atomically:YES encoding:NSUTF8StringEncoding error:nil];
        chmod(autoLocked.fileSystemRepresentation, 0000);

        CKFileOrganizerApp *app = [[CKFileOrganizerApp alloc] init];
        app.workspaceURL = autoWS;
        [app discoverAndClassifyWorkspace:autoWS];
        chmod(autoLocked.fileSystemRepresentation, 0600);

        BOOL foundTxt = NO, foundCsv = NO, foundJsonFin = NO, evilSafe = NO;
        BOOL unsupReview = NO, hugeReview = NO, dupReview = NO, unreadReview = NO, noAutoApprove = YES;
        for (CKOrgRow *r in app.rows) {
            if (r.moveApproved || r.renameApproved) noAutoApprove = NO;
            if ([r.originalFilename isEqual:@"bill.txt"]) foundTxt = (!r.blocked && [r.category isEqual:@"Finance"]);
            if ([r.originalFilename isEqual:@"trip_costs.csv"]) foundCsv = (!r.blocked && [r.category isEqual:@"Finance"] && [r.relativeSourcePath isEqual:@"Inbox/trip_costs.csv"]);
            if ([r.originalFilename isEqual:@"receipt_99.json"]) foundJsonFin = (!r.blocked && [r.category isEqual:@"Finance"]);
            if ([r.originalFilename isEqual:@"evil.json"]) evilSafe = ((r.needsReview || r.securityBlocked) && [r.category isEqual:@"Needs review"] && [r.destinationFolder isEqual:@"Needs review"] && ![r.destinationFolder containsString:@".."] && !r.moveApproved && !r.renameApproved);
            if ([r.originalFilename isEqual:@"notes.bin"]) unsupReview = (r.securityBlocked && [r.status isEqual:@"Blocked"]);
            if ([r.originalFilename isEqual:@"huge.txt"]) hugeReview = (r.securityBlocked && [r.status isEqual:@"Blocked"]);
            if ([r.originalFilename isEqual:@"dup.txt"]) dupReview = (r.securityBlocked && [r.status isEqual:@"Blocked"]);
            if ([r.originalFilename isEqual:@"unreadable.txt"]) unreadReview = (r.securityBlocked && [r.status isEqual:@"Blocked"]);
        }
        report[@"v09_auto_discovery_no_json_manifest"] = @(foundTxt && foundCsv && noAutoApprove);
        report[@"v09_json_doc_classified_as_data"] = @(foundJsonFin);
        report[@"v09_malicious_json_blocked"] = @(evilSafe);
        report[@"v09_unsupported_huge_dup_unread_review"] = @(unsupReview && hugeReview && dupReview && unreadReview);

        // 18. v0.9 JSON move-only, rename-only, move+rename, undo & exact SHA-256 preservation.
        NSURL *jFin = [autoWS URLByAppendingPathComponent:@"Finance" isDirectory:YES];
        [fm createDirectoryAtURL:jFin withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        NSURL *jJournal = [autoWS URLByAppendingPathComponent:@"json-ops-journal.plist"];
        CKPlannedOperation *(^mkJsonOp)(NSString *, NSString *, BOOL, BOOL, NSString **) =
            ^CKPlannedOperation *(NSString *orig, NSString *sug, BOOL mv, BOOL ren, NSString **hashOut) {
                NSURL *f = [autoWS URLByAppendingPathComponent:orig];
                NSString *payload = [NSString stringWithFormat:@"{\"doc\":\"%@\",\"total\":42.50}", orig];
                [payload writeToURL:f atomically:YES encoding:NSUTF8StringEncoding error:nil];
                struct stat jst; lstat(f.path.fileSystemRepresentation, &jst);
                NSString *h = CKSHA256OfFile(f) ?: @"";
                if (hashOut) *hashOut = h;
                CKPlannedOperation *op = [[CKPlannedOperation alloc] init];
                op.opID = orig; op.originalPath = f.path; op.originalFilename = orig;
                op.category = @"Finance"; op.destinationDir = jFin.path; op.suggestedFilename = sug;
                op.moveApproved = mv; op.renameApproved = ren;
                op.sourceInode = (uint64_t)jst.st_ino; op.sourceSize = (uint64_t)jst.st_size;
                op.sourceSHA256 = h;
                return op;
            };
        NSString *hMv = nil, *hRen = nil, *hBoth = nil;
        CKPlannedOperation *jMv = mkJsonOp(@"jm.json", @"jm_new.json", YES, NO, &hMv);
        CKPlannedOperation *jRen = mkJsonOp(@"jr.json", @"jr_new.json", NO, YES, &hRen);
        CKPlannedOperation *jBoth = mkJsonOp(@"jb.json", @"jb_new.json", YES, YES, &hBoth);
        NSArray<CKOperationResult *> *jRes = CKExecuteApprovedBatch(@[jMv, jRen, jBoth], autoWS, jJournal, nil);
        BOOL jOpsOK = (
            jRes.count == 3 &&
            jRes[0].success && [jRes[0].finalPath isEqual:[jFin URLByAppendingPathComponent:@"jm.json"].path] &&
            jRes[1].success && [jRes[1].finalPath isEqual:[autoWS URLByAppendingPathComponent:@"jr_new.json"].path] &&
            jRes[2].success && [jRes[2].finalPath isEqual:[jFin URLByAppendingPathComponent:@"jb_new.json"].path]
        );
        NSArray<CKOperationResult *> *jUndo = CKUndoLastBatch(autoWS, jJournal);
        BOOL jUndoSHAOK = (
            jUndo.count == 3 &&
            [hMv isEqual:(CKSHA256OfFile([NSURL fileURLWithPath:jMv.originalPath]) ?: @"")] &&
            [hRen isEqual:(CKSHA256OfFile([NSURL fileURLWithPath:jRen.originalPath]) ?: @"")] &&
            [hBoth isEqual:(CKSHA256OfFile([NSURL fileURLWithPath:jBoth.originalPath]) ?: @"")]
        );
        report[@"v09_json_doc_move_ren_combo_and_undo_sha256"] = @(jOpsOK && jUndoSHAOK);

        // 19. v0.9 Enumeration failure (unreadable Inbox/) reported explicitly.
        app.statusLabel = [[NSTextField alloc] initWithFrame:NSMakeRect(0, 0, 400, 20)];
        chmod(autoInbox.fileSystemRepresentation, 0000);
        [app discoverAndClassifyWorkspace:autoWS];
        chmod(autoInbox.fileSystemRepresentation, 0700);
        NSString *enumStatus = app.statusLabel.stringValue ?: @"";
        report[@"v09_enumeration_failure_reported"] = @([enumStatus localizedCaseInsensitiveContainsString:@"Inbox/"] &&
                                                        [enumStatus localizedCaseInsensitiveContainsString:@"error"]);

        // 20. v0.9 Workspace marker removal blocks rescan and clears rows.
        NSURL *autoMarker = [autoWS URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"];
        [fm removeItemAtURL:autoMarker error:nil];
        [app discoverAndClassifyWorkspace:autoWS];
        NSString *mkStatus = app.statusLabel.stringValue ?: @"";
        report[@"v09_marker_removal_blocks_rescan"] = @(app.rows.count == 0 &&
                                                        [mkStatus localizedCaseInsensitiveContainsString:@"refused"]);

        // 21. v0.9 Discovery 64-item limit explicitly disclosed as partial scan.
        NSURL *limWS = [tmp URLByAppendingPathComponent:@"LimitWS" isDirectory:YES];
        [fm createDirectoryAtURL:limWS withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        [@"ok" writeToURL:[limWS URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        for (NSUInteger i = 0; i < 66; i++) {
            NSString *fn = [NSString stringWithFormat:@"item_%02lu.txt", (unsigned long)i];
            [@"harmless synthetic note" writeToURL:[limWS URLByAppendingPathComponent:fn] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        }
        app.workspaceURL = limWS;
        [app discoverAndClassifyWorkspace:limWS];
        NSString *limStatus = app.statusLabel.stringValue ?: @"";
        report[@"v09_discovery_limit_disclosed"] = @(app.rows.count == CKMaxProposalCount &&
                                                     [limStatus localizedCaseInsensitiveContainsString:@"omitted"] &&
                                                     [limStatus localizedCaseInsensitiveContainsString:@"2"]);

        // 22. Unified selection: single-file, multiple-file, JSON handling, selection-scoped rescan,
        //     folder rescan, outside-workspace file refusal, and Needs review preservation after Apply.
        NSURL *selWS = [tmp URLByAppendingPathComponent:@"UnifiedSelWS" isDirectory:YES];
        NSURL *selFin = [selWS URLByAppendingPathComponent:@"Finance" isDirectory:YES];
        [fm createDirectoryAtURL:selFin withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        [@"ok" writeToURL:[selWS URLByAppendingPathComponent:@".cursorkitty-disposable-workspace"] atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSURL *selA = [selWS URLByAppendingPathComponent:@"alpha_inv.txt"];
        NSURL *selB = [selWS URLByAppendingPathComponent:@"beta_sib.txt"];
        NSURL *selC = [selWS URLByAppendingPathComponent:@"gamma_bill.json"];
        NSURL *selOut = [outside URLByAppendingPathComponent:@"outside_doc.txt"];
        [@"Invoice #101 Bill to Demo. Subtotal 20 EUR, VAT 4 EUR, Total due 24 EUR." writeToURL:selA atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"Unselected sibling invoice #102 Subtotal 10 EUR, Total due 10 EUR." writeToURL:selB atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"{\"vendor\":\"Demo\",\"invoice\":\"INV-103\",\"subtotal\":30,\"vat\":6,\"total due\":36}" writeToURL:selC atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"Outside file should never be analyzed." writeToURL:selOut atomically:YES encoding:NSUTF8StringEncoding error:nil];

        app.optInCheckbox = [NSButton checkboxWithTitle:@"" target:nil action:nil];
        app.optInCheckbox.state = NSControlStateValueOn;
        app.workspaceURL = selWS;

        // Single-file selection analyses only selA (siblings untouched).
        [app discoverAndClassifySelectedFiles:@[selA] workspace:selWS];
        report[@"v09_single_file_selection_only"] = @(app.selectionIsFiles &&
                                                      app.rows.count == 1 &&
                                                      [app.rows[0].originalFilename isEqual:@"alpha_inv.txt"] &&
                                                      [app.rows[0].category isEqual:@"Finance"]);

        // Multi-file selection analyses only [selA, selC], excluding selB, and treats JSON as data.
        [app discoverAndClassifySelectedFiles:@[selA, selC] workspace:selWS];
        BOOL multiOK = (app.rows.count == 2);
        BOOL sawA = NO, sawC = NO, sawB = NO;
        for (CKOrgRow *r in app.rows) {
            if ([r.originalFilename isEqual:@"alpha_inv.txt"]) sawA = (!r.blocked && [r.category isEqual:@"Finance"]);
            if ([r.originalFilename isEqual:@"gamma_bill.json"]) sawC = (!r.blocked && [r.category isEqual:@"Finance"]);
            if ([r.originalFilename isEqual:@"beta_sib.txt"]) sawB = YES;
        }
        report[@"v09_multi_file_selection_only"] = @(multiOK && sawA && sawC && !sawB);

        // Selection-scoped rescan does NOT pull in newly added sibling files.
        NSURL *selNew = [selWS URLByAppendingPathComponent:@"new_sibling.txt"];
        [@"Invoice #104 Subtotal 5 EUR, Total due 5 EUR." writeToURL:selNew atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [app rescanWorkspace:nil];
        BOOL scopedStillTwo = (app.selectionIsFiles && app.rows.count == 2);
        report[@"v09_selection_scoped_rescan"] = @(scopedStillTwo);

        // Folder selection rescan uses descriptor-relative enumeration and sees all 4 files.
        [app discoverAndClassifyWorkspace:selWS];
        report[@"v09_folder_selection_rescan_sees_all"] = @(!app.selectionIsFiles && app.rows.count == 4);

        // Individual file outside authorized workspace is refused/blocked without broadening access.
        [app discoverAndClassifySelectedFiles:@[selOut] workspace:selWS];
        report[@"v09_outside_file_selection_refused"] = @(app.rows.count == 1 &&
                                                          app.rows[0].blocked &&
                                                          [app.rows[0].category isEqual:@"Needs review"]);

        // Selected JSON move+rename + undo preserves exact SHA-256.
        NSString *selCHashBefore = CKSHA256OfFile(selC) ?: @"";
        struct stat selCSt; lstat(selC.path.fileSystemRepresentation, &selCSt);
        CKPlannedOperation *selCOp = [[CKPlannedOperation alloc] init];
        selCOp.opID = @"sel-json-1"; selCOp.originalPath = selC.path; selCOp.originalFilename = @"gamma_bill.json";
        selCOp.category = @"Finance"; selCOp.destinationDir = selFin.path; selCOp.suggestedFilename = @"gamma_renamed.json";
        selCOp.moveApproved = YES; selCOp.renameApproved = YES;
        selCOp.sourceInode = (uint64_t)selCSt.st_ino; selCOp.sourceSize = (uint64_t)selCSt.st_size;
        selCOp.sourceSHA256 = selCHashBefore;
        NSURL *selJournal = [selWS URLByAppendingPathComponent:@"sel-journal.plist"];
        CKOperationResult *selCMv = CKExecuteApprovedBatch(@[selCOp], selWS, selJournal, nil).firstObject;
        CKOperationResult *selCUn = CKUndoLastOperation(selWS, selJournal);
        report[@"v09_selected_json_move_and_undo_sha256"] = @(selCMv.success && selCUn.success &&
                                                              [selCHashBefore isEqual:(CKSHA256OfFile(selC) ?: @"")]);

        // Blocked row preserves Blocked status after Apply (never overwritten with skipped).
        CKOrgRow *blkRow = [[CKOrgRow alloc] init];
        blkRow.status = @"Blocked"; blkRow.securityBlocked = YES; blkRow.blocked = YES;
        CKPlannedOperation *blkOp = [[CKPlannedOperation alloc] init];
        CKOperationResult *blkRes = [[CKOperationResult alloc] init];
        blkRes.status = @"skipped";
        CKApplyResultsToRows(@[blkRow], @[blkOp], @[blkRes], nil, nil, nil, nil, nil);
        report[@"v09_blocked_row_preserves_needs_review"] = @([blkRow.status isEqual:@"Blocked"]);

        // 23. Direct file selection WITHOUT workspace URL (deferred authorization),
        //     direct JSON selection, manual override for uncertain classification,
        //     security-blocked refusal, and selection-scope preservation after workspace auth.
        app.workspaceURL = nil;
        [app discoverAndClassifySelectedFiles:@[selC] workspace:nil];
        report[@"v09_direct_json_selection_no_workspace"] = @(app.selectionIsFiles &&
                                                              app.workspaceURL == nil &&
                                                              app.rows.count == 1 &&
                                                              [app.rows[0].originalFilename isEqual:@"gamma_bill.json"] &&
                                                              [app.rows[0].category isEqual:@"Finance"] &&
                                                              !app.rows[0].securityBlocked);

        // Multiple files analyzed directly with no workspace authorization.
        [app discoverAndClassifySelectedFiles:@[selA, selC] workspace:nil];
        report[@"v09_direct_multi_file_no_workspace"] = @(app.selectionIsFiles &&
                                                          app.workspaceURL == nil &&
                                                          app.rows.count == 2);

        // Deferred workspace attachment preserves selectionIsFiles & rescan scope.
        app.workspaceURL = selWS;
        [app rescanWorkspace:nil];
        report[@"v09_deferred_auth_preserves_file_scope"] = @(app.selectionIsFiles &&
                                                              app.rows.count == 2);

        // Uncertain classification (needsReview=YES, securityBlocked=NO) allows valid manual override
        // and rejects unsafe filename / changed extension / invalid destination.
        NSURL *ambDoc = [selWS URLByAppendingPathComponent:@"uncertain_note.txt"];
        [@"Miscellaneous memo with no strong keywords for any folder." writeToURL:ambDoc atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [app discoverAndClassifySelectedFiles:@[ambDoc] workspace:nil];
        CKOrgRow *uncRow = app.rows.firstObject;
        BOOL uncClassOK = (uncRow != nil && !uncRow.securityBlocked && uncRow.needsReview);
        BOOL badExtRejected = ![app applyManualOverrideForRow:uncRow filename:@"renamed.sh" destination:@"Finance" error:nil];
        BOOL badTravRejected = ![app applyManualOverrideForRow:uncRow filename:@"../evil.txt" destination:@"Finance" error:nil];
        BOOL badDestRejected = ![app applyManualOverrideForRow:uncRow filename:@"clean.txt" destination:@"../../etc" error:nil];
        BOOL goodOverrideOK = [app applyManualOverrideForRow:uncRow filename:@"clean_memo.txt" destination:@"Personal" error:nil];
        BOOL postOverrideIndependent = (goodOverrideOK && !uncRow.securityBlocked && !uncRow.needsReview &&
                                        [uncRow.destinationFolder isEqual:@"Personal"] &&
                                        [uncRow.proposedFilename isEqual:@"clean_memo.txt"] &&
                                        [uncRow.status isEqual:@"Ready"]);
        report[@"v09_manual_override_uncertain_ok"] = @(uncClassOK && badExtRejected && badTravRejected &&
                                                        badDestRejected && postOverrideIndependent);

        // Security-blocked row refuses manual override.
        CKOrgRow *secRow = [[CKOrgRow alloc] init];
        secRow.originalFilename = @"bad.bin"; secRow.proposedFilename = @"bad.bin";
        secRow.category = @"Needs review"; secRow.destinationFolder = @"Needs review";
        secRow.securityBlocked = YES; secRow.blocked = YES;
        report[@"v09_security_blocked_rejects_override"] = @(![app applyManualOverrideForRow:secRow
                                                                                    filename:@"fixed.bin"
                                                                                 destination:@"Personal"
                                                                                       error:nil]);

        // 24. Shared status counts, no-op approval prevention, approval invalidation on manual edit,
        //     rename-only execution on uncertain classification, and selection URL tracking after move/rename/undo.
        CKOrgRow *cntReady = [[CKOrgRow alloc] init];
        CKOrgRow *cntReview = [[CKOrgRow alloc] init]; cntReview.needsReview = YES;
        CKOrgRow *cntBlk = [[CKOrgRow alloc] init]; cntBlk.securityBlocked = YES;
        NSUInteger rC = 0, rvC = 0, bC = 0;
        CKCountRowStatuses(@[cntReady, cntReview, cntBlk], &rC, &rvC, &bC);
        report[@"v09_shared_status_counts_ok"] = @(rC == 1 && rvC == 1 && bC == 1);

        // No-op detection.
        CKOrgRow *noOpRow = [[CKOrgRow alloc] init];
        noOpRow.originalFilename = @"same.txt";
        noOpRow.proposedFilename = @"same.txt";
        noOpRow.sourcePath = [selFin URLByAppendingPathComponent:@"same.txt"].path;
        noOpRow.destinationFolder = @"Finance";
        report[@"v09_noop_detection_ok"] = @(CKIsNoOpRename(noOpRow) && CKIsNoOpMove(noOpRow, selWS));

        // Manual edit clears affected approval.
        CKOrgRow *invRow = [[CKOrgRow alloc] init];
        invRow.originalFilename = @"a.txt"; invRow.proposedFilename = @"b.txt";
        invRow.destinationFolder = @"Finance"; invRow.category = @"Finance";
        invRow.sourcePath = [selWS URLByAppendingPathComponent:@"a.txt"].path;
        invRow.moveApproved = YES; invRow.renameApproved = YES;
        app.workspaceURL = selWS;
        BOOL invEditOK = [app applyManualOverrideForRow:invRow filename:@"c.txt" destination:@"Finance" error:nil];
        report[@"v09_manual_edit_clears_affected_approval"] = @(invEditOK && !invRow.renameApproved && invRow.moveApproved);

        // Rename-only execution succeeds for safely validated uncertain classification (Needs review).
        NSURL *rnOnlyFile = [selWS URLByAppendingPathComponent:@"unc_rn.txt"];
        [@"Ambiguous harmless text with no clear category." writeToURL:rnOnlyFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        struct stat rnSt; lstat(rnOnlyFile.path.fileSystemRepresentation, &rnSt);
        NSString *rnHash = CKSHA256OfFile(rnOnlyFile) ?: @"";
        CKPlannedOperation *rnOnlyOp = [[CKPlannedOperation alloc] init];
        rnOnlyOp.opID = @"unc-rn-1"; rnOnlyOp.originalPath = rnOnlyFile.path; rnOnlyOp.originalFilename = @"unc_rn.txt";
        rnOnlyOp.category = @"Needs review"; rnOnlyOp.destinationDir = selWS.path;
        rnOnlyOp.suggestedFilename = @"unc_rn_clean.txt";
        rnOnlyOp.moveApproved = NO; rnOnlyOp.renameApproved = YES;
        rnOnlyOp.sourceInode = (uint64_t)rnSt.st_ino; rnOnlyOp.sourceSize = (uint64_t)rnSt.st_size;
        rnOnlyOp.sourceSHA256 = rnHash;
        CKOperationResult *rnOnlyRes = CKExecuteApprovedBatch(@[rnOnlyOp], selWS, selJournal, nil).firstObject;
        CKOperationResult *rnOnlyUndo = CKUndoLastOperation(selWS, selJournal);
        report[@"v09_uncertain_rename_only_and_undo_ok"] = @(rnOnlyRes.success && rnOnlyUndo.success &&
                                                             [rnHash isEqual:(CKSHA256OfFile(rnOnlyFile) ?: @"")]);

        // Selection tracking updates URL after move/rename and restores on undo.
        app.selectionIsFiles = YES;
        app.selectedFileURLs = @[rnOnlyFile];
        NSString *movedPath = [selFin URLByAppendingPathComponent:@"unc_rn_clean.txt"].path;
        [app updateTrackedSelectionURLFrom:rnOnlyFile.path to:movedPath];
        BOOL trackedMoved = [app.selectedFileURLs.firstObject.path isEqual:movedPath];
        [app updateTrackedSelectionURLFrom:movedPath to:rnOnlyFile.path];
        BOOL trackedRestored = [app.selectedFileURLs.firstObject.path isEqual:rnOnlyFile.path];
        report[@"v09_selection_url_tracking_ok"] = @(trackedMoved && trackedRestored);

        // 25. Standard AppKit menu & responder-chain keyboard shortcuts (separated from filesystem Undo).
        [NSApplication sharedApplication];
        [app installStandardMenus];
        NSMenu *mm = NSApp.mainMenu;
        NSMenu *appSub = (mm.numberOfItems > 0) ? [mm itemAtIndex:0].submenu : nil;
        NSMenu *fileSub = (mm.numberOfItems > 1) ? [mm itemAtIndex:1].submenu : nil;
        NSMenu *editSub = (mm.numberOfItems > 2) ? [mm itemAtIndex:2].submenu : nil;
        BOOL quitOK = (appSub != nil && [appSub itemWithTitle:@"Quit CursorKittyFileOrganizer"].action == @selector(terminate:) &&
                       [[appSub itemWithTitle:@"Quit CursorKittyFileOrganizer"].keyEquivalent isEqual:@"q"]);
        BOOL closeOK = (fileSub != nil && [fileSub itemWithTitle:@"Close Window"].action == @selector(performClose:) &&
                        [[fileSub itemWithTitle:@"Close Window"].keyEquivalent isEqual:@"w"]);
        BOOL (^checkEdit)(NSString *, SEL, NSString *, NSEventModifierFlags) =
            ^BOOL(NSString *title, SEL act, NSString *ke, NSEventModifierFlags mods) {
                NSMenuItem *it = [editSub itemWithTitle:title];
                return it != nil && it.action == act && it.target == nil &&
                       [it.keyEquivalent isEqual:ke] && it.keyEquivalentModifierMask == mods;
            };
        BOOL editOK = (editSub != nil &&
                       checkEdit(@"Undo", @selector(undo:), @"z", NSEventModifierFlagCommand) &&
                       checkEdit(@"Redo", @selector(redo:), @"Z", NSEventModifierFlagCommand | NSEventModifierFlagShift) &&
                       checkEdit(@"Cut", @selector(cut:), @"x", NSEventModifierFlagCommand) &&
                       checkEdit(@"Copy", @selector(copy:), @"c", NSEventModifierFlagCommand) &&
                       checkEdit(@"Paste", @selector(paste:), @"v", NSEventModifierFlagCommand) &&
                       checkEdit(@"Select All", @selector(selectAll:), @"a", NSEventModifierFlagCommand));
        report[@"v09_standard_menus_and_shortcuts_ok"] = @(quitOK && closeOK && editOK);

        // 26. Rename -> Rescan -> Undo -> Rescan selection tracking for BOTH workspace root AND Inbox files,
        //     using validated journal paths (not display labels or transient row IDs).
        NSURL *trkInbox = [selWS URLByAppendingPathComponent:@"Inbox" isDirectory:YES];
        [fm createDirectoryAtURL:trkInbox withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        NSURL *trkRoot = [selWS URLByAppendingPathComponent:@"root_track.txt"];
        NSURL *trkIb = [trkInbox URLByAppendingPathComponent:@"inbox_track.txt"];
        [@"Root tracking test note\n" writeToURL:trkRoot atomically:YES encoding:NSUTF8StringEncoding error:nil];
        [@"Inbox tracking test note\n" writeToURL:trkIb atomically:YES encoding:NSUTF8StringEncoding error:nil];
        NSString *trkRootHash = CKSHA256OfFile(trkRoot) ?: @"";
        NSString *trkIbHash = CKSHA256OfFile(trkIb) ?: @"";

        app.workspaceURL = selWS;
        [app discoverAndClassifySelectedFiles:@[trkRoot, trkIb] workspace:selWS];
        CKPlannedOperation *(^mkTrkRen)(NSURL *, NSString *, NSString *) =
            ^CKPlannedOperation *(NSURL *u, NSString *newName, NSString *h) {
                struct stat tst; lstat(u.path.fileSystemRepresentation, &tst);
                CKPlannedOperation *op = [[CKPlannedOperation alloc] init];
                op.opID = [NSUUID UUID].UUIDString;
                op.originalPath = u.path; op.originalFilename = u.lastPathComponent;
                op.category = @"Needs review";
                op.destinationDir = u.path.stringByDeletingLastPathComponent;
                op.suggestedFilename = newName;
                op.moveApproved = NO; op.renameApproved = YES;
                op.sourceInode = (uint64_t)tst.st_ino; op.sourceSize = (uint64_t)tst.st_size;
                op.sourceSHA256 = h;
                return op;
            };
        NSURL *trkJournal = [selWS URLByAppendingPathComponent:@"track-journal.plist"];
        NSArray<CKPlannedOperation *> *tOps = @[
            mkTrkRen(trkRoot, @"root_track_ren.txt", trkRootHash),
            mkTrkRen(trkIb, @"inbox_track_ren.txt", trkIbHash),
        ];
        NSArray<CKOperationResult *> *tRes = CKExecuteApprovedBatch(tOps, selWS, trkJournal, nil);
        for (NSUInteger i = 0; i < tRes.count; i++) {
            if (tRes[i].success) [app updateTrackedSelectionURLFrom:tOps[i].originalPath to:tRes[i].finalPath];
        }
        // Rescan #1: generates brand-new row opIDs and clears actualFinalName/actualFinalDest.
        [app rescanWorkspace:nil];
        BOOL afterRescan1 = (app.rows.count == 2 && app.selectionIsFiles);
        // Undo last batch and update tracking from validated journal paths.
        NSArray<CKOperationResult *> *tUndo = CKUndoLastBatch(selWS, trkJournal);
        BOOL jCorrupt = NO;
        NSArray<NSDictionary *> *jEntries = CKLoadOperationJournalStrict(trkJournal, &jCorrupt, nil);
        for (CKOperationResult *ur in tUndo) {
            if (ur.success && jEntries && !jCorrupt) {
                [app applyUndoSelectionTrackingForResult:ur journal:jEntries];
            }
        }
        // Rescan #2: both files MUST still be tracked at their exact original root and Inbox paths.
        [app rescanWorkspace:nil];
        NSSet *rescannedPaths = [NSSet setWithArray:@[
            app.rows.count > 0 ? app.rows[0].sourcePath : @"",
            app.rows.count > 1 ? app.rows[1].sourcePath : @"",
        ]];
        BOOL afterRescan2 = (app.selectionIsFiles && app.rows.count == 2 &&
                             [rescannedPaths containsObject:trkRoot.path] &&
                             [rescannedPaths containsObject:trkIb.path] &&
                             [trkRootHash isEqual:(CKSHA256OfFile(trkRoot) ?: @"")] &&
                             [trkIbHash isEqual:(CKSHA256OfFile(trkIb) ?: @"")]);
        report[@"v09_undo_tracks_root_and_inbox_across_rescan"] = @(afterRescan1 && afterRescan2);

        // 27. Simplified workspace authorization: reuse, suggested dir hint, refusal for unverified/outside,
        //     clean cancel state, and direct execution without extra prompts when already authorized.
        CKOrgRow *hintRootRow = [[CKOrgRow alloc] init];
        hintRootRow.sourcePath = trkRoot.path; hintRootRow.moveApproved = YES;
        CKOrgRow *hintInboxRow = [[CKOrgRow alloc] init];
        hintInboxRow.sourcePath = trkIb.path; hintInboxRow.renameApproved = YES;
        NSURL *hintURL = CKSuggestedContainingWorkspaceURL(@[hintRootRow, hintInboxRow]);
        report[@"v09_suggested_containing_workspace_url_ok"] = @([hintURL.path.stringByStandardizingPath isEqual:selWS.path.stringByStandardizingPath]);

        // Existing authorized workspace covering all approved rows is reused immediately (no prompt).
        app.selectionIsFiles = YES;
        app.selectedFileURLs = @[trkRoot, trkIb];
        app.workspaceURL = selWS;
        BOOL reusedOK = [app ensureAuthorizedWorkspaceForOperations:@[hintRootRow, hintInboxRow]];
        report[@"v09_workspace_auth_reuse_no_prompt"] = @(reusedOK && app.selectionIsFiles && app.selectedFileURLs.count == 2);

        // Unverified workspace (missing marker) or file outside workspace refused without mutating state.
        NSURL *noMarkerDir = [tmp URLByAppendingPathComponent:@"NoMarkerWS" isDirectory:YES];
        [fm createDirectoryAtURL:noMarkerDir withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions: @0700} error:nil];
        NSString *unvReason = nil;
        BOOL unvRefused = ![app validateAndAttachWorkspaceURL:noMarkerDir forRows:@[hintRootRow] scoped:NO reason:&unvReason];
        CKOrgRow *outRow = [[CKOrgRow alloc] init];
        outRow.originalFilename = @"outside_doc.txt";
        outRow.sourcePath = selOut.path;
        outRow.moveApproved = YES;
        NSString *outReason = nil;
        BOOL outRefused = ![app validateAndAttachWorkspaceURL:selWS forRows:@[outRow] scoped:NO reason:&outReason];
        BOOL statePreserved = ([app.workspaceURL.path.stringByStandardizingPath isEqual:selWS.path.stringByStandardizingPath] &&
                               app.selectionIsFiles && app.selectedFileURLs.count == 2);
        report[@"v09_workspace_auth_refuses_unverified_or_outside"] = @(unvRefused && outRefused && statePreserved &&
                                                                        unvReason.length > 0 && outReason.length > 0);

        // Direct execution with already-authorized workspace preserves individual file selection scope.
        NSURL *directFile = [selWS URLByAppendingPathComponent:@"direct_exec.txt"];
        [@"Direct execution test file\n" writeToURL:directFile atomically:YES encoding:NSUTF8StringEncoding error:nil];
        struct stat dSt; lstat(directFile.path.fileSystemRepresentation, &dSt);
        NSString *dHash = CKSHA256OfFile(directFile) ?: @"";
        CKOrgRow *dRow = [[CKOrgRow alloc] init];
        dRow.originalFilename = @"direct_exec.txt"; dRow.sourcePath = directFile.path; dRow.renameApproved = YES;
        app.selectionIsFiles = YES;
        app.selectedFileURLs = @[directFile];
        app.workspaceURL = selWS;
        BOOL canDirect = [app ensureAuthorizedWorkspaceForOperations:@[dRow]];
        CKPlannedOperation *dOp = [[CKPlannedOperation alloc] init];
        dOp.opID = @"direct-1"; dOp.originalPath = directFile.path; dOp.originalFilename = @"direct_exec.txt";
        dOp.category = @"Needs review"; dOp.destinationDir = selWS.path; dOp.suggestedFilename = @"direct_exec_done.txt";
        dOp.moveApproved = NO; dOp.renameApproved = YES;
        dOp.sourceInode = (uint64_t)dSt.st_ino; dOp.sourceSize = (uint64_t)dSt.st_size; dOp.sourceSHA256 = dHash;
        CKOperationResult *dRes = CKExecuteApprovedBatch(@[dOp], selWS, trkJournal, nil).firstObject;
        CKOperationResult *dUndo = CKUndoLastOperation(selWS, trkJournal);
        report[@"v09_workspace_auth_direct_exec_preserves_scope"] = @(canDirect && dRes.success && dUndo.success &&
                                                                      app.selectionIsFiles &&
                                                                      [dHash isEqual:(CKSHA256OfFile(directFile) ?: @"")]);

        [fm removeItemAtURL:tmp error:nil];
        [fm removeItemAtURL:outside error:nil];
        BOOL allOK = YES;
        for (NSString *k in report) if (![report[k] boolValue]) allOK = NO;
        report[@"all_passed"] = @(allOK);
        NSData *j = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:nil];
        if (j) { fwrite(j.bytes, 1, j.length, stdout); fputc('\n', stdout); }
        return allOK ? 0 : 1;
    }
}

int main(int argc, const char *argv[]) {
    if (argc == 2 && strcmp(argv[1], "--verify-isolation") == 0) return CKRunVerifyIsolation(NULL);
    if (argc == 3 && strcmp(argv[1], "--verify-isolation") == 0) return CKRunVerifyIsolation(argv[2]);
    if (argc == 2 && strcmp(argv[1], "--test-file-organizer") == 0) return CKRunTestOrganizer();
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        CKFileOrganizerApp *delegate = [[CKFileOrganizerApp alloc] init];
        app.delegate = delegate;
        [app run];
    }
    return 0;
}
