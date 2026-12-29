#import "rules_ui.h"

@interface CKRulesPreferencesController ()
@property(nonatomic, strong, readwrite) NSWindow *window;
@property(nonatomic, strong, readwrite) NSURL *rulesURL;
@property(nonatomic, strong, readwrite) NSMutableArray<CKUserRule *> *rules;
@property(nonatomic, strong) NSTableView *tableView;
@property(nonatomic, strong) NSTextField *statusLabel;
@property(nonatomic) BOOL loadCorrupted;
@end

@implementation CKRulesPreferencesController

- (instancetype)initWithRulesURL:(NSURL *)rulesURL {
    self = [super init];
    if (self) {
        _rulesURL = rulesURL;
        _rules = [NSMutableArray array];
        [self buildWindow];
        [self reloadRules];
    }
    return self;
}

- (void)buildWindow {
    self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0, 0, 820, 440)
                                              styleMask:(NSWindowStyleMaskTitled | NSWindowStyleMaskClosable | NSWindowStyleMaskResizable)
                                                backing:NSBackingStoreBuffered
                                                  defer:NO];
    self.window.title = @"Organization Rules & Preferences (Local Only)";
    self.window.minSize = NSMakeSize(700, 340);
    NSView *c = self.window.contentView;

    self.statusLabel = [NSTextField labelWithString:@"Rules are stored locally inside the app container. No document contents or personal data are stored."];
    self.statusLabel.frame = NSMakeRect(16, 404, 788, 20);
    self.statusLabel.autoresizingMask = NSViewWidthSizable | NSViewMinYMargin;
    [c addSubview:self.statusLabel];

    NSScrollView *sv = [[NSScrollView alloc] initWithFrame:NSMakeRect(16, 56, 788, 340)];
    sv.hasVerticalScroller = YES;
    sv.borderType = NSBezelBorder;
    sv.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;

    self.tableView = [[NSTableView alloc] initWithFrame:sv.bounds];
    self.tableView.dataSource = self;
    self.tableView.delegate = self;
    self.tableView.usesAlternatingRowBackgroundColors = YES;
    self.tableView.rowHeight = 24;

    NSArray *cols = @[
        @[@"enabled", @"On", @38],
        @[@"name", @"Rule Name", @150],
        @[@"match", @"Matches", @170],
        @[@"category", @"Category", @110],
        @[@"folder", @"Target Folder", @160],
        @[@"flags", @"Options", @140],
    ];
    for (NSArray *spec in cols) {
        NSTableColumn *col = [[NSTableColumn alloc] initWithIdentifier:spec[0]];
        col.title = spec[1];
        col.width = [spec[2] doubleValue];
        [self.tableView addTableColumn:col];
    }
    sv.documentView = self.tableView;
    [c addSubview:sv];

    NSButton *addBtn = [self makeButton:@"Add…" frame:NSMakeRect(16, 16, 76, 28) action:@selector(addRuleClicked:)];
    NSButton *editBtn = [self makeButton:@"Edit…" frame:NSMakeRect(98, 16, 76, 28) action:@selector(editRuleClicked:)];
    NSButton *delBtn = [self makeButton:@"Delete" frame:NSMakeRect(180, 16, 76, 28) action:@selector(deleteRuleClicked:)];
    NSButton *resetBtn = [self makeButton:@"Reset All" frame:NSMakeRect(262, 16, 92, 28) action:@selector(resetRulesClicked:)];
    NSButton *importBtn = [self makeButton:@"Import…" frame:NSMakeRect(622, 16, 86, 28) action:@selector(importRulesClicked:)];
    NSButton *exportBtn = [self makeButton:@"Export…" frame:NSMakeRect(716, 16, 88, 28) action:@selector(exportRulesClicked:)];
    importBtn.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    exportBtn.autoresizingMask = NSViewMinXMargin | NSViewMaxYMargin;
    for (NSButton *b in @[addBtn, editBtn, delBtn, resetBtn, importBtn, exportBtn]) {
        [c addSubview:b];
    }
}

- (NSButton *)makeButton:(NSString *)title frame:(NSRect)frame action:(SEL)action {
    NSButton *b = [[NSButton alloc] initWithFrame:frame];
    b.title = title;
    b.target = self;
    b.action = action;
    b.bezelStyle = NSBezelStyleRounded;
    b.autoresizingMask = NSViewMaxYMargin;
    return b;
}

- (void)showWindow {
    [self reloadRules];
    [self.window center];
    [self.window makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
}

- (void)reloadRules {
    BOOL corrupted = NO;
    NSString *err = nil;
    NSArray<CKUserRule *> *loaded = CKLoadUserRulesStrict(self.rulesURL, &corrupted, &err);
    self.loadCorrupted = corrupted;
    [self.rules removeAllObjects];
    if (loaded && !corrupted) {
        [self.rules addObjectsFromArray:loaded];
        self.statusLabel.stringValue = [NSString stringWithFormat:@"%lu local organization rule(s) loaded.", (unsigned long)self.rules.count];
    } else {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Rules file corrupted (fail-closed): %@", err ?: @"unreadable"];
    }
    [self.tableView reloadData];
}

- (BOOL)persistAndNotify {
    NSString *err = nil;
    if (!CKSaveUserRules(self.rules, self.rulesURL, &err)) {
        self.statusLabel.stringValue = err ?: @"Failed to save rules.";
        return NO;
    }
    self.loadCorrupted = NO;
    [self.tableView reloadData];
    if (self.onRulesChanged) self.onRulesChanged([self.rules copy]);
    return YES;
}

- (CKUserRule *)promptRuleEditor:(CKUserRule * _Nullable)existing {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.messageText = existing ? @"Edit Organization Rule" : @"New Organization Rule";
    alert.informativeText = @"Security rules always take priority. No rule can bypass Move or Rename approval.";

    NSView *v = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 440, 290)];
    NSTextField *nameF = [self addField:@"Rule name:" y:260 value:existing.name ?: @"" toView:v];
    NSTextField *extF = [self addField:@"Extension (optional):" y:228 value:existing.matchExtension ?: @"" toView:v];
    NSTextField *fnF = [self addField:@"Filename contains:" y:196 value:existing.matchFilenameContains ?: @"" toView:v];
    NSTextField *kwF = [self addField:@"Content keyword:" y:164 value:existing.matchKeyword ?: @"" toView:v];
    NSTextField *catF = [self addField:@"Target category:" y:132 value:existing.targetCategory ?: @"Custom" toView:v];
    NSTextField *fldF = [self addField:@"Target folder:" y:100 value:existing.targetFolder ?: @"Other" toView:v];

    NSTextField *styleLbl = [NSTextField labelWithString:@"Filename style:"];
    styleLbl.frame = NSMakeRect(0, 68, 145, 22);
    [v addSubview:styleLbl];
    NSPopUpButton *stylePop = [[NSPopUpButton alloc] initWithFrame:NSMakeRect(150, 66, 280, 26) pullsDown:NO];
    [stylePop addItemsWithTitles:@[@"preserve", @"snake_case", @"kebab_case", @"date_prefix"]];
    if (existing.filenameStyle) [stylePop selectItemWithTitle:existing.filenameStyle];
    [v addSubview:stylePop];

    NSButton *preserveCB = [NSButton checkboxWithTitle:@"Preserve original name" target:nil action:nil];
    preserveCB.frame = NSMakeRect(0, 36, 200, 22);
    preserveCB.state = existing.preserveName ? NSControlStateValueOn : NSControlStateValueOff;
    [v addSubview:preserveCB];

    NSButton *ymCB = [NSButton checkboxWithTitle:@"Use YYYY/MM subfolders" target:nil action:nil];
    ymCB.frame = NSMakeRect(210, 36, 220, 22);
    ymCB.state = existing.useYearMonth ? NSControlStateValueOn : NSControlStateValueOff;
    [v addSubview:ymCB];

    NSButton *reviewCB = [NSButton checkboxWithTitle:@"Always require manual review" target:nil action:nil];
    reviewCB.frame = NSMakeRect(0, 8, 260, 22);
    reviewCB.state = existing.alwaysReview ? NSControlStateValueOn : NSControlStateValueOff;
    [v addSubview:reviewCB];

    alert.accessoryView = v;
    [alert addButtonWithTitle:@"Save Rule"];
    [alert addButtonWithTitle:@"Cancel"];
    if ([alert runModal] != NSAlertFirstButtonReturn) return nil;

    CKUserRule *r = existing ? [existing copy] : [[CKUserRule alloc] init];
    if (!r.ruleID.length) r.ruleID = [NSUUID UUID].UUIDString;
    if (!existing) r.enabled = YES;
    r.name = [nameF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    r.matchExtension = [[extF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] lowercaseString];
    r.matchFilenameContains = [fnF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    r.matchKeyword = [kwF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    r.targetCategory = [catF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    r.targetFolder = [fldF.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    r.filenameStyle = stylePop.titleOfSelectedItem ?: @"preserve";
    r.preserveName = (preserveCB.state == NSControlStateValueOn);
    r.useYearMonth = (ymCB.state == NSControlStateValueOn);
    r.alwaysReview = (reviewCB.state == NSControlStateValueOn);

    NSString *err = nil;
    if (!CKValidateRule(r, &err)) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Rule rejected: %@", err ?: @"invalid"];
        return nil;
    }
    return r;
}

- (NSTextField *)addField:(NSString *)label y:(CGFloat)y value:(NSString *)value toView:(NSView *)v {
    NSTextField *lbl = [NSTextField labelWithString:label];
    lbl.frame = NSMakeRect(0, y, 145, 22);
    [v addSubview:lbl];
    NSTextField *f = [[NSTextField alloc] initWithFrame:NSMakeRect(150, y - 1, 280, 24)];
    f.stringValue = value ?: @"";
    [v addSubview:f];
    return f;
}

- (void)addRuleClicked:(id)sender {
    (void)sender;
    if (self.loadCorrupted) {
        self.statusLabel.stringValue = @"Cannot modify corrupted rules file; use Reset All after reviewing.";
        return;
    }
    CKUserRule *r = [self promptRuleEditor:nil];
    if (!r) return;
    [self.rules addObject:r];
    if ([self persistAndNotify]) self.statusLabel.stringValue = [NSString stringWithFormat:@"Saved rule '%@'.", r.name];
}

- (void)editRuleClicked:(id)sender {
    (void)sender;
    NSInteger row = self.tableView.selectedRow;
    if (row < 0 || row >= (NSInteger)self.rules.count) return;
    CKUserRule *updated = [self promptRuleEditor:self.rules[(NSUInteger)row]];
    if (!updated) return;
    self.rules[(NSUInteger)row] = updated;
    if ([self persistAndNotify]) self.statusLabel.stringValue = [NSString stringWithFormat:@"Updated rule '%@'.", updated.name];
}

- (void)deleteRuleClicked:(id)sender {
    (void)sender;
    NSInteger row = self.tableView.selectedRow;
    if (row < 0 || row >= (NSInteger)self.rules.count) return;
    [self.rules removeObjectAtIndex:(NSUInteger)row];
    if ([self persistAndNotify]) self.statusLabel.stringValue = @"Rule deleted.";
}

- (void)resetRulesClicked:(id)sender {
    (void)sender;
    NSAlert *a = [[NSAlert alloc] init];
    a.messageText = @"Reset all local organization rules?";
    a.informativeText = @"All custom rules will be removed. Built-in classification defaults remain unchanged.";
    [a addButtonWithTitle:@"Reset Rules"];
    [a addButtonWithTitle:@"Cancel"];
    if ([a runModal] != NSAlertFirstButtonReturn) return;
    [self.rules removeAllObjects];
    if ([self persistAndNotify]) self.statusLabel.stringValue = @"All custom rules cleared.";
}

- (void)exportRulesClicked:(id)sender {
    (void)sender;
    NSSavePanel *p = [NSSavePanel savePanel];
    p.nameFieldStringValue = @"cursorkitty-rules.plist";
    if ([p runModal] != NSModalResponseOK || !p.URL) return;
    NSString *err = nil;
    if (CKExportUserRules(self.rules, p.URL, &err)) {
        self.statusLabel.stringValue = @"Exported validated rules locally.";
    } else {
        self.statusLabel.stringValue = err ?: @"Export failed.";
    }
}

- (void)importRulesClicked:(id)sender {
    (void)sender;
    NSOpenPanel *p = [NSOpenPanel openPanel];
    p.canChooseFiles = YES;
    p.canChooseDirectories = NO;
    p.allowsMultipleSelection = NO;
    if ([p runModal] != NSModalResponseOK || !p.URL) return;
    NSString *err = nil;
    NSArray<CKUserRule *> *imported = CKImportUserRules(p.URL, &err);
    if (!imported) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Import rejected: %@", err ?: @"invalid"];
        return;
    }
    [self.rules removeAllObjects];
    [self.rules addObjectsFromArray:imported];
    if ([self persistAndNotify]) {
        self.statusLabel.stringValue = [NSString stringWithFormat:@"Imported %lu validated rule(s).", (unsigned long)imported.count];
    }
}

#pragma mark - NSTableViewDataSource / Delegate

- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView;
    return (NSInteger)self.rules.count;
}

- (NSView *)tableView:(NSTableView *)tableView viewForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row {
    (void)tableView;
    if (row < 0 || row >= (NSInteger)self.rules.count) return nil;
    CKUserRule *r = self.rules[(NSUInteger)row];
    NSString *ident = tableColumn.identifier;
    if ([ident isEqual:@"enabled"]) {
        NSButton *cb = [NSButton checkboxWithTitle:@"" target:self action:@selector(toggleRuleEnabled:)];
        cb.tag = row;
        cb.state = r.enabled ? NSControlStateValueOn : NSControlStateValueOff;
        return cb;
    }
    NSString *text = @"";
    if ([ident isEqual:@"name"]) text = r.name;
    else if ([ident isEqual:@"match"]) {
        NSMutableArray *parts = [NSMutableArray array];
        if (r.matchExtension.length) [parts addObject:[NSString stringWithFormat:@"ext:%@", r.matchExtension]];
        if (r.matchFilenameContains.length) [parts addObject:[NSString stringWithFormat:@"fn:%@", r.matchFilenameContains]];
        if (r.matchKeyword.length) [parts addObject:[NSString stringWithFormat:@"kw:%@", r.matchKeyword]];
        text = [parts componentsJoinedByString:@" "];
    } else if ([ident isEqual:@"category"]) text = r.targetCategory;
    else if ([ident isEqual:@"folder"]) text = r.alwaysReview ? @"Needs review" : r.targetFolder;
    else if ([ident isEqual:@"flags"]) {
        NSMutableArray *f = [NSMutableArray array];
        if (r.preserveName) [f addObject:@"preserve"];
        if (r.useYearMonth) [f addObject:@"YYYY/MM"];
        if (r.alwaysReview) [f addObject:@"always-review"];
        text = f.count ? [f componentsJoinedByString:@", "] : r.filenameStyle;
    }
    return [NSTextField labelWithString:text ?: @""];
}

- (void)toggleRuleEnabled:(NSButton *)sender {
    NSInteger idx = sender.tag;
    if (idx < 0 || idx >= (NSInteger)self.rules.count) return;
    self.rules[(NSUInteger)idx].enabled = (sender.state == NSControlStateValueOn);
    (void)[self persistAndNotify];
}

@end
