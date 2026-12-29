#import "user_rules.h"
#import "folder_mapping.h"
#import <sys/stat.h>

static const NSUInteger CKMaxUserRules = 100;

static NSSet<NSString *> *CKAllowedRuleExtensions(void) {
    return [NSSet setWithArray:@[@"", @"txt", @"csv", @"pdf", @"docx"]];
}

static NSSet<NSString *> *CKAllowedFilenameStyles(void) {
    return [NSSet setWithArray:@[@"preserve", @"snake_case", @"kebab_case", @"date_prefix"]];
}

static BOOL CKHasControlChars(NSString *s) {
    return [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound;
}

BOOL CKIsSafeRuleFolderPath(NSString *folder) {
    if (![folder isKindOfClass:NSString.class] || folder.length == 0 || folder.length > 120) return NO;
    if ([folder hasPrefix:@"/"] || [folder hasPrefix:@"~"] || [folder hasPrefix:@"."]) return NO;
    if ([folder containsString:@"\\"] || [folder containsString:@":"] || CKHasControlChars(folder)) return NO;
    if (CKIsCloudBackedPath(folder)) return NO;
    NSString *low = folder.lowercaseString;
    for (NSString *cloudToken in @[@"mobile documents", @"com~apple~clouddocs", @"icloud", @"dropbox", @"onedrive", @"google drive"]) {
        if ([low containsString:cloudToken]) return NO;
    }
    NSArray<NSString *> *parts = [folder pathComponents];
    if (parts.count == 0 || parts.count > 5) return NO;
    for (NSString *part in parts) {
        if (part.length == 0 || [part isEqual:@"."] || [part isEqual:@".."]) return NO;
    }
    return YES;
}

BOOL CKValidateRule(CKUserRule *rule, NSString **errorOut) {
    if (!rule) {
        if (errorOut) *errorOut = @"Rule is nil.";
        return NO;
    }
    if (![rule.ruleID isKindOfClass:NSString.class] || rule.ruleID.length == 0 || rule.ruleID.length > 64 || CKHasControlChars(rule.ruleID)) {
        if (errorOut) *errorOut = @"Invalid rule ID.";
        return NO;
    }
    if (![rule.name isKindOfClass:NSString.class] || rule.name.length == 0 || rule.name.length > 80 || CKHasControlChars(rule.name)) {
        if (errorOut) *errorOut = @"Rule name must be 1–80 printable characters.";
        return NO;
    }
    NSString *ext = (rule.matchExtension ?: @"").lowercaseString;
    if (![CKAllowedRuleExtensions() containsObject:ext]) {
        if (errorOut) *errorOut = @"Unsupported rule extension.";
        return NO;
    }
    NSString *fnMatch = rule.matchFilenameContains ?: @"";
    if (fnMatch.length > 60 || [fnMatch containsString:@"/"] || [fnMatch containsString:@"\\"] ||
        [fnMatch containsString:@".."] || CKHasControlChars(fnMatch)) {
        if (errorOut) *errorOut = @"Invalid filename match pattern.";
        return NO;
    }
    NSString *kw = rule.matchKeyword ?: @"";
    if (kw.length > 60 || CKHasControlChars(kw)) {
        if (errorOut) *errorOut = @"Invalid keyword match (max 60 printable chars).";
        return NO;
    }
    if (ext.length == 0 && fnMatch.length == 0 && kw.length == 0) {
        if (errorOut) *errorOut = @"Rule must specify at least one matcher (extension, filename substring, or keyword).";
        return NO;
    }
    if (![rule.targetCategory isKindOfClass:NSString.class] || rule.targetCategory.length == 0 ||
        rule.targetCategory.length > 60 || [rule.targetCategory containsString:@"/"] ||
        [rule.targetCategory containsString:@".."] || CKHasControlChars(rule.targetCategory)) {
        if (errorOut) *errorOut = @"Invalid target category.";
        return NO;
    }
    if (!rule.alwaysReview && !CKIsSafeRuleFolderPath(rule.targetFolder)) {
        if (errorOut) *errorOut = @"Invalid or unsafe target folder path (relative workspace path only; no traversal or cloud paths).";
        return NO;
    }
    if (![CKAllowedFilenameStyles() containsObject:rule.filenameStyle ?: @"preserve"]) {
        if (errorOut) *errorOut = @"Unsupported filename style.";
        return NO;
    }
    return YES;
}

@implementation CKUserRule

- (id)copyWithZone:(NSZone *)zone {
    CKUserRule *c = [[[self class] allocWithZone:zone] init];
    c.ruleID = self.ruleID;
    c.name = self.name;
    c.enabled = self.enabled;
    c.matchExtension = self.matchExtension;
    c.matchFilenameContains = self.matchFilenameContains;
    c.matchKeyword = self.matchKeyword;
    c.targetCategory = self.targetCategory;
    c.targetFolder = self.targetFolder;
    c.filenameStyle = self.filenameStyle;
    c.preserveName = self.preserveName;
    c.useYearMonth = self.useYearMonth;
    c.alwaysReview = self.alwaysReview;
    return c;
}

- (NSDictionary *)toDictionary {
    return @{
        @"rule_id": self.ruleID ?: @"",
        @"name": self.name ?: @"",
        @"enabled": @(self.enabled),
        @"match_extension": (self.matchExtension ?: @"").lowercaseString,
        @"match_filename_contains": self.matchFilenameContains ?: @"",
        @"match_keyword": self.matchKeyword ?: @"",
        @"target_category": self.targetCategory ?: @"",
        @"target_folder": self.targetFolder ?: @"",
        @"filename_style": self.filenameStyle ?: @"preserve",
        @"preserve_name": @(self.preserveName),
        @"use_year_month": @(self.useYearMonth),
        @"always_review": @(self.alwaysReview),
    };
}

+ (instancetype)fromDictionary:(NSDictionary *)dict error:(NSString **)errorOut {
    if (![dict isKindOfClass:NSDictionary.class]) {
        if (errorOut) *errorOut = @"Rule entry must be a dictionary.";
        return nil;
    }
    NSSet *expected = [NSSet setWithArray:@[
        @"rule_id", @"name", @"enabled", @"match_extension", @"match_filename_contains",
        @"match_keyword", @"target_category", @"target_folder", @"filename_style",
        @"preserve_name", @"use_year_month", @"always_review",
    ]];
    if (![[NSSet setWithArray:dict.allKeys ?: @[]] isEqual:expected]) {
        if (errorOut) *errorOut = @"Rule entry has missing or unexpected fields.";
        return nil;
    }
    for (NSString *k in @[@"rule_id", @"name", @"match_extension", @"match_filename_contains",
                          @"match_keyword", @"target_category", @"target_folder", @"filename_style"]) {
        if (![dict[k] isKindOfClass:NSString.class]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"Rule field '%@' must be a string.", k];
            return nil;
        }
    }
    for (NSString *k in @[@"enabled", @"preserve_name", @"use_year_month", @"always_review"]) {
        if (![dict[k] isKindOfClass:NSNumber.class]) {
            if (errorOut) *errorOut = [NSString stringWithFormat:@"Rule field '%@' must be a boolean.", k];
            return nil;
        }
    }
    CKUserRule *r = [[CKUserRule alloc] init];
    r.ruleID = dict[@"rule_id"];
    r.name = dict[@"name"];
    r.enabled = [dict[@"enabled"] boolValue];
    r.matchExtension = [dict[@"match_extension"] lowercaseString];
    r.matchFilenameContains = dict[@"match_filename_contains"];
    r.matchKeyword = dict[@"match_keyword"];
    r.targetCategory = dict[@"target_category"];
    r.targetFolder = dict[@"target_folder"];
    r.filenameStyle = dict[@"filename_style"];
    r.preserveName = [dict[@"preserve_name"] boolValue];
    r.useYearMonth = [dict[@"use_year_month"] boolValue];
    r.alwaysReview = [dict[@"always_review"] boolValue];
    if (!CKValidateRule(r, errorOut)) return nil;
    return r;
}

@end

@implementation CKRuleEvaluation
@end

NSArray<CKUserRule *> *CKLoadUserRulesStrict(NSURL *rulesURL, BOOL *corruptedOut, NSString **errorOut) {
    if (corruptedOut) *corruptedOut = NO;
    if (!rulesURL || !rulesURL.isFileURL) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Rules URL is invalid.";
        return nil;
    }
    if (![[NSFileManager defaultManager] fileExistsAtPath:rulesURL.path]) {
        return @[];
    }
    struct stat st;
    if (lstat(rulesURL.fileSystemRepresentation, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Rules file is not a regular file (possible symlink).";
        return nil;
    }
    NSData *data = [NSData dataWithContentsOfURL:rulesURL];
    if (!data || data.length > 256 * 1024) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Rules file is unreadable or oversized.";
        return nil;
    }
    NSError *plistErr = nil;
    id obj = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:nil error:&plistErr];
    if (![obj isKindOfClass:NSArray.class] || plistErr != nil) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Rules file is corrupted (invalid plist array).";
        return nil;
    }
    NSArray *arr = (NSArray *)obj;
    if (arr.count > CKMaxUserRules) {
        if (corruptedOut) *corruptedOut = YES;
        if (errorOut) *errorOut = @"Rules file exceeds maximum allowed rule count.";
        return nil;
    }
    NSMutableArray<CKUserRule *> *out = [NSMutableArray arrayWithCapacity:arr.count];
    for (id item in arr) {
        CKUserRule *r = [CKUserRule fromDictionary:item error:errorOut];
        if (!r) {
            if (corruptedOut) *corruptedOut = YES;
            return nil;
        }
        [out addObject:r];
    }
    return out;
}

BOOL CKSaveUserRules(NSArray<CKUserRule *> *rules, NSURL *rulesURL, NSString **errorOut) {
    if (!rulesURL || !rulesURL.isFileURL || rules.count > CKMaxUserRules) {
        if (errorOut) *errorOut = @"Invalid rules save arguments.";
        return NO;
    }
    NSMutableArray<NSDictionary *> *dicts = [NSMutableArray arrayWithCapacity:rules.count];
    for (CKUserRule *r in rules) {
        if (!CKValidateRule(r, errorOut)) return NO;
        [dicts addObject:[r toDictionary]];
    }
    NSData *data = [NSPropertyListSerialization dataWithPropertyList:dicts format:NSPropertyListXMLFormat_v1_0 options:0 error:nil];
    if (!data) {
        if (errorOut) *errorOut = @"Failed to serialize rules plist.";
        return NO;
    }
    if (![data writeToURL:rulesURL options:NSDataWritingAtomic error:nil]) {
        if (errorOut) *errorOut = @"Failed to write rules file atomically.";
        return NO;
    }
    chmod(rulesURL.fileSystemRepresentation, 0600);
    return YES;
}

BOOL CKExportUserRules(NSArray<CKUserRule *> *rules, NSURL *exportURL, NSString **errorOut) {
    return CKSaveUserRules(rules, exportURL, errorOut);
}

NSArray<CKUserRule *> *CKImportUserRules(NSURL *importURL, NSString **errorOut) {
    BOOL corrupted = NO;
    NSArray<CKUserRule *> *rules = CKLoadUserRulesStrict(importURL, &corrupted, errorOut);
    if (!rules || corrupted) return nil;
    return rules;
}

static NSString *CKExtractYearMonth(NSString * _Nullable text, NSDate * _Nullable refDate) {
    if (text.length > 0) {
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"\\b(20\\d{2})-(0[1-9]|1[0-2])\\b" options:0 error:nil];
        NSTextCheckingResult *m = [re firstMatchInString:text options:0 range:NSMakeRange(0, text.length)];
        if (m && m.numberOfRanges >= 3) {
            NSString *y = [text substringWithRange:[m rangeAtIndex:1]];
            NSString *mo = [text substringWithRange:[m rangeAtIndex:2]];
            return [NSString stringWithFormat:@"%@/%@", y, mo];
        }
    }
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    df.dateFormat = @"yyyy/MM";
    return [df stringFromDate:refDate ?: [NSDate date]];
}

CKRuleEvaluation *CKEvaluateUserRules(NSArray<CKUserRule *> *rules,
                                      NSString *filename,
                                      NSString *extension,
                                      NSString *text,
                                      NSDate *referenceDate) {
    CKRuleEvaluation *ev = [[CKRuleEvaluation alloc] init];
    ev.explanation = @"";
    if (rules.count == 0) return ev;

    NSString *fnLow = (filename ?: @"").lowercaseString;
    NSString *extLow = (extension ?: @"").lowercaseString;
    NSString *textLow = (text ?: @"").lowercaseString;

    NSMutableArray<CKUserRule *> *matched = [NSMutableArray array];
    for (CKUserRule *r in rules) {
        if (!r.enabled) continue;
        if (r.matchExtension.length > 0 && ![extLow isEqual:r.matchExtension.lowercaseString]) continue;
        if (r.matchFilenameContains.length > 0 && ![fnLow containsString:r.matchFilenameContains.lowercaseString]) continue;
        if (r.matchKeyword.length > 0 && ![textLow containsString:r.matchKeyword.lowercaseString]) continue;
        [matched addObject:r];
    }
    if (matched.count == 0) return ev;

    ev.matched = YES;
    if (matched.count > 1) {
        CKUserRule *first = matched.firstObject;
        for (NSUInteger i = 1; i < matched.count; i++) {
            CKUserRule *other = matched[i];
            if (other.alwaysReview != first.alwaysReview ||
                ![other.targetFolder isEqual:first.targetFolder] ||
                ![other.targetCategory isEqual:first.targetCategory] ||
                ![other.filenameStyle isEqual:first.filenameStyle] ||
                other.preserveName != first.preserveName ||
                other.useYearMonth != first.useYearMonth) {
                ev.conflict = YES;
                ev.alwaysReview = YES;
                ev.preserveName = YES;
                ev.category = @"Needs review";
                ev.folder = @"Needs review";
                ev.matchedRuleName = [NSString stringWithFormat:@"%@ vs %@", first.name, other.name];
                ev.explanation = [NSString stringWithFormat:@"Conflicting user rules (%@ vs %@); manual review required.", first.name, other.name];
                return ev;
            }
        }
    }

    CKUserRule *winner = matched.firstObject;
    ev.matchedRuleName = winner.name;
    ev.alwaysReview = winner.alwaysReview;
    ev.preserveName = winner.preserveName || [winner.filenameStyle isEqual:@"preserve"] || winner.alwaysReview;
    ev.filenameStyle = winner.filenameStyle ?: @"preserve";
    if (winner.alwaysReview) {
        ev.category = @"Needs review";
        ev.folder = @"Needs review";
        ev.explanation = [NSString stringWithFormat:@"Matched always-review rule '%@'.", winner.name];
        return ev;
    }
    ev.category = winner.targetCategory;
    if (winner.useYearMonth) {
        NSString *ym = CKExtractYearMonth(text, referenceDate);
        ev.folder = [NSString stringWithFormat:@"%@/%@", winner.targetFolder, ym];
    } else {
        ev.folder = winner.targetFolder;
    }
    ev.explanation = [NSString stringWithFormat:@"Matched explicit user rule '%@' (LLM skipped).", winner.name];
    return ev;
}

NSString *CKFormatFilenameWithStyle(NSString *originalFilename,
                                    NSString *extension,
                                    NSString *style,
                                    NSDate *referenceDate) {
    NSString *ext = (extension.length > 0 ? extension : originalFilename.pathExtension).lowercaseString;
    if (!style || [style isEqual:@"preserve"]) return originalFilename;
    NSString *stem = originalFilename.stringByDeletingPathExtension ?: originalFilename;
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"[^a-zA-Z0-9]+" options:0 error:nil];
    NSString *sep = [style isEqual:@"kebab_case"] ? @"-" : @"_";
    NSString *clean = [[re stringByReplacingMatchesInString:stem.lowercaseString options:0 range:NSMakeRange(0, stem.length) withTemplate:sep]
                       stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"_-"]];
    if (clean.length == 0) return originalFilename;
    if ([style isEqual:@"date_prefix"]) {
        NSDateFormatter *df = [[NSDateFormatter alloc] init];
        df.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        df.dateFormat = @"yyyy-MM-dd";
        clean = [NSString stringWithFormat:@"%@_%@", [df stringFromDate:referenceDate ?: [NSDate date]], clean];
    }
    NSString *candidate = ext.length > 0 ? [NSString stringWithFormat:@"%@.%@", clean, ext] : clean;
    return candidate.length <= 120 ? candidate : originalFilename;
}

CKUserRule *CKValidateRuleProposal(NSDictionary *proposal, NSString **errorOut) {
    if (![proposal isKindOfClass:NSDictionary.class]) {
        if (errorOut) *errorOut = @"Rule proposal must be a dictionary.";
        return nil;
    }
    NSMutableDictionary *copy = [proposal mutableCopy];
    if (!copy[@"rule_id"]) copy[@"rule_id"] = [NSUUID UUID].UUIDString;
    copy[@"enabled"] = @NO; // LLM proposals are NEVER enabled or authorized automatically.
    return [CKUserRule fromDictionary:copy error:errorOut];
}
