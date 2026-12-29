#ifndef CURSORKITTY_USER_RULES_H
#define CURSORKITTY_USER_RULES_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CKUserRule : NSObject <NSCopying>
@property(nonatomic, copy) NSString *ruleID;
@property(nonatomic, copy) NSString *name;
@property(nonatomic) BOOL enabled;
@property(nonatomic, copy) NSString *matchExtension;         // "", "txt", "csv", "pdf", "docx"
@property(nonatomic, copy) NSString *matchFilenameContains;  // optional substring
@property(nonatomic, copy) NSString *matchKeyword;           // optional keyword (no doc content stored)
@property(nonatomic, copy) NSString *targetCategory;         // custom category label
@property(nonatomic, copy) NSString *targetFolder;           // relative folder inside workspace
@property(nonatomic, copy) NSString *filenameStyle;          // "preserve", "snake_case", "kebab_case", "date_prefix"
@property(nonatomic) BOOL preserveName;
@property(nonatomic) BOOL useYearMonth;
@property(nonatomic) BOOL alwaysReview;

- (NSDictionary *)toDictionary;
+ (nullable instancetype)fromDictionary:(NSDictionary *)dict error:(NSString * _Nullable * _Nullable)errorOut;
@end

@interface CKRuleEvaluation : NSObject
@property(nonatomic) BOOL matched;
@property(nonatomic) BOOL conflict;
@property(nonatomic) BOOL alwaysReview;
@property(nonatomic) BOOL preserveName;
@property(nonatomic, copy, nullable) NSString *matchedRuleName;
@property(nonatomic, copy, nullable) NSString *category;
@property(nonatomic, copy, nullable) NSString *folder;
@property(nonatomic, copy, nullable) NSString *filenameStyle;
@property(nonatomic, copy) NSString *explanation;
@end

BOOL CKIsSafeRuleFolderPath(NSString *folder);
BOOL CKValidateRule(CKUserRule *rule, NSString * _Nullable * _Nullable errorOut);
NSArray<CKUserRule *> * _Nullable CKLoadUserRulesStrict(NSURL *rulesURL,
                                                        BOOL * _Nullable corruptedOut,
                                                        NSString * _Nullable * _Nullable errorOut);
BOOL CKSaveUserRules(NSArray<CKUserRule *> *rules, NSURL *rulesURL, NSString * _Nullable * _Nullable errorOut);
BOOL CKExportUserRules(NSArray<CKUserRule *> *rules, NSURL *exportURL, NSString * _Nullable * _Nullable errorOut);
NSArray<CKUserRule *> * _Nullable CKImportUserRules(NSURL *importURL, NSString * _Nullable * _Nullable errorOut);

// Evaluates ONLY enabled user rules deterministically BEFORE activating the LLM.
// Never bypasses security blocks or move/rename approval.
CKRuleEvaluation *CKEvaluateUserRules(NSArray<CKUserRule *> *rules,
                                      NSString *filename,
                                      NSString *extension,
                                      NSString * _Nullable text,
                                      NSDate * _Nullable referenceDate);

NSString *CKFormatFilenameWithStyle(NSString *originalFilename,
                                    NSString *extension,
                                    NSString *style,
                                    NSDate * _Nullable referenceDate);

// Validates a rule proposal from untrusted LLM output; NEVER authorizes or persists it.
CKUserRule * _Nullable CKValidateRuleProposal(NSDictionary *proposal, NSString * _Nullable * _Nullable errorOut);

NS_ASSUME_NONNULL_END

#endif
