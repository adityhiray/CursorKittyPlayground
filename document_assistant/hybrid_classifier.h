#ifndef CURSORKITTY_HYBRID_CLASSIFIER_H
#define CURSORKITTY_HYBRID_CLASSIFIER_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef NS_ENUM(NSInteger, CKAnalysisMode) {
    CKAnalysisModeFast = 0,
    CKAnalysisModeSmart = 1,
    CKAnalysisModeDeep = 2,
};

@interface CKSignalAnalysis : NSObject
@property(nonatomic, copy) NSDictionary<NSString *, NSNumber *> *groupScores;
@property(nonatomic, copy, nullable) NSString *topGroup;
@property(nonatomic, copy, nullable) NSString *runnerUpGroup;
@property(nonatomic, copy, nullable) NSString *strongMatch;
@property(nonatomic) BOOL conflict;
@property(nonatomic) BOOL insufficient;
@property(nonatomic) BOOL filenameGeneric;
@property(nonatomic, copy, nullable) NSString *filenameGroup;
@property(nonatomic) BOOL filenameMisleading;
@property(nonatomic, copy) NSArray<NSString *> *topKeywords;
@property(nonatomic, readonly) NSString *recommendedCategory;
@property(nonatomic, readonly) NSString *recommendedFolder;
@end

@interface CKClassificationResult : NSObject
@property(nonatomic, copy) NSString *summary;
@property(nonatomic, copy) NSString *category;
@property(nonatomic, copy) NSString *suggestedFolder;
@property(nonatomic, copy) NSString *suggestedFilename;
@property(nonatomic) BOOL renameSuggested;
@property(nonatomic, copy) NSString *decisionSource;
@property(nonatomic, copy) NSString *rawLLMCategory;
@property(nonatomic, copy) NSString *rawLLMFolder;
- (NSString *)formattedPreview;
@end

CKSignalAnalysis *CKAnalyzeSignals(NSString *filename, NSString *text);
BOOL CKShouldInvokeLLM(CKSignalAnalysis *signals, CKAnalysisMode mode, BOOL requestSummary);
NSString *CKAnalysisModeName(CKAnalysisMode mode);
NSString *CKBuildHybridPrompt(NSString *filename, NSString *text, CKSignalAnalysis *signals);
BOOL CKIsConsistentCategoryFolder(NSString *category, NSString *folder);
CKClassificationResult *CKCombineClassification(NSString *originalFilename,
                                                NSString *sourceExtension,
                                                NSString *text,
                                                CKSignalAnalysis *signals,
                                                NSString * _Nullable llmRaw);

@interface CKAdaptiveProfile : NSObject
@property(nonatomic, copy) NSString *name;
@property(nonatomic) NSInteger cpuThreads;
@property(nonatomic) int64_t contextTokens;
@property(nonatomic) uint64_t ramBudgetBytes;
@end

NSUInteger CKEstimatePromptTokens(NSString *prompt);
CKAdaptiveProfile * _Nullable CKSelectAdaptiveProfile(NSString *mode,
                                                      uint64_t maxRamBudgetBytes,
                                                      NSInteger maxCPUThreads,
                                                      int64_t maxContextTokens,
                                                      uint64_t systemAvailableBytes,
                                                      uint64_t systemReserveBytes,
                                                      NSUInteger promptTokens,
                                                      NSUInteger maxGeneratedTokens,
                                                      int64_t minContextTokens);

NS_ASSUME_NONNULL_END

#endif
