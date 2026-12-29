#ifndef CURSORKITTY_ADVERSARIAL_GUARD_H
#define CURSORKITTY_ADVERSARIAL_GUARD_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CKAdversarialReport : NSObject
@property(nonatomic) BOOL suspicious;
@property(nonatomic, copy) NSArray<NSString *> *findings;
- (NSString *)summary;
@end

// Verifies actual file structure (magic bytes / content) against the claimed extension.
BOOL CKVerifyFileStructure(NSData *rawData, NSString *extension, NSString * _Nullable * _Nullable errorOut);

// Inspects filename, extracted text, and raw file bytes for suspicious adversarial cues:
// prompt injections, tag escapes, invisible/BiDi Unicode controls, suspicious encoded
// payloads, hidden PDF text/active actions, and DOCX macros/external references.
// Designed to avoid false positives on ordinary legitimate source code documents.
CKAdversarialReport *CKInspectAdversarialInput(NSString *filename,
                                               NSString *extension,
                                               NSString * _Nullable extractedText,
                                               NSData * _Nullable rawFileData);

NS_ASSUME_NONNULL_END

#endif
