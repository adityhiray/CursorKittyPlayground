#ifndef CURSORKITTY_DOC_EXTRACTOR_H
#define CURSORKITTY_DOC_EXTRACTOR_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface CKDocumentIntake : NSObject
@property(nonatomic, copy) NSString *filename;
@property(nonatomic, copy) NSString *extension;
@property(nonatomic, strong) NSData *rawData;
@property(nonatomic, copy) NSString *sha256;
@property(nonatomic) uint64_t fileSize;
@property(nonatomic) uint64_t inode;
@end

// Single bounded, immutable intake: opens with O_NOFOLLOW, rejects symlinks,
// hardlinks (st_nlink != 1), non-regular files, oversized files, and identity changes.
CKDocumentIntake * _Nullable CKReadImmutableDocumentBuffer(NSURL *fileURL,
                                                           NSUInteger maxFileBytes,
                                                           NSString * _Nullable * _Nullable errorOut);

// Extracts text directly from the already-read immutable NSData buffer (never reopens path).
NSString * _Nullable CKExtractTextFromBuffer(NSData *rawData,
                                             NSString *extension,
                                             NSUInteger maxTextBytes,
                                             NSString * _Nullable * _Nullable errorOut);

// Read-only, in-sandbox text extraction for synthetic TXT, CSV, PDF, and DOCX.
// Uses only built-in macOS frameworks (PDFKit, Foundation NSXMLParser) and zlib.
// Never fetches external resources, executes macros/JS, or reads outside the URL.
NSString * _Nullable CKExtractSyntheticDocumentText(NSURL *fileURL,
                                                    NSUInteger maxBytes,
                                                    NSString * _Nullable * _Nullable errorOut);

NS_ASSUME_NONNULL_END

#endif
