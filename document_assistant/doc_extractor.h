#ifndef CURSORKITTY_DOC_EXTRACTOR_H
#define CURSORKITTY_DOC_EXTRACTOR_H

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

// Read-only, in-sandbox text extraction for synthetic TXT, CSV, PDF, and DOCX.
// Uses only built-in macOS frameworks (PDFKit, Foundation NSXMLParser) and zlib.
// Never fetches external resources, executes macros/JS, or reads outside the URL.
NSString * _Nullable CKExtractSyntheticDocumentText(NSURL *fileURL,
                                                    NSUInteger maxBytes,
                                                    NSString * _Nullable * _Nullable errorOut);

NS_ASSUME_NONNULL_END

#endif
