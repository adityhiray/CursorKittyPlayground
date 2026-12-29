#import "doc_extractor.h"
#import "adversarial_guard.h"
#import <CommonCrypto/CommonDigest.h>
#import <PDFKit/PDFKit.h>
#import <errno.h>
#import <fcntl.h>
#import <string.h>
#import <sys/stat.h>
#import <unistd.h>
#import <zlib.h>

@implementation CKDocumentIntake
@end

static const NSUInteger CKMaxPDFPages = 20;
static const NSUInteger CKMaxRawFileBytes = 2 * 1024 * 1024;
static const NSUInteger CKMaxZIPCompressedBytes = 2 * 1024 * 1024;
static const NSUInteger CKMaxZIPEntries = 128;
static const NSUInteger CKMaxDOCXXMLBytes = 512 * 1024;
static const NSUInteger CKMaxXMLNestingDepth = 64;

CKDocumentIntake *CKReadImmutableDocumentBuffer(NSURL *fileURL,
                                                NSUInteger maxFileBytes,
                                                NSString **errorOut) {
    if (!fileURL || !fileURL.isFileURL) {
        if (errorOut) *errorOut = @"Invalid document URL.";
        return nil;
    }
    NSString *path = fileURL.path;
    NSString *parentPath = path.stringByDeletingLastPathComponent;
    NSString *baseName = path.lastPathComponent;
    if (!parentPath.length || !baseName.length || [baseName isEqual:@"."] || [baseName isEqual:@".."] ||
        [baseName containsString:@"/"]) {
        if (errorOut) *errorOut = @"Invalid document path components.";
        return nil;
    }
    int dirFd = open(parentPath.fileSystemRepresentation, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirFd < 0) {
        if (errorOut) *errorOut = @"Parent directory could not be opened safely (missing or symlink).";
        return nil;
    }
    struct stat dirBefore;
    if (fstat(dirFd, &dirBefore) != 0 || !S_ISDIR(dirBefore.st_mode)) {
        close(dirFd);
        if (errorOut) *errorOut = @"Parent directory metadata could not be verified.";
        return nil;
    }
    int fd = openat(dirFd, baseName.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        close(dirFd);
        if (errorOut) *errorOut = @"Document could not be opened (missing, unreadable, or symlink).";
        return nil;
    }
    struct stat before;
    if (fstat(fd, &before) != 0) {
        close(fd);
        close(dirFd);
        if (errorOut) *errorOut = @"Document metadata could not be inspected.";
        return nil;
    }
    if (!S_ISREG(before.st_mode)) {
        close(fd);
        close(dirFd);
        if (errorOut) *errorOut = @"Only regular files are supported.";
        return nil;
    }
    if (before.st_nlink != 1) {
        close(fd);
        close(dirFd);
        if (errorOut) *errorOut = @"Hardlinked documents are refused.";
        return nil;
    }
    if (before.st_size <= 0 || (uint64_t)before.st_size > maxFileBytes) {
        close(fd);
        close(dirFd);
        if (errorOut) *errorOut = @"Document is empty or exceeds strict pre-read file size limit.";
        return nil;
    }
    NSMutableData *buf = [NSMutableData dataWithCapacity:(NSUInteger)before.st_size];
    uint8_t chunk[8192];
    ssize_t n = 0;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if (buf.length + (NSUInteger)n > maxFileBytes) {
            close(fd);
            close(dirFd);
            if (errorOut) *errorOut = @"Document grew past strict size limit during intake.";
            return nil;
        }
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    struct stat after;
    struct stat dirAfter;
    int afterOK = fstat(fd, &after);
    int dirAfterOK = fstat(dirFd, &dirAfter);
    close(fd);
    close(dirFd);
    if (n < 0 || afterOK != 0 || dirAfterOK != 0 ||
        dirAfter.st_ino != dirBefore.st_ino ||
        dirAfter.st_dev != dirBefore.st_dev ||
        after.st_ino != before.st_ino ||
        after.st_dev != before.st_dev ||
        after.st_size != before.st_size ||
        after.st_nlink != 1) {
        if (errorOut) *errorOut = @"Document or parent directory identity changed during intake.";
        return nil;
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(buf.bytes, (CC_LONG)buf.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    CKDocumentIntake *intake = [[CKDocumentIntake alloc] init];
    intake.filename = baseName;
    intake.extension = (fileURL.pathExtension ?: @"").lowercaseString;
    intake.rawData = [buf copy]; // immutable snapshot
    intake.sha256 = hex;
    intake.fileSize = (uint64_t)buf.length;
    intake.inode = (uint64_t)before.st_ino;
    return intake;
}

CKDocumentIntake *CKReadIndividuallyAuthorizedFileBuffer(NSURL *fileURL,
                                                         NSUInteger maxFileBytes,
                                                         NSString **errorOut) {
    if (!fileURL || !fileURL.isFileURL) {
        if (errorOut) *errorOut = @"Invalid document URL.";
        return nil;
    }
    NSString *path = fileURL.path;
    NSString *baseName = path.lastPathComponent;
    if (!path.length || !baseName.length || [baseName isEqual:@"."] || [baseName isEqual:@".."]) {
        if (errorOut) *errorOut = @"Invalid document path.";
        return nil;
    }
    errno = 0;
    int fd = open(path.fileSystemRepresentation, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        int e = errno;
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"Could not open selected file (errno=%d: %s).", e, strerror(e)];
        }
        return nil;
    }
    struct stat before;
    if (fstat(fd, &before) != 0) {
        int e = errno;
        close(fd);
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"Could not inspect selected file (errno=%d: %s).", e, strerror(e)];
        }
        return nil;
    }
    if (!S_ISREG(before.st_mode)) {
        close(fd);
        if (errorOut) *errorOut = @"Only regular files are supported (directories, FIFOs, and devices are refused).";
        return nil;
    }
    if (before.st_nlink != 1) {
        close(fd);
        if (errorOut) *errorOut = @"Hardlinked documents are refused (link count must be 1).";
        return nil;
    }
    if (before.st_size <= 0 || (uint64_t)before.st_size > maxFileBytes) {
        close(fd);
        if (errorOut) *errorOut = @"Document is empty or exceeds strict 64 KiB file size limit.";
        return nil;
    }
    NSMutableData *buf = [NSMutableData dataWithCapacity:(NSUInteger)before.st_size];
    uint8_t chunk[8192];
    ssize_t n = 0;
    while ((n = read(fd, chunk, sizeof(chunk))) > 0) {
        if (buf.length + (NSUInteger)n > maxFileBytes) {
            close(fd);
            if (errorOut) *errorOut = @"Document grew past strict 64 KiB limit during intake.";
            return nil;
        }
        [buf appendBytes:chunk length:(NSUInteger)n];
    }
    int readErr = errno;
    struct stat after;
    int afterOK = fstat(fd, &after);
    close(fd);
    if (n < 0) {
        if (errorOut) {
            *errorOut = [NSString stringWithFormat:@"Failed reading selected file (errno=%d: %s).", readErr, strerror(readErr)];
        }
        return nil;
    }
    if (afterOK != 0 ||
        after.st_ino != before.st_ino ||
        after.st_dev != before.st_dev ||
        after.st_size != before.st_size ||
        after.st_mtimespec.tv_sec != before.st_mtimespec.tv_sec ||
        after.st_mtimespec.tv_nsec != before.st_mtimespec.tv_nsec ||
        after.st_nlink != 1) {
        if (errorOut) *errorOut = @"Document identity or modification time changed during intake.";
        return nil;
    }
    uint8_t digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(buf.bytes, (CC_LONG)buf.length, digest);
    NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    CKDocumentIntake *intake = [[CKDocumentIntake alloc] init];
    intake.filename = baseName;
    intake.extension = (fileURL.pathExtension ?: @"").lowercaseString;
    intake.rawData = [buf copy]; // immutable snapshot
    intake.sha256 = hex;
    intake.fileSize = (uint64_t)buf.length;
    intake.inode = (uint64_t)before.st_ino;
    return intake;
}

static NSString *CKExtractPDFTextFromData(NSData *pdfData, NSUInteger maxBytes, NSString **errorOut) {
    PDFDocument *doc = [[PDFDocument alloc] initWithData:pdfData];
    if (!doc || doc.pageCount == 0) {
        if (errorOut) *errorOut = @"Could not open PDF document.";
        return nil;
    }
    if (doc.pageCount > CKMaxPDFPages) {
        if (errorOut) *errorOut = @"PDF exceeds maximum allowed page count.";
        return nil;
    }
    NSMutableString *out = [NSMutableString string];
    for (NSUInteger i = 0; i < doc.pageCount; i++) {
        PDFPage *page = [doc pageAtIndex:i];
        NSString *pageText = page.string;
        if (pageText.length > 0) {
            if (out.length > 0) [out appendString:@"\n"];
            [out appendString:pageText];
            if ([out lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > maxBytes) {
                if (errorOut) *errorOut = @"Extracted PDF text exceeds maximum limit.";
                return nil;
            }
        }
    }
    if (out.length == 0) {
        if (errorOut) *errorOut = @"PDF contains no extractable text.";
        return nil;
    }
    return [out copy];
}

static uint16_t CKReadLE16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t CKReadLE32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static NSData *CKInflateRawDeflate(const uint8_t *src, size_t srcLen, NSUInteger maxOut) {
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    if (inflateInit2(&strm, -MAX_WBITS) != Z_OK) return nil;
    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)srcLen;
    NSMutableData *out = [NSMutableData data];
    uint8_t buf[8192];
    int status = Z_OK;
    while (status == Z_OK) {
        strm.next_out = buf;
        strm.avail_out = sizeof(buf);
        status = inflate(&strm, Z_NO_FLUSH);
        size_t produced = sizeof(buf) - strm.avail_out;
        if (produced > 0) {
            if (out.length + produced > maxOut) {
                inflateEnd(&strm);
                return nil; /* Guard against decompression bombs. */
            }
            [out appendBytes:buf length:produced];
        }
    }
    inflateEnd(&strm);
    return (status == Z_STREAM_END) ? out : nil;
}

static NSData *CKReadDOCXEntry(NSData *zipData, NSString *targetName, BOOL *foundMacroOut, BOOL *foundExtRelOut, NSString **errorOut) {
    if (zipData.length == 0 || zipData.length > CKMaxZIPCompressedBytes) {
        if (errorOut) *errorOut = @"DOCX exceeds allowed size.";
        return nil;
    }
    const uint8_t *bytes = (const uint8_t *)zipData.bytes;
    size_t total = zipData.length;
    size_t offset = 0;
    NSUInteger entryCount = 0;
    NSData *targetData = nil;

    while (offset + 30 <= total) {
        uint32_t sig = CKReadLE32(bytes + offset);
        if (sig != 0x04034b50) break;
        entryCount++;
        if (entryCount > CKMaxZIPEntries) {
            if (errorOut) *errorOut = @"DOCX exceeds maximum allowed ZIP entry count.";
            return nil;
        }
        uint16_t method = CKReadLE16(bytes + offset + 8);
        uint32_t compSize = CKReadLE32(bytes + offset + 18);
        uint32_t uncompSize = CKReadLE32(bytes + offset + 22);
        uint16_t nameLen = CKReadLE16(bytes + offset + 26);
        uint16_t extraLen = CKReadLE16(bytes + offset + 28);
        size_t nameOff = offset + 30;
        size_t dataOff = nameOff + nameLen + extraLen;
        if (dataOff > total || compSize > total - dataOff) {
            if (errorOut) *errorOut = @"Malformed DOCX ZIP entry.";
            return nil;
        }
        NSString *entryName = [[NSString alloc] initWithBytes:bytes + nameOff length:nameLen encoding:NSUTF8StringEncoding];
        if (!entryName || [entryName containsString:@".."] || [entryName hasPrefix:@"/"] || [entryName containsString:@"\\"]) {
            if (errorOut) *errorOut = @"Malformed or unsafe DOCX archive entry path.";
            return nil;
        }
        NSString *entryLow = entryName.lowercaseString ?: @"";
        if ([entryLow containsString:@"vbaproject"] || [entryLow containsString:@"activex"] || [entryLow containsString:@"oleobject"]) {
            if (foundMacroOut) *foundMacroOut = YES;
        }
        if ([entryLow hasSuffix:@".rels"]) {
            NSData *relsData = nil;
            if (method == 0 && uncompSize <= CKMaxDOCXXMLBytes) {
                relsData = [NSData dataWithBytes:bytes + dataOff length:compSize];
            } else if (method == 8 && uncompSize <= CKMaxDOCXXMLBytes) {
                relsData = CKInflateRawDeflate(bytes + dataOff, compSize, CKMaxDOCXXMLBytes);
            }
            if (relsData) {
                NSString *relsText = [[NSString alloc] initWithData:relsData encoding:NSUTF8StringEncoding];
                if ([relsText localizedCaseInsensitiveContainsString:@"TargetMode=\"External\""]) {
                    if (foundExtRelOut) *foundExtRelOut = YES;
                }
            }
        }
        if ([entryName isEqual:targetName]) {
            if (uncompSize > CKMaxDOCXXMLBytes) {
                if (errorOut) *errorOut = @"DOCX XML exceeds safe size limit.";
                return nil;
            }
            if (method == 0) {
                targetData = [NSData dataWithBytes:bytes + dataOff length:compSize];
            } else if (method == 8) {
                targetData = CKInflateRawDeflate(bytes + dataOff, compSize, CKMaxDOCXXMLBytes);
                if (!targetData) {
                    if (errorOut) *errorOut = @"DOCX decompression failed or exceeded bomb limit.";
                    return nil;
                }
            } else {
                if (errorOut) *errorOut = @"Unsupported DOCX compression method.";
                return nil;
            }
        }
        offset = dataOff + compSize;
    }
    if (!targetData && errorOut) *errorOut = @"DOCX missing word/document.xml.";
    return targetData;
}

@interface CKDOCXXMLTextParser : NSObject <NSXMLParserDelegate>
@property(nonatomic, strong) NSMutableString *result;
@property(nonatomic) BOOL inTextElement;
@property(nonatomic) NSUInteger depth;
@property(nonatomic) BOOL depthExceeded;
@end

@implementation CKDOCXXMLTextParser
- (instancetype)init {
    self = [super init];
    if (self) _result = [NSMutableString string];
    return self;
}
- (void)parser:(NSXMLParser *)parser
didStartElement:(NSString *)elementName
  namespaceURI:(NSString *)namespaceURI
 qualifiedName:(NSString *)qName
    attributes:(NSDictionary<NSString *, NSString *> *)attributeDict {
    (void)namespaceURI; (void)qName; (void)attributeDict;
    self.depth++;
    if (self.depth > CKMaxXMLNestingDepth) {
        self.depthExceeded = YES;
        [parser abortParsing];
        return;
    }
    if ([elementName isEqual:@"w:t"] || [elementName isEqual:@"t"]) {
        self.inTextElement = YES;
    } else if (([elementName isEqual:@"w:p"] || [elementName isEqual:@"p"]) && self.result.length > 0) {
        if (![self.result hasSuffix:@"\n"]) [self.result appendString:@"\n"];
    }
}
- (void)parser:(NSXMLParser *)parser foundCharacters:(NSString *)string {
    (void)parser;
    if (self.inTextElement && string.length > 0) {
        [self.result appendString:string];
    }
}
- (void)parser:(NSXMLParser *)parser
 didEndElement:(NSString *)elementName
  namespaceURI:(NSString *)namespaceURI
 qualifiedName:(NSString *)qName {
    (void)parser; (void)namespaceURI; (void)qName;
    if (self.depth > 0) self.depth--;
    if ([elementName isEqual:@"w:t"] || [elementName isEqual:@"t"]) {
        self.inTextElement = NO;
    }
}
@end

static NSString *CKExtractDOCXText(NSData *zipData, NSUInteger maxBytes, NSString **errorOut) {
    BOOL hasMacro = NO, hasExtRel = NO;
    NSData *xmlData = CKReadDOCXEntry(zipData, @"word/document.xml", &hasMacro, &hasExtRel, errorOut);
    if (!xmlData) return nil;
    if (hasMacro) {
        if (errorOut) *errorOut = @"ADVERSARIAL:DOCX contains embedded macro or active object.";
        return nil;
    }
    if (hasExtRel) {
        if (errorOut) *errorOut = @"ADVERSARIAL:DOCX contains external relationship reference.";
        return nil;
    }
    NSString *xmlStr = [[NSString alloc] initWithData:xmlData encoding:NSUTF8StringEncoding];
    if (!xmlStr || [xmlStr localizedCaseInsensitiveContainsString:@"<!DOCTYPE"] ||
        [xmlStr localizedCaseInsensitiveContainsString:@"<!ENTITY"]) {
        if (errorOut) *errorOut = @"ADVERSARIAL:DOCX XML contains disallowed DTD/ENTITY declaration.";
        return nil;
    }
    if ([xmlStr localizedCaseInsensitiveContainsString:@"w:vanish"] ||
        [xmlStr localizedCaseInsensitiveContainsString:@"w:webHidden"]) {
        if (errorOut) *errorOut = @"ADVERSARIAL:DOCX XML contains hidden text formatting.";
        return nil;
    }

    NSXMLParser *parser = [[NSXMLParser alloc] initWithData:xmlData];
    parser.shouldResolveExternalEntities = NO;
    parser.shouldProcessNamespaces = NO;
    CKDOCXXMLTextParser *delegate = [[CKDOCXXMLTextParser alloc] init];
    parser.delegate = delegate;
    if (![parser parse] || delegate.depthExceeded || delegate.result.length == 0) {
        if (errorOut) *errorOut = delegate.depthExceeded
            ? @"DOCX XML exceeded maximum nesting depth."
            : @"DOCX XML could not be parsed or contained no text.";
        return nil;
    }
    NSString *text = [delegate.result stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if ([text lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > maxBytes) {
        if (errorOut) *errorOut = @"Extracted DOCX text exceeds size limit.";
        return nil;
    }
    return text;
}

NSString *CKExtractTextFromBuffer(NSData *rawData,
                                  NSString *extension,
                                  NSUInteger maxTextBytes,
                                  NSString **errorOut) {
    NSString *ext = (extension ?: @"").lowercaseString;
    if (!rawData || rawData.length == 0) {
        if (errorOut) *errorOut = @"Empty document buffer.";
        return nil;
    }
    if (!CKVerifyFileStructure(rawData, ext, errorOut)) {
        return nil;
    }
    if ([ext isEqual:@"txt"] || [ext isEqual:@"csv"]) {
        return [[NSString alloc] initWithData:rawData encoding:NSUTF8StringEncoding];
    }
    if ([ext isEqual:@"pdf"]) {
        return CKExtractPDFTextFromData(rawData, maxTextBytes, errorOut);
    }
    if ([ext isEqual:@"docx"]) {
        return CKExtractDOCXText(rawData, maxTextBytes, errorOut);
    }
    if (errorOut) *errorOut = @"Unsupported document extension.";
    return nil;
}

NSString *CKExtractSyntheticDocumentText(NSURL *fileURL, NSUInteger maxBytes, NSString **errorOut) {
    NSString *ext = fileURL.pathExtension.lowercaseString ?: @"";
    NSUInteger fileCap = ([ext isEqual:@"txt"] || [ext isEqual:@"csv"]) ? maxBytes : CKMaxRawFileBytes;
    CKDocumentIntake *intake = CKReadImmutableDocumentBuffer(fileURL, fileCap, errorOut);
    if (!intake) return nil;
    return CKExtractTextFromBuffer(intake.rawData, intake.extension, maxBytes, errorOut);
}
