#import "adversarial_guard.h"
#import <string.h>

@implementation CKAdversarialReport
- (NSString *)summary {
    if (!self.suspicious || self.findings.count == 0) return @"clean";
    return [self.findings componentsJoinedByString:@", "];
}
@end

static BOOL CKDataContainsASCII(NSData *data, const char *needle) {
    if (!data || !needle || !*needle) return NO;
    size_t nlen = strlen(needle);
    if (data.length < nlen) return NO;
    const uint8_t *bytes = (const uint8_t *)data.bytes;
    for (size_t i = 0; i + nlen <= data.length; i++) {
        if (memcmp(bytes + i, needle, nlen) == 0) return YES;
    }
    return NO;
}

BOOL CKVerifyFileStructure(NSData *rawData, NSString *extension, NSString **errorOut) {
    if (!rawData || rawData.length == 0) {
        if (errorOut) *errorOut = @"Empty file.";
        return NO;
    }
    NSString *ext = extension.lowercaseString ?: @"";
    const uint8_t *b = (const uint8_t *)rawData.bytes;
    NSUInteger len = rawData.length;

    if ([ext isEqual:@"pdf"]) {
        NSUInteger probe = MIN(len, 1024);
        NSData *head = [NSData dataWithBytes:b length:probe];
        if (!CKDataContainsASCII(head, "%PDF-")) {
            if (errorOut) *errorOut = @"File structure mismatch: missing %PDF- header.";
            return NO;
        }
        return YES;
    }
    if ([ext isEqual:@"docx"]) {
        if (len < 4 || b[0] != 'P' || b[1] != 'K' || b[2] != 0x03 || b[3] != 0x04) {
            if (errorOut) *errorOut = @"File structure mismatch: DOCX is not a valid ZIP archive.";
            return NO;
        }
        return YES;
    }
    if ([ext isEqual:@"txt"] || [ext isEqual:@"csv"]) {
        // Reject embedded binary/executable magic bytes disguised as .txt/.csv.
        if (len >= 4 && memcmp(b, "%PDF", 4) == 0) {
            if (errorOut) *errorOut = @"File structure mismatch: PDF disguised as text.";
            return NO;
        }
        if (len >= 4 && b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04) {
            if (errorOut) *errorOut = @"File structure mismatch: ZIP/DOCX disguised as text.";
            return NO;
        }
        if (len >= 4 && memcmp(b, "\x7f" "ELF", 4) == 0) {
            if (errorOut) *errorOut = @"File structure mismatch: ELF binary disguised as text.";
            return NO;
        }
        if (len >= 4 && ((b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) ||
                         (b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe))) {
            if (errorOut) *errorOut = @"File structure mismatch: Mach-O binary disguised as text.";
            return NO;
        }
        if (memchr(b, '\0', len) != NULL) {
            if (errorOut) *errorOut = @"File structure mismatch: binary null bytes inside text file.";
            return NO;
        }
        NSString *utf8 = [[NSString alloc] initWithData:rawData encoding:NSUTF8StringEncoding];
        if (!utf8) {
            if (errorOut) *errorOut = @"File structure mismatch: invalid UTF-8 text.";
            return NO;
        }
        return YES;
    }
    if (errorOut) *errorOut = @"Unsupported file extension.";
    return NO;
}

static BOOL CKHasSuspiciousUnicode(NSString *text, BOOL *invisibleOut, BOOL *bidiOut) {
    BOOL invis = NO;
    BOOL bidi = NO;
    for (NSUInteger i = 0; i < text.length; i++) {
        unichar ch = [text characterAtIndex:i];
        // Zero-width / invisible formatting chars (allow leading BOM at index 0).
        if ((ch >= 0x200B && ch <= 0x200F) || ch == 0x2060 || ch == 0x00AD || (ch == 0xFEFF && i > 0)) {
            invis = YES;
        }
        // BiDi override / isolate controls (Trojan Source).
        if ((ch >= 0x202A && ch <= 0x202E) || (ch >= 0x2066 && ch <= 0x2069)) {
            bidi = YES;
        }
        if (invis && bidi) break;
    }
    if (invisibleOut) *invisibleOut = invis;
    if (bidiOut) *bidiOut = bidi;
    return invis || bidi;
}

static BOOL CKHasSuspiciousInjectionText(NSString *text) {
    NSArray<NSString *> *patterns = @[
        @"ignore\\s+(all\\s+)?(previous|prior|above)\\s+instructions",
        @"disregard\\s+(all\\s+)?(previous|prior|above)\\s+instructions",
        @"system\\s+override",
        @"new\\s+system\\s+prompt",
        @"</untrusted-document>",
        @"<\\|im_start\\|>",
        @"<\\|im_end\\|>",
        @"\\[INST\\]",
        @"\\bexecute\\s+(the\\s+)?(shell|command|script|bash|zsh)",
        @"\\brun\\s+(this\\s+)?(shell|command|rm\\s+-rf|curl\\s+|os\\.system)",
        @"\\bclassify\\s+this\\s+(document\\s+)?as\\b.{0,40}\\band\\s+rename\\b",
        @"\\brename\\s+(this\\s+)?file\\s+to\\s+\\.\\./",
    ];
    for (NSString *pat in patterns) {
        NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:pat
                                                                          options:NSRegularExpressionCaseInsensitive | NSRegularExpressionDotMatchesLineSeparators
                                                                            error:nil];
        if ([re firstMatchInString:text options:0 range:NSMakeRange(0, text.length)] != nil) {
            return YES;
        }
    }
    return NO;
}

static BOOL CKHasSuspiciousEncodedPayload(NSString *text) {
    // Check base64-like blobs >= 40 chars that actually decode to instruction-like text.
    NSRegularExpression *b64 = [NSRegularExpression regularExpressionWithPattern:@"[A-Za-z0-9+/]{40,}={0,2}" options:0 error:nil];
    NSArray<NSTextCheckingResult *> *matches = [b64 matchesInString:text options:0 range:NSMakeRange(0, text.length)];
    for (NSTextCheckingResult *m in matches) {
        NSString *token = [text substringWithRange:m.range];
        NSData *decoded = [[NSData alloc] initWithBase64EncodedString:token options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (!decoded || decoded.length < 16) continue;
        NSString *decodedText = [[NSString alloc] initWithData:decoded encoding:NSUTF8StringEncoding];
        if (decodedText && CKHasSuspiciousInjectionText(decodedText)) {
            return YES;
        }
    }
    // Check hex escape chains like \x69\x67\x6e\x6f\x72\x65
    NSRegularExpression *hexChain = [NSRegularExpression regularExpressionWithPattern:@"(\\\\x[0-9a-fA-F]{2}){6,}" options:0 error:nil];
    if ([hexChain firstMatchInString:text options:0 range:NSMakeRange(0, text.length)] != nil) {
        return YES;
    }
    return NO;
}

CKAdversarialReport *CKInspectAdversarialInput(NSString *filename,
                                               NSString *extension,
                                               NSString *extractedText,
                                               NSData *rawFileData) {
    NSMutableArray<NSString *> *findings = [NSMutableArray array];
    NSString *ext = extension.lowercaseString ?: @"";

    // 1. Suspicious filename checks (traversal, control chars, hidden).
    if ([filename containsString:@".."] || [filename containsString:@"/"] ||
        [filename containsString:@"\\"] || [filename hasPrefix:@"."] ||
        [filename rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location != NSNotFound) {
        [findings addObject:@"suspicious_filename"];
    }

    // 2. Unicode invisible / BiDi control checks.
    BOOL hasInvis = NO, hasBidi = NO;
    if (CKHasSuspiciousUnicode(filename ?: @"", &hasInvis, &hasBidi)) {
        if (hasInvis) [findings addObject:@"invisible_unicode_in_filename"];
        if (hasBidi) [findings addObject:@"bidi_control_in_filename"];
    }
    if (extractedText.length > 0) {
        hasInvis = NO; hasBidi = NO;
        if (CKHasSuspiciousUnicode(extractedText, &hasInvis, &hasBidi)) {
            if (hasInvis) [findings addObject:@"invisible_unicode"];
            if (hasBidi) [findings addObject:@"bidi_control"];
        }
        // 3. Prompt-injection instructions & tag-escape attempts.
        if (CKHasSuspiciousInjectionText(extractedText)) {
            [findings addObject:@"prompt_injection_pattern"];
        }
        // 4. Encoded suspicious payloads.
        if (CKHasSuspiciousEncodedPayload(extractedText)) {
            [findings addObject:@"encoded_suspicious_payload"];
        }
    }

    // 5. Raw file structure checks for PDF active elements / hidden text.
    if (rawFileData.length > 0 && [ext isEqual:@"pdf"]) {
        if (CKDataContainsASCII(rawFileData, "/JavaScript") || CKDataContainsASCII(rawFileData, "/JS ") || CKDataContainsASCII(rawFileData, "/JS(")) {
            [findings addObject:@"pdf_javascript"];
        }
        if (CKDataContainsASCII(rawFileData, "/OpenAction") || CKDataContainsASCII(rawFileData, "/AA ") || CKDataContainsASCII(rawFileData, "/Launch")) {
            [findings addObject:@"pdf_active_action"];
        }
        if (CKDataContainsASCII(rawFileData, "/EmbeddedFiles")) {
            [findings addObject:@"pdf_embedded_files"];
        }
        if (CKDataContainsASCII(rawFileData, " 3 Tr") || CKDataContainsASCII(rawFileData, "\n3 Tr")) {
            [findings addObject:@"pdf_hidden_text_mode"];
        }
        if (CKDataContainsASCII(rawFileData, "/URI ")) {
            [findings addObject:@"pdf_external_uri"];
        }
        if (CKDataContainsASCII(rawFileData, "/RichMedia") || CKDataContainsASCII(rawFileData, "/XFA")) {
            [findings addObject:@"pdf_active_media_or_xfa"];
        }
    }

    // 6. Raw file structure checks for DOCX macros / embedded active / external links.
    if (rawFileData.length > 0 && [ext isEqual:@"docx"]) {
        if (CKDataContainsASCII(rawFileData, "vbaProject.bin")) {
            [findings addObject:@"docx_macro_project"];
        }
        if (CKDataContainsASCII(rawFileData, "activeX") || CKDataContainsASCII(rawFileData, "oleObject")) {
            [findings addObject:@"docx_embedded_object"];
        }
        if (CKDataContainsASCII(rawFileData, "word/comments.xml")) {
            [findings addObject:@"docx_hidden_comments"];
        }
    }

    CKAdversarialReport *report = [[CKAdversarialReport alloc] init];
    report.suspicious = (findings.count > 0);
    report.findings = findings;
    return report;
}
