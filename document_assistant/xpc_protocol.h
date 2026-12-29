#ifndef CURSORKITTY_XPC_PROTOCOL_H
#define CURSORKITTY_XPC_PROTOCOL_H

#import <Foundation/Foundation.h>

static NSString * const CKXPCServiceBundleID = @"local.cursorkitty.documentassistant.workerxpc";
static NSString * const CKAppBundleID = @"local.cursorkitty.documentassistant";
static NSString * const CKWorkerBundleID = @"local.cursorkitty.aiworker";

static const NSUInteger CKMaxDocumentBytes = 64 * 1024;
static const NSUInteger CKMaxPromptBytes = 4096;
static const NSUInteger CKMaxResponseBytes = 4096;
static const uint64_t CKDefaultRamBudgetBytes = 3ULL * 1024 * 1024 * 1024;
static const uint64_t CKMemoryReserveBytes = 1536ULL * 1024 * 1024;
static const int64_t CKMinContextTokens = 1024;
static const int64_t CKMaxContextTokens = 8192;
static const int64_t CKDefaultContextTokens = 2048;
static const int64_t CKMaxGeneratedTokensLimit = 512;
static const int64_t CKDefaultGeneratedTokens = 320;
static const int64_t CKIdleAutoExitSeconds = 30;
static const double CKRequestTimeoutSeconds = 60.0;

static NSString * const CKTextFixture = @"CURSORKITTY_SYNTHETIC_DOCUMENT_V1\nSynthetic course plan: read chapters 1 and 2, then submit the sample exercise.\n";
static NSString * const CKCSVFixture = @"CURSORKITTY_SYNTHETIC_DOCUMENT_V1\nitem,amount\nSynthetic notebook,12\nSynthetic pen,3\n";

static inline NSArray<NSString *> *CKExpectedChecks(void) {
    return @[
        @"tcp4_out", @"udp4_out", @"tcp6_out", @"udp6_out",
        @"tcp4_listen", @"udp4_bind", @"tcp6_listen", @"udp6_bind",
        @"outside_read", @"outside_write",
    ];
}

#endif
