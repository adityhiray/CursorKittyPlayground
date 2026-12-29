#ifndef CURSORKITTY_RULES_UI_H
#define CURSORKITTY_RULES_UI_H

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import "user_rules.h"

NS_ASSUME_NONNULL_BEGIN

@interface CKRulesPreferencesController : NSObject <NSTableViewDataSource, NSTableViewDelegate>
@property(nonatomic, strong, readonly) NSWindow *window;
@property(nonatomic, strong, readonly) NSURL *rulesURL;
@property(nonatomic, strong, readonly) NSMutableArray<CKUserRule *> *rules;
@property(nonatomic, copy, nullable) void (^onRulesChanged)(NSArray<CKUserRule *> *rules);

- (instancetype)initWithRulesURL:(NSURL *)rulesURL;
- (void)showWindow;
- (void)reloadRules;
@end

NS_ASSUME_NONNULL_END

#endif
