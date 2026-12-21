#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>
#import <dispatch/dispatch.h>

// A usable Data Protection Keychain identity requires a signed team and App ID.
static NSString *access_group(void) {
    SecCodeRef code = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess) return nil;
    if (SecCodeCheckValidity(code, kSecCSDefaultFlags, NULL) != errSecSuccess) {
        CFRelease(code);
        return nil;
    }
    CFDictionaryRef info = NULL;
    OSStatus status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    if (status != errSecSuccess || !info) return nil;
    NSDictionary *signing = CFBridgingRelease(info);
    NSString *team = signing[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
    NSArray *certificates = signing[(__bridge NSString *)kSecCodeInfoCertificates];
    if (![team isKindOfClass:[NSString class]] || team.length == 0 ||
        ![certificates isKindOfClass:[NSArray class]] || certificates.count == 0) return nil;

    SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!task) return nil;
    id appID = CFBridgingRelease(SecTaskCopyValueForEntitlement(
        task, CFSTR("com.apple.application-identifier"), NULL));
    CFRelease(task);
    return [appID isKindOfClass:[NSString class]] && [appID length] > 0 ? appID : nil;
}

enum { success = 0, unavailable = 1, cancelled = 2, rejected = 3, invalidated = 4 };

static int authentication_error(NSError *error) {
    if ([error.domain isEqualToString:LAErrorDomain]) {
        switch (error.code) {
            case LAErrorUserCancel:
            case LAErrorAppCancel:
            case LAErrorSystemCancel:
            case LAErrorUserFallback:
                return cancelled;
            case LAErrorBiometryNotEnrolled:
                return invalidated;
            case LAErrorBiometryNotAvailable:
            case LAErrorBiometryLockout:
                return unavailable;
        }
    }
    return rejected;
}

static int keychain_error(OSStatus status) {
    switch (status) {
        case errSecSuccess: return success;
        case errSecItemNotFound: return invalidated;
        case errSecUserCanceled: return cancelled;
        case errSecMissingEntitlement:
        case errSecInteractionNotAllowed:
        case errSecNotAvailable:
            return unavailable;
        default: return rejected;
    }
}

static LAContext *fresh_context(BOOL interactive) {
    LAContext *context = [[LAContext alloc] init];
    context.localizedFallbackTitle = @"";
    context.touchIDAuthenticationAllowableReuseDuration = 0;
    context.interactionNotAllowed = !interactive;
    return context;
}

static NSMutableDictionary *query(NSString *group, const char *account, LAContext *context) {
    return [@{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: @"org.vigipastore.desktop.touch-id.v1",
        (__bridge id)kSecAttrAccount: [NSString stringWithUTF8String:account],
        (__bridge id)kSecAttrAccessGroup: group,
        (__bridge id)kSecAttrSynchronizable: @NO,
        (__bridge id)kSecUseDataProtectionKeychain: @YES,
        (__bridge id)kSecUseAuthenticationContext: context
    } mutableCopy];
}

int vpg_touch_id_supported(void) {
    @autoreleasepool { return access_group() != nil; }
}

int vpg_touch_id_available(void) {
    @autoreleasepool {
        if (!access_group()) return 0;
        LAContext *context = fresh_context(YES);
        return [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:NULL]
            && context.biometryType == LABiometryTypeTouchID;
    }
}

int vpg_touch_id_store(const char *account, const unsigned char *credential) {
    @autoreleasepool {
        NSString *group = access_group();
        if (!group) return unavailable;
        LAContext *context = fresh_context(YES);
        NSError *error = nil;
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error])
            return authentication_error(error);
        if (context.biometryType != LABiometryTypeTouchID) return unavailable;

        dispatch_semaphore_t complete = dispatch_semaphore_create(0);
        __block int outcome = rejected;
        [context evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                localizedReason:@"Enable Touch ID unlock for your VigiPastore vault"
                reply:^(BOOL verified, NSError *failure) {
            outcome = verified ? success : authentication_error(failure);
            dispatch_semaphore_signal(complete);
        }];
        if (dispatch_semaphore_wait(complete, dispatch_time(DISPATCH_TIME_NOW, 120 * NSEC_PER_SEC))) {
            [context invalidate];
            return cancelled;
        }
        if (outcome != success) return outcome;

        SecAccessControlRef control = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAccessControlBiometryCurrentSet, NULL);
        if (!control) return unavailable;
        NSMutableDictionary *attributes = query(group, account, context);
        attributes[(__bridge id)kSecAttrAccessControl] = CFBridgingRelease(control);
        // The buffer is borrowed for the synchronous SecItemAdd call.
        attributes[(__bridge id)kSecValueData] =
            [NSData dataWithBytesNoCopy:(void *)credential length:32 freeWhenDone:NO];
        return keychain_error(SecItemAdd((__bridge CFDictionaryRef)attributes, NULL));
    }
}

int vpg_touch_id_load(const char *account, unsigned char *credential) {
    @autoreleasepool {
        NSString *group = access_group();
        if (!group) return unavailable;
        LAContext *context = fresh_context(YES);
        context.localizedReason = @"Unlock your VigiPastore vault";
        NSError *error = nil;
        if (![context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error])
            return authentication_error(error);
        if (context.biometryType != LABiometryTypeTouchID) return unavailable;
        NSMutableDictionary *attributes = query(group, account, context);
        attributes[(__bridge id)kSecReturnData] = @YES;
        attributes[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
        CFTypeRef item = NULL;
        OSStatus result = SecItemCopyMatching((__bridge CFDictionaryRef)attributes, &item);
        if (result != errSecSuccess) return keychain_error(result);
        if (!item) return invalidated;
        NSData *data = CFBridgingRelease(item);
        if (![data isKindOfClass:[NSData class]] || data.length != 32) return invalidated;
        [data getBytes:credential length:32];
        return success;
    }
}

int vpg_touch_id_delete(const char *account) {
    @autoreleasepool {
        NSString *group = access_group();
        if (!group) return unavailable;
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query(
            group, account, fresh_context(NO)));
        return status == errSecItemNotFound ? success : keychain_error(status);
    }
}
