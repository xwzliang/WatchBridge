#import <Foundation/Foundation.h>
#import <ServiceManagement/ServiceManagement.h>

// These are the bridge's stable codes, independent of Apple's enum values.
enum {
    WBLoginUnavailable = 0,
    WBLoginOff = 1,
    WBLoginEnabled = 2,
    WBLoginNeedsApproval = 3,
    WBLoginMissing = 4
};

static BOOL has_app_bundle(void) {
    NSBundle *bundle = NSBundle.mainBundle;
    return [bundle.bundleURL.pathExtension isEqualToString:@"app"] &&
           bundle.bundleIdentifier.length != 0;
}

int wb_macos_login_status(void) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            if (!has_app_bundle()) return WBLoginMissing;
            switch (SMAppService.mainAppService.status) {
                case SMAppServiceStatusNotRegistered: return WBLoginOff;
                case SMAppServiceStatusEnabled: return WBLoginEnabled;
                case SMAppServiceStatusRequiresApproval: return WBLoginNeedsApproval;
                // A valid app bundle can have no service entry on its first run.
                // Readback after registration still has to confirm the change.
                case SMAppServiceStatusNotFound: return WBLoginOff;
            }
            return WBLoginMissing;
        }
        return WBLoginUnavailable;
    }
}

int wb_macos_login_writable_copy(void) {
    @autoreleasepool {
        if (!has_app_bundle()) return 0;
        NSNumber *readOnly = nil;
        BOOL known = [NSBundle.mainBundle.bundleURL getResourceValue:&readOnly
                                                              forKey:NSURLVolumeIsReadOnlyKey
                                                               error:NULL];
        // A disk image cannot provide a durable startup app once ejected.
        return known && readOnly != nil && !readOnly.boolValue;
    }
}

void wb_macos_login_set_registered(int enabled) {
    @autoreleasepool {
        if (@available(macOS 13.0, *)) {
            if (!has_app_bundle()) return;
            if (enabled) {
                [SMAppService.mainAppService registerAndReturnError:NULL];
            } else {
                [SMAppService.mainAppService unregisterAndReturnError:NULL];
            }
        }
    }
}
